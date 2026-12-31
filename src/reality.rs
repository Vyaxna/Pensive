use crate::crypto::{constant_time_eq, fill_random, hkdf_sha256, hmac_sha256, sha256};
use crate::dns::is_ip_allowed_by_policy;
use crate::outbound::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_RELAY_IDLE_TIMEOUT, connect_direct_validated,
};
use crate::state::AppState;
use crate::tls_io::RealityTlsAcceptor;
use crate::{INITIAL_PEEK_TIMEOUT, PrefixedIo, TLS_HANDSHAKE_TIMEOUT};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls_reality::reality::RealityConfig;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

pub const MAX_CLIENT_HELLO_BYTES: usize = 16_384;
pub const REALITY_MAX_TIME_DIFF_SECS: u64 = 120;
const REALITY_HKDF_INFO: &[u8] = b"REALITY";
const REALITY_META_INFO: &[u8] = b"REALITY-META";
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;

#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    pub raw_records: Vec<u8>,
    pub handshake_msg: Vec<u8>,
    pub client_random: [u8; 32],
    pub session_id: Vec<u8>,
    pub session_id_offset_in_hs: usize,
    pub sni: Option<String>,
    pub x25519_pub: Option<[u8; 32]>,
}

#[derive(Debug)]
pub struct VerifiedRealityAuth {
    pub auth_key: Zeroizing<[u8; 32]>,
    pub verify_client: bool,
    pub version: [u8; 3],
    pub timestamp: u32,
}

pub fn derive_reality_auth_key(
    server_priv: &[u8; 32],
    client_pub: &[u8; 32],
    client_random: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let secret = X25519StaticSecret::from(*server_priv);
    let peer = X25519PublicKey::from(*client_pub);
    let shared = Zeroizing::new(secret.diffie_hellman(&peer).to_bytes());
    if shared.iter().all(|&b| b == 0) {
        return Err("Rejected low-order X25519 public key".to_string());
    }
    let mut auth_key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(
        &client_random[..20],
        shared.as_ref(),
        REALITY_HKDF_INFO,
        auth_key.as_mut(),
    )?;
    Ok(auth_key)
}

pub fn build_reality_session_id_aead(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    handshake_with_zero_sid: &[u8],
    version: [u8; 3],
    timestamp: u32,
    short_id: [u8; 8],
) -> Result<[u8; 32], String> {
    let mut pt = [0u8; 16];
    pt[0..3].copy_from_slice(&version);
    pt[4..8].copy_from_slice(&timestamp.to_be_bytes());
    pt[8..16].copy_from_slice(&short_id);
    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| "AES-256-GCM key init failed".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&client_random[20..32])
        .map_err(|_| "AES-256-GCM nonce error".to_string())?;
    let mut in_out = pt.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(handshake_with_zero_sid), &mut in_out)
        .map_err(|_| "AES-256-GCM seal failed".to_string())?;
    in_out
        .try_into()
        .map_err(|_| "Unexpected REALITY AEAD SessionId length".to_string())
}

pub fn build_reality_session_id_hmac(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    version: [u8; 3],
    timestamp: u32,
    short_id: [u8; 8],
) -> Result<[u8; 32], String> {
    let tag = hmac_sha256(auth_key, client_random);
    let mut mask = Zeroizing::new([0u8; 24]);
    hkdf_sha256(client_random, auth_key, REALITY_META_INFO, mask.as_mut())?;
    let mut meta = [0u8; 24];
    meta[0..3].copy_from_slice(&version);
    meta[4..8].copy_from_slice(&timestamp.to_be_bytes());
    meta[8..16].copy_from_slice(&short_id);
    fill_random(&mut meta[16..24])?;
    let mut sid = [0u8; 32];
    sid[..8].copy_from_slice(&tag[..8]);
    for i in 0..24 {
        sid[8 + i] = meta[i] ^ mask[i];
    }
    Ok(sid)
}

fn check_timestamp(ts: u32, now_secs: u64) -> bool {
    u64::from(ts).abs_diff(now_secs) <= REALITY_MAX_TIME_DIFF_SECS
}

pub fn verify_reality_client_hello(
    ch: &ParsedClientHello,
    server_priv: &[u8; 32],
    expected_short_id: &[u8; 8],
    now_secs: u64,
    replay_cache: &crate::state_rate_limit::ReplayCache,
) -> Option<VerifiedRealityAuth> {
    if ch.session_id.len() != 32 {
        return None;
    }
    let client_pub = ch.x25519_pub?;
    let auth_key = derive_reality_auth_key(server_priv, &client_pub, &ch.client_random).ok()?;

    if let Some((version, ts, short_id)) = try_decrypt_format_a(ch, &auth_key)
        && constant_time_eq(&short_id, expected_short_id)
        && check_timestamp(ts, now_secs)
    {
        let replay_key = compute_replay_key(&ch.client_random, &ch.session_id);
        if replay_cache.check_and_insert(replay_key) {
            return Some(VerifiedRealityAuth {
                auth_key,
                verify_client: false,
                version,
                timestamp: ts,
            });
        }
        return None;
    }

    if let Some((version, ts, short_id)) = try_verify_format_b(ch, &auth_key)
        && constant_time_eq(&short_id, expected_short_id)
        && check_timestamp(ts, now_secs)
    {
        let replay_key = compute_replay_key(&ch.client_random, &ch.session_id);
        if replay_cache.check_and_insert(replay_key) {
            return Some(VerifiedRealityAuth {
                auth_key,
                verify_client: true,
                version,
                timestamp: ts,
            });
        }
    }

    None
}

fn compute_replay_key(client_random: &[u8; 32], session_id: &[u8]) -> [u8; 32] {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(client_random);
    data[32..].copy_from_slice(&session_id[..32]);
    sha256(&data)
}

fn try_decrypt_format_a(
    ch: &ParsedClientHello,
    auth_key: &[u8; 32],
) -> Option<([u8; 3], u32, [u8; 8])> {
    let sid_off = ch.session_id_offset_in_hs;
    if sid_off + 32 > ch.handshake_msg.len() {
        return None;
    }
    let mut aad_buf = ch.handshake_msg.clone();
    aad_buf[sid_off..sid_off + 32].fill(0);
    let unbound = UnboundKey::new(&AES_256_GCM, auth_key).ok()?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&ch.client_random[20..32]).ok()?;
    let mut buf = ch.session_id.clone();
    let plain = key
        .open_in_place(nonce, Aad::from(&aad_buf), &mut buf)
        .ok()?;
    if plain.len() != 16 {
        return None;
    }
    let version = [plain[0], plain[1], plain[2]];
    let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
    let mut short_id = [0u8; 8];
    short_id.copy_from_slice(&plain[8..16]);
    Some((version, ts, short_id))
}

fn try_verify_format_b(
    ch: &ParsedClientHello,
    auth_key: &[u8; 32],
) -> Option<([u8; 3], u32, [u8; 8])> {
    let expected_tag = hmac_sha256(auth_key, &ch.client_random);
    if !constant_time_eq(&expected_tag[..8], &ch.session_id[..8]) {
        return None;
    }
    let mut mask = Zeroizing::new([0u8; 24]);
    hkdf_sha256(
        &ch.client_random,
        auth_key,
        REALITY_META_INFO,
        mask.as_mut(),
    )
    .ok()?;
    let mut meta = [0u8; 24];
    for i in 0..24 {
        meta[i] = ch.session_id[8 + i] ^ mask[i];
    }
    let version = [meta[0], meta[1], meta[2]];
    let ts = u32::from_be_bytes([meta[4], meta[5], meta[6], meta[7]]);
    let mut short_id = [0u8; 8];
    short_id.copy_from_slice(&meta[8..16]);
    Some((version, ts, short_id))
}

async fn read_full_client_hello_records(
    stream: &mut TcpStream,
) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    let deadline = tokio::time::Instant::now() + INITIAL_PEEK_TIMEOUT;
    let mut raw = Vec::with_capacity(1024);
    let mut hs_buf = Vec::with_capacity(1024);
    let mut parsed_off = 0usize;
    let mut expected_hs_total: Option<usize> = None;
    let mut tmp = [0u8; 2048];

    loop {
        while raw.len().saturating_sub(parsed_off) >= 5 {
            let content_type = raw[parsed_off];
            if content_type != 0x16 {
                return Ok((raw, None));
            }
            let rec_len = u16::from_be_bytes([raw[parsed_off + 3], raw[parsed_off + 4]]) as usize;
            if rec_len == 0 || parsed_off + 5 + rec_len > MAX_CLIENT_HELLO_BYTES {
                return Ok((raw, None));
            }
            if raw.len() < parsed_off + 5 + rec_len {
                break;
            }
            let payload = &raw[parsed_off + 5..parsed_off + 5 + rec_len];
            hs_buf.extend_from_slice(payload);
            parsed_off += 5 + rec_len;

            if expected_hs_total.is_none() && hs_buf.len() >= 4 {
                if hs_buf[0] != 0x01 {
                    return Ok((raw, None));
                }
                let hs_len = ((hs_buf[1] as usize) << 16)
                    | ((hs_buf[2] as usize) << 8)
                    | (hs_buf[3] as usize);
                if 4 + hs_len > MAX_CLIENT_HELLO_BYTES {
                    return Ok((raw, None));
                }
                expected_hs_total = Some(4 + hs_len);
            }
        }

        if let Some(total) = expected_hs_total
            && hs_buf.len() >= total
        {
            hs_buf.truncate(total);
            return Ok((raw, Some(hs_buf)));
        }
        if raw.len() >= MAX_CLIENT_HELLO_BYTES {
            return Ok((raw, None));
        }

        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .map_err(|_| "Timed out reading TLS ClientHello".to_string())?
            .map_err(|e| format!("ClientHello read failed: {e}"))?;
        if n == 0 {
            return Ok((raw, None));
        }
        let take = n.min(MAX_CLIENT_HELLO_BYTES - raw.len());
        raw.extend_from_slice(&tmp[..take]);
    }
}

pub fn parse_client_hello_handshake(
    raw_records: Vec<u8>,
    hs: Vec<u8>,
) -> Option<ParsedClientHello> {
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body_end = 4 + hs_len;
    let mut pos = 6; // skip handshake header (4) + legacy_version (2)
    if pos + 32 > body_end {
        return None;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hs[pos..pos + 32]);
    pos += 32;

    if pos + 1 > body_end {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1;
    let session_id_offset_in_hs = pos;
    if pos + sid_len > body_end {
        return None;
    }
    let session_id = hs[pos..pos + sid_len].to_vec();
    pos += sid_len;

    if pos + 2 > body_end {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > body_end {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos > body_end {
        return None;
    }

    let mut sni = None;
    let mut x25519_pub = None;
    if pos + 2 <= body_end {
        let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_len).min(body_end);
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &hs[pos..pos + elen];
            if ext_type == 0x0000 {
                sni = parse_sni_extension(edata);
            } else if ext_type == 0x0033 {
                x25519_pub = parse_key_share_x25519(edata);
            }
            pos += elen;
        }
    }

    Some(ParsedClientHello {
        raw_records,
        handshake_msg: hs,
        client_random,
        session_id,
        session_id_offset_in_hs,
        sni,
        x25519_pub,
    })
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = (2 + list_len).min(data.len());
    let mut pos = 2;
    while pos + 3 <= list_end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if name_type == 0x00
            && pos + name_len <= list_end
            && let Ok(raw) = std::str::from_utf8(&data[pos..pos + name_len])
        {
            return Some(raw.to_ascii_lowercase());
        }
        pos = pos.saturating_add(name_len);
    }
    None
}

fn parse_key_share_x25519(data: &[u8]) -> Option<[u8; 32]> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = (2 + list_len).min(data.len());
    let mut pos = 2;
    let mut hybrid_fallback = None;
    while pos + 4 <= list_end {
        let group = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let klen = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + klen > list_end {
            break;
        }
        let kex = &data[pos..pos + klen];
        if group == GROUP_X25519 && klen == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(kex);
            return Some(key);
        }
        if group == GROUP_X25519_MLKEM768 && klen >= 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&kex[klen - 32..]);
            hybrid_fallback = Some(key);
        }
        pos += klen;
    }
    hybrid_fallback
}

fn is_local_pensive_sni(sni: Option<&str>, state: &AppState) -> bool {
    let Some(name) = sni else {
        return true;
    };
    let lower = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower == "parsa.local"
        || lower.parse::<IpAddr>().is_ok()
    {
        return true;
    }
    let (cfg_host, tt_sni) = {
        let s = state.settings.read();
        (
            s.host.trim().to_ascii_lowercase(),
            s.trusttunnel_sni.trim().to_ascii_lowercase(),
        )
    };
    if (!cfg_host.is_empty() && lower == cfg_host) || (!tt_sni.is_empty() && lower == tt_sni) {
        return true;
    }
    if let Some(ref pub_ip) = *state.detected_public_ip.read()
        && !pub_ip.is_empty()
        && lower == pub_ip.to_ascii_lowercase()
    {
        return true;
    }
    false
}

pub async fn handle_incoming_tls(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let local_addr = stream.local_addr().ok();
    let (raw_records, hs_opt) = read_full_client_hello_records(&mut stream).await?;
    if raw_records.is_empty() {
        return Ok(());
    }
    let Some(hs_bytes) = hs_opt else {
        return splice_to_decoy(stream, &raw_records, local_addr, &state).await;
    };
    let Some(ch) = parse_client_hello_handshake(raw_records, hs_bytes) else {
        return Err("Malformed TLS ClientHello".to_string());
    };

    if is_local_pensive_sni(ch.sni.as_deref(), &state) {
        let cfg = state.tls_server_config();
        let acceptor = RealityTlsAcceptor::from(cfg);
        let prefixed = PrefixedIo::new(stream, &ch.raw_records);
        let tls_stream = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(prefixed))
            .await
            .map_err(|_| "Local TLS handshake timed out".to_string())?
            .map_err(|e| format!("Local TLS handshake failed: {e}"))?;
        return crate::dispatch_decrypted_tls_stream(tls_stream, peer, state).await;
    }

    let hot = state.hot_config();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if hot.vless_enabled
        && let Some(verified) = verify_reality_client_hello(
            &ch,
            hot.reality_private_key(),
            &hot.reality_short_id,
            now_secs,
            &state.replay_cache,
        )
    {
        let base_cfg = state.tls_server_config();
        let mut hijacked = (*base_cfg).clone();
        let rc = RealityConfig::new(verified.auth_key.to_vec())
            .with_verify_client(verified.verify_client)
            .with_short_ids(vec![hot.reality_short_id.to_vec()]);
        hijacked.reality_config = Some(Arc::new(rc));
        let acceptor = RealityTlsAcceptor::from(Arc::new(hijacked));
        let prefixed = PrefixedIo::new(stream, &ch.raw_records);
        let tls_stream = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(prefixed))
            .await
            .map_err(|_| "REALITY TLS handshake timed out".to_string())?
            .map_err(|e| format!("REALITY TLS handshake failed: {e}"))?;
        return crate::dispatch_decrypted_tls_stream(tls_stream, peer, state).await;
    }

    splice_to_decoy(stream, &ch.raw_records, local_addr, &state).await
}

async fn connect_decoy_target(
    local_addr: Option<SocketAddr>,
    state: &AppState,
) -> Result<TcpStream, String> {
    if state.strict_chaining_enabled() {
        return Err("Direct fallback prohibited by routing policy".into());
    }
    let policy = state.server_outbound_policy();
    if let Some(dest_sa) = state.reality_decoy_dest_override() {
        if !is_ip_allowed_by_policy(dest_sa.ip(), policy) {
            return Err("REALITY decoy override blocked by outbound policy".to_string());
        }
        if is_self_loop(local_addr, dest_sa) {
            return Err("REALITY decoy self-loop blocked".to_string());
        }
        let sock = match dest_sa {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(|e| format!("Decoy socket create failed: {e}"))?;
        let decoy = tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, sock.connect(dest_sa))
            .await
            .map_err(|_| "REALITY decoy connect timed out".to_string())?
            .map_err(|e| format!("REALITY decoy connect failed: {e}"))?;
        let _ = decoy.set_nodelay(true);
        return Ok(decoy);
    }

    let hot = state.hot_config();
    let (decoy, resolved_sa) = connect_direct_validated(
        &hot.reality_decoy_host,
        hot.reality_decoy_port,
        policy,
        DEFAULT_CONNECT_TIMEOUT,
    )
    .await
    .map_err(|e| format!("REALITY decoy connect failed: {e}"))?;
    if is_self_loop(local_addr, resolved_sa) {
        return Err("REALITY decoy self-loop blocked".to_string());
    }
    Ok(decoy)
}

fn is_self_loop(local_addr: Option<SocketAddr>, target: SocketAddr) -> bool {
    let Some(local) = local_addr else {
        return false;
    };
    if local.port() != target.port() {
        return false;
    }
    local.ip() == target.ip() || local.ip().is_unspecified()
}

async fn splice_to_decoy(
    mut client: TcpStream,
    initial_bytes: &[u8],
    local_addr: Option<SocketAddr>,
    state: &AppState,
) -> Result<(), String> {
    let mut decoy = connect_decoy_target(local_addr, state).await?;
    if !initial_bytes.is_empty() {
        decoy
            .write_all(initial_bytes)
            .await
            .map_err(|e| format!("REALITY decoy write failed: {e}"))?;
    }
    let cancel = Arc::new(tokio::sync::Notify::new());
    let _ = crate::outbound::relay_bidirectional_idle(
        &mut client,
        &mut decoy,
        DEFAULT_RELAY_IDLE_TIMEOUT.min(Duration::from_secs(60)),
        state.subscribe_shutdown(),
        cancel,
        |_| {},
    )
    .await;
    Ok(())
}

pub fn verify_reality_self_test() -> Result<(), String> {
    let mut server_priv = Zeroizing::new([0u8; 32]);
    let mut client_priv = Zeroizing::new([0u8; 32]);
    let mut client_random = [0u8; 32];
    fill_random(server_priv.as_mut())?;
    fill_random(client_priv.as_mut())?;
    fill_random(&mut client_random)?;
    let server_sec = X25519StaticSecret::from(*server_priv);
    let server_pub = X25519PublicKey::from(&server_sec).to_bytes();
    let client_sec = X25519StaticSecret::from(*client_priv);
    let client_pub = X25519PublicKey::from(&client_sec).to_bytes();

    let server_ak = derive_reality_auth_key(&server_priv, &client_pub, &client_random)?;
    let client_ak = derive_reality_auth_key(&client_priv, &server_pub, &client_random)?;
    if !constant_time_eq(server_ak.as_ref(), client_ak.as_ref()) {
        return Err("REALITY X25519/HKDF auth key mismatch".to_string());
    }

    let now = 1_750_000_000u64;
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut hs = vec![0x01, 0x00, 0x00, 0x43, 0x03, 0x03];
    hs.extend_from_slice(&client_random);
    hs.push(32);
    let sid_off = hs.len();
    hs.extend_from_slice(&[0u8; 32]);
    let sid_a = build_reality_session_id_aead(
        &client_ak,
        &client_random,
        &hs,
        [1, 8, 24],
        now as u32,
        short_id,
    )?;
    hs[sid_off..sid_off + 32].copy_from_slice(&sid_a);

    let replay = crate::state_rate_limit::ReplayCache::new();
    let ch_a = ParsedClientHello {
        raw_records: Vec::new(),
        handshake_msg: hs,
        client_random,
        session_id: sid_a.to_vec(),
        session_id_offset_in_hs: sid_off,
        sni: Some("www.microsoft.com".to_string()),
        x25519_pub: Some(client_pub),
    };
    let v_a = verify_reality_client_hello(&ch_a, &server_priv, &short_id, now, &replay)
        .ok_or_else(|| "REALITY Format A self-test verification failed".to_string())?;
    if v_a.verify_client {
        return Err("REALITY Format A must disable rustls-reality HMAC check".to_string());
    }
    if verify_reality_client_hello(&ch_a, &server_priv, &short_id, now, &replay).is_some() {
        return Err("REALITY replay protection failed to block duplicate handshake".to_string());
    }

    let sid_b = build_reality_session_id_hmac(
        &client_ak,
        &client_random,
        [1, 8, 24],
        now as u32,
        short_id,
    )?;
    let ch_b = ParsedClientHello {
        raw_records: Vec::new(),
        handshake_msg: Vec::new(),
        client_random,
        session_id: sid_b.to_vec(),
        session_id_offset_in_hs: 0,
        sni: Some("www.microsoft.com".to_string()),
        x25519_pub: Some(client_pub),
    };
    let v_b = verify_reality_client_hello(&ch_b, &server_priv, &short_id, now, &replay)
        .ok_or_else(|| "REALITY Format B self-test verification failed".to_string())?;
    if !v_b.verify_client {
        return Err("REALITY Format B must enable rustls-reality HMAC check".to_string());
    }
    if verify_reality_client_hello(&ch_b, &server_priv, &[0xFF; 8], now, &replay).is_some() {
        return Err("REALITY accepted mismatched short_id".to_string());
    }
    Ok(())
}
