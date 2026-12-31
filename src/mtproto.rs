use crate::crypto::{constant_time_eq, fill_random, hmac_sha256};
use crate::dns::OutboundPolicy;
use crate::download::DownloadStream;
use crate::mtproto_obf2::{
    Aes256Ctr, Obfuscated2Ciphers, build_obfuscated2_client_side, parse_obfuscated2_server_side,
    telegram_dc_ip,
};
use crate::outbound::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_RELAY_IDLE_TIMEOUT, RELAY_BUFFER_BYTES,
    connect_direct_validated, relay_bidirectional_idle,
};
use crate::state::{AppState, ConnectionGuard};
use crate::state_hot::MtprotoSecretMode;
use aes::cipher::StreamCipher;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

pub const FAKETLS_MAX_CLOCK_SKEW_SECS: i64 = 600;
pub const MAX_TLS_RECORD_LEN: usize = 16_384;

pub fn extract_tls_client_hello_sni(record: &[u8]) -> Option<String> {
    if record.len() < 44 || record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let end = (5 + rec_len).min(record.len());
    let mut pos = 43usize;
    if pos >= end {
        return None;
    }
    let sid_len = record[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos >= end {
        return None;
    }
    let comp_len = record[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos + 2 > end {
        return None;
    }
    let exts_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;
    let exts_end = pos.checked_add(exts_len)?.min(end);

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
            let list_end = (pos + 2 + list_len).min(pos + ext_len);
            let mut ep = pos + 2;
            while ep + 3 <= list_end {
                let name_type = record[ep];
                let name_len = u16::from_be_bytes([record[ep + 1], record[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    return None;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    let sni = std::str::from_utf8(&record[ep..ep + name_len]).ok()?;
                    return Some(sni.to_ascii_lowercase());
                }
                ep += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

pub fn verify_faketls_client_hello(record: &[u8], secret: &[u8; 16]) -> bool {
    verify_faketls_client_hello_extract_timestamp(record, secret).is_some()
}

pub fn verify_faketls_client_hello_extract_timestamp(
    record: &[u8],
    secret: &[u8; 16],
) -> Option<u32> {
    if record.len() < 43 || record[0] != 0x16 || record[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + rec_len || rec_len < 38 || record[5] != 0x01 {
        return None;
    }
    let mut sanitized = record[..5 + rec_len].to_vec();
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&sanitized[11..43]);
    sanitized[11..43].fill(0);
    let mac = hmac_sha256(secret, &sanitized);
    if !constant_time_eq(&mac[..28], &client_random[..28]) {
        return None;
    }
    let ts_bytes = [
        client_random[28] ^ mac[28],
        client_random[29] ^ mac[29],
        client_random[30] ^ mac[30],
        client_random[31] ^ mac[31],
    ];
    Some(u32::from_le_bytes(ts_bytes))
}

pub fn build_faketls_client_hello(secret: &[u8; 16], sni: &str) -> Vec<u8> {
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    build_faketls_client_hello_at(secret, sni, now_ts)
}

pub fn build_faketls_client_hello_at(secret: &[u8; 16], sni: &str, unix_ts: u32) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_list_len = (3 + sni_bytes.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    let exts_total_len = 4 + sni_ext_len;

    let mut body = Vec::with_capacity(80 + sni_bytes.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(32);
    body.extend_from_slice(&[0xAA; 32]);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&exts_total_len.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&sni_ext_len.to_be_bytes());
    body.extend_from_slice(&sni_list_len.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);

    let hs_len = body.len() as u32;
    let mut record = Vec::with_capacity(9 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    record.push(0x01);
    record.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    record.extend_from_slice(&body);

    let mac = hmac_sha256(secret, &record);
    record[11..39].copy_from_slice(&mac[..28]);
    let ts_le = unix_ts.to_le_bytes();
    for i in 0..4 {
        record[39 + i] = mac[28 + i] ^ ts_le[i];
    }
    record
}

pub fn build_faketls_server_hello(
    secret: &[u8; 16],
    client_random: &[u8; 32],
    client_session_id: &[u8],
) -> Result<Vec<u8>, String> {
    let sid_len = client_session_id.len().min(32);
    let mut sh_body = Vec::with_capacity(76);
    sh_body.extend_from_slice(&[0x03, 0x03]);
    sh_body.extend_from_slice(&[0u8; 32]);
    sh_body.push(sid_len as u8);
    sh_body.extend_from_slice(&client_session_id[..sid_len]);
    sh_body.extend_from_slice(&[0x13, 0x01, 0x00]);
    let mut x25519_pub = [0u8; 32];
    fill_random(&mut x25519_pub)?;
    sh_body.extend_from_slice(&[0x00, 0x2e]);
    sh_body.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    sh_body.extend_from_slice(&x25519_pub);
    sh_body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

    let hs_len = sh_body.len() as u32;
    let mut flight = Vec::with_capacity(9 + sh_body.len() + 6 + 37);
    flight.extend_from_slice(&[0x16, 0x03, 0x03]);
    flight.extend_from_slice(&((4 + sh_body.len()) as u16).to_be_bytes());
    flight.push(0x02);
    flight.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    flight.extend_from_slice(&sh_body);

    flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut pad = [0u8; 32];
    fill_random(&mut pad)?;
    flight.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x20]);
    flight.extend_from_slice(&pad);

    let mut mac_input = Vec::with_capacity(32 + flight.len());
    mac_input.extend_from_slice(client_random);
    mac_input.extend_from_slice(&flight);
    let mac = hmac_sha256(secret, &mac_input);
    flight[11..43].copy_from_slice(&mac);
    Ok(flight)
}

pub async fn handle_mtproto_cloak_fallback(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    pre_read: &[u8],
) -> Result<(), String> {
    if state.strict_chaining_enabled() {
        return Err("Direct fallback prohibited by routing policy".into());
    }
    let Some(cloak_domain) = state.active_mtproto_cloak_domain() else {
        return Err("MTProto cloak fallback unavailable".to_string());
    };
    let (mut upstream, _) = connect_direct_validated(
        &cloak_domain,
        443,
        OutboundPolicy::StrictPublicOnly,
        DEFAULT_CONNECT_TIMEOUT,
    )
    .await
    .map_err(|e| format!("Cloak fallback connect to {cloak_domain}:443 failed: {e}"))?;

    let conn_guard = state.track_connection(peer, "MTProto-Cloak", None);
    if !pre_read.is_empty() {
        upstream
            .write_all(pre_read)
            .await
            .map_err(|e| format!("Cloak fallback pre-read write failed: {e}"))?;
        conn_guard.record_bytes(pre_read.len() as u64);
    }

    let _ = relay_bidirectional_idle(
        &mut stream,
        &mut upstream,
        Duration::from_secs(30),
        state.subscribe_shutdown(),
        std::sync::Arc::clone(&conn_guard.cancel),
        |n| conn_guard.record_bytes(n),
    )
    .await;
    Ok(())
}

pub async fn handle_mtproto_faketls(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    secret: [u8; 16],
) -> Result<(), String> {
    let hot = state.hot_config();
    if !hot.mtproto_enabled {
        return Err("MTProto service is disabled".to_string());
    }
    if hot.mtproto_secret_mode != MtprotoSecretMode::FakeTls {
        return Err("MTProto Fake-TLS disabled in dd mode".to_string());
    }

    let mut hdr = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| "MTProto Fake-TLS header timeout".to_string())?
        .map_err(|e| format!("MTProto Fake-TLS read error: {e}"))?;
    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(38..=4096).contains(&rec_len) {
        return Err("MTProto Fake-TLS ClientHello length out of bounds".to_string());
    }
    let mut record = vec![0u8; 5 + rec_len];
    record[..5].copy_from_slice(&hdr);
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut record[5..]))
        .await
        .map_err(|_| "MTProto Fake-TLS body timeout".to_string())?
        .map_err(|e| format!("MTProto Fake-TLS body read error: {e}"))?;

    let Some(client_ts) = verify_faketls_client_hello_extract_timestamp(&record, &secret) else {
        return handle_mtproto_cloak_fallback(stream, peer, state, &record).await;
    };
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if client_ts != 0 && (now_ts - i64::from(client_ts)).abs() > FAKETLS_MAX_CLOCK_SKEW_SECS {
        tracing::debug!("Fake-TLS clock skew exceeded; falling back to cloak");
        return handle_mtproto_cloak_fallback(stream, peer, state, &record).await;
    }

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&record[11..43]);
    if !state.replay_cache.check_and_insert(client_random) {
        tracing::debug!("Replayed Fake-TLS ClientHello; falling back to cloak");
        return handle_mtproto_cloak_fallback(stream, peer, state, &record).await;
    }

    let session_id: &[u8] = if record.len() > 44 {
        let sid_len = (record[43] as usize).min(32);
        if record.len() >= 44 + sid_len {
            &record[44..44 + sid_len]
        } else {
            &[]
        }
    } else {
        &[]
    };

    let server_flight = build_faketls_server_hello(&secret, &client_random, session_id)?;
    stream
        .write_all(&server_flight)
        .await
        .map_err(|e| format!("MTProto Fake-TLS ServerHello write error: {e}"))?;

    let mut inner_buf = Vec::with_capacity(128);
    let mut rec_scratch = Vec::with_capacity(RELAY_BUFFER_BYTES);
    while inner_buf.len() < 64 {
        if read_faketls_app_record_into(&mut stream, &mut rec_scratch).await? {
            inner_buf.extend_from_slice(&rec_scratch);
        } else {
            return Err("EOF before inner Obfuscated2 header in Fake-TLS".to_string());
        }
    }

    let (meta, mut cli_ciphers) = parse_obfuscated2_server_side(&inner_buf[..64], Some(&secret))
        .ok_or_else(|| "Invalid inner Obfuscated2 header in Fake-TLS".to_string())?;
    let dc_ip = telegram_dc_ip(meta.dc_id).ok_or("Unsupported Telegram DC ID")?;

    let mut dc_stream = state
        .connect_outbound(dc_ip, 443)
        .await
        .map_err(|e| e.to_string())?;
    let (dc_hdr, mut dc_enc, mut dc_dec) =
        build_obfuscated2_client_side(None, meta.proto_tag, meta.dc_id)?;
    dc_stream
        .write_all(&dc_hdr)
        .await
        .map_err(|e| format!("Telegram DC handshake write error: {e}"))?;

    if inner_buf.len() > 64 {
        let mut rem = inner_buf[64..].to_vec();
        cli_ciphers.decrypt.apply_keystream(&mut rem);
        dc_enc.apply_keystream(&mut rem);
        dc_stream
            .write_all(&rem)
            .await
            .map_err(|e| format!("Telegram DC initial payload write error: {e}"))?;
    }

    let conn_guard = state.track_connection(peer, "MTProto-FakeTLS", None);
    relay_mtproto_faketls(
        &mut stream,
        &mut dc_stream,
        &mut cli_ciphers,
        &mut dc_enc,
        &mut dc_dec,
        state.subscribe_shutdown(),
        &conn_guard,
    )
    .await;
    Ok(())
}

async fn read_faketls_app_record_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<bool, String> {
    loop {
        out.clear();
        let mut hdr = [0u8; 5];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(format!("Fake-TLS record read error: {e}")),
        }
        let rec_type = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len > MAX_TLS_RECORD_LEN + 256 {
            return Err("Fake-TLS record too large".to_string());
        }
        if rec_len > 0 {
            out.resize(rec_len, 0);
            reader
                .read_exact(out)
                .await
                .map_err(|e| format!("Fake-TLS body read error: {e}"))?;
        }
        match rec_type {
            0x14 => continue,
            0x17 => return Ok(true),
            0x15 => return Ok(false),
            _ => return Err(format!("Unexpected Fake-TLS record type: {rec_type:#x}")),
        }
    }
}

async fn write_faketls_app_record_into<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    scratch: &mut Vec<u8>,
) -> Result<(), String> {
    for chunk in data.chunks(MAX_TLS_RECORD_LEN) {
        scratch.clear();
        scratch.extend_from_slice(&[0x17, 0x03, 0x03]);
        scratch.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        scratch.extend_from_slice(chunk);
        writer
            .write_all(scratch)
            .await
            .map_err(|e| format!("Fake-TLS write error: {e}"))?;
    }
    Ok(())
}

async fn relay_mtproto_faketls(
    client: &mut TcpStream,
    dc: &mut DownloadStream,
    cli_ciphers: &mut Obfuscated2Ciphers,
    dc_enc: &mut Aes256Ctr,
    dc_dec: &mut Aes256Ctr,
    mut shutdown_rx: watch::Receiver<bool>,
    conn_guard: &ConnectionGuard,
) {
    let mut dc_buf = vec![0u8; RELAY_BUFFER_BYTES];
    let mut rx_rec = Vec::with_capacity(RELAY_BUFFER_BYTES);
    let mut tx_rec = Vec::with_capacity(5 + RELAY_BUFFER_BYTES);
    let mut pending = 0u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let sleep = tokio::time::sleep(DEFAULT_RELAY_IDLE_TIMEOUT);
        tokio::pin!(sleep);

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = conn_guard.cancel.notified() => break,
            _ = &mut sleep => break,
            res = read_faketls_app_record_into(client, &mut rx_rec) => {
                match res {
                    Ok(true) => {
                        cli_ciphers.decrypt.apply_keystream(&mut rx_rec);
                        dc_enc.apply_keystream(&mut rx_rec);
                        if dc.write_all(&rx_rec).await.is_err() {
                            break;
                        }
                        pending = pending.saturating_add(rx_rec.len() as u64);
                        if pending >= 65_536 {
                            conn_guard.record_bytes(pending);
                            pending = 0;
                        }
                    }
                    _ => break,
                }
            }
            res = dc.read(&mut dc_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let slice = &mut dc_buf[..n];
                        dc_dec.apply_keystream(slice);
                        cli_ciphers.encrypt.apply_keystream(slice);
                        if write_faketls_app_record_into(client, slice, &mut tx_rec)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        pending = pending.saturating_add(n as u64);
                        if pending >= 65_536 {
                            conn_guard.record_bytes(pending);
                            pending = 0;
                        }
                    }
                }
            }
        }
    }
    if pending > 0 {
        conn_guard.record_bytes(pending);
    }
}
