use crate::crypto::{fill_random, sha256};
use crate::download::DownloadStream;
use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, RELAY_BUFFER_BYTES};
use crate::state::{AppState, ConnectionGuard};
use crate::state_hot::MtprotoSecretMode;
use aes::cipher::{KeyIvInit, StreamCipher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

pub type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Obfuscated2Meta {
    pub dc_id: i16,
    pub proto_tag: [u8; 4],
}

pub struct Obfuscated2Ciphers {
    pub decrypt: Aes256Ctr,
    pub encrypt: Aes256Ctr,
}

pub fn telegram_dc_ip(dc_id: i16) -> Option<&'static str> {
    match dc_id.unsigned_abs() {
        1 => Some("149.154.175.50"),
        2 => Some("149.154.167.51"),
        3 => Some("149.154.175.100"),
        4 => Some("149.154.167.91"),
        5 => Some("91.108.56.130"),
        _ => None,
    }
}

pub fn derive_obf2_key(raw_32: &[u8], secret: Option<&[u8; 16]>) -> [u8; 32] {
    match secret {
        Some(sec) => {
            let mut input = [0u8; 48];
            input[..32].copy_from_slice(raw_32);
            input[32..48].copy_from_slice(sec);
            sha256(&input)
        }
        None => {
            let mut out = [0u8; 32];
            out.copy_from_slice(raw_32);
            out
        }
    }
}

pub fn parse_obfuscated2_server_side(
    header_64: &[u8],
    secret: Option<&[u8; 16]>,
) -> Option<(Obfuscated2Meta, Obfuscated2Ciphers)> {
    if header_64.len() < 64 {
        return None;
    }
    let dec_key = derive_obf2_key(&header_64[8..40], secret);
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&header_64[40..56]);
    let mut decrypt = Aes256Ctr::new((&dec_key).into(), (&dec_iv).into());

    let mut decrypted = [0u8; 64];
    decrypted.copy_from_slice(&header_64[..64]);
    decrypt.apply_keystream(&mut decrypted);

    let proto_tag = [decrypted[56], decrypted[57], decrypted[58], decrypted[59]];
    if proto_tag != PROTO_TAG_SECURE
        && proto_tag != PROTO_TAG_INTERMEDIATE
        && proto_tag != PROTO_TAG_ABRIDGED
    {
        return None;
    }
    let raw_dc = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let dc_id = if raw_dc == 0 { 2 } else { raw_dc };
    telegram_dc_ip(dc_id)?;

    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = header_64[55 - i];
    }
    let enc_key = derive_obf2_key(&rev[..32], secret);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&rev[32..48]);
    let encrypt = Aes256Ctr::new((&enc_key).into(), (&enc_iv).into());

    Some((
        Obfuscated2Meta { dc_id, proto_tag },
        Obfuscated2Ciphers { decrypt, encrypt },
    ))
}

pub fn verify_obfuscated2_header(header_64: &[u8], secret: &[u8; 16]) -> Option<i16> {
    parse_obfuscated2_server_side(header_64, Some(secret)).map(|(meta, _)| meta.dc_id)
}

pub fn build_obfuscated2_client_side(
    secret: Option<&[u8; 16]>,
    proto_tag: [u8; 4],
    dc_id: i16,
) -> Result<([u8; 64], Aes256Ctr, Aes256Ctr), String> {
    let mut plain = [0u8; 64];
    loop {
        fill_random(&mut plain)?;
        let first4 = &plain[..4];
        if plain[0] == 0xef
            || plain[0] == 0x05
            || plain[0] == 0x04
            || first4 == b"HEAD"
            || first4 == b"POST"
            || first4 == b"GET "
            || first4 == b"OPTI"
            || first4 == [0x16, 0x03, 0x01, 0x02]
            || first4 == [0xdd, 0xdd, 0xdd, 0xdd]
            || first4 == [0xee, 0xee, 0xee, 0xee]
            || plain[4..8] == [0, 0, 0, 0]
        {
            continue;
        }
        break;
    }
    plain[56..60].copy_from_slice(&proto_tag);
    plain[60..62].copy_from_slice(&dc_id.to_le_bytes());

    let enc_key = derive_obf2_key(&plain[8..40], secret);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&plain[40..56]);
    let mut encrypt = Aes256Ctr::new((&enc_key).into(), (&enc_iv).into());

    let mut wire = plain;
    encrypt.apply_keystream(&mut wire);
    wire[..56].copy_from_slice(&plain[..56]);

    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = wire[55 - i];
    }
    let dec_key = derive_obf2_key(&rev[..32], secret);
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&rev[32..48]);
    let decrypt = Aes256Ctr::new((&dec_key).into(), (&dec_iv).into());

    Ok((wire, encrypt, decrypt))
}

pub async fn handle_mtproto_obfuscated2(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    secret: [u8; 16],
) -> Result<(), String> {
    let hot = state.hot_config();
    if !hot.mtproto_enabled {
        return Err("MTProto service is disabled".to_string());
    }
    if hot.mtproto_secret_mode != MtprotoSecretMode::Obfuscated2 {
        return Err("MTProto Obfuscated2 disabled in ee mode".to_string());
    }

    let mut hdr = [0u8; 64];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| "MTProto Obfuscated2 timeout".to_string())?
        .map_err(|e| format!("MTProto Obfuscated2 read error: {e}"))?;

    let (meta, mut cli_ciphers) = parse_obfuscated2_server_side(&hdr, Some(&secret))
        .ok_or_else(|| "Invalid MTProto Obfuscated2 header".to_string())?;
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

    let conn_guard = state.track_connection(peer, "MTProto-dd", None);
    relay_mtproto_obf2(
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

async fn relay_mtproto_obf2(
    client: &mut TcpStream,
    dc: &mut DownloadStream,
    cli_ciphers: &mut Obfuscated2Ciphers,
    dc_enc: &mut Aes256Ctr,
    dc_dec: &mut Aes256Ctr,
    mut shutdown_rx: watch::Receiver<bool>,
    conn_guard: &ConnectionGuard,
) {
    let mut cli_buf = vec![0u8; RELAY_BUFFER_BYTES];
    let mut dc_buf = vec![0u8; RELAY_BUFFER_BYTES];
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
            _ = &mut sleep => break,
            res = client.read(&mut cli_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let slice = &mut cli_buf[..n];
                        cli_ciphers.decrypt.apply_keystream(slice);
                        dc_enc.apply_keystream(slice);
                        if dc.write_all(slice).await.is_err() {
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
            res = dc.read(&mut dc_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let slice = &mut dc_buf[..n];
                        dc_dec.apply_keystream(slice);
                        cli_ciphers.encrypt.apply_keystream(slice);
                        if client.write_all(slice).await.is_err() {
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
