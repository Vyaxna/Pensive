use crate::dns::{is_ip_allowed_by_policy, resolve_and_validate};
use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, relay_bidirectional_idle};
use crate::state::{AppState, ConnectionGuard};
use bytes::{Buf, BytesMut};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

pub const VLESS_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const VLESS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequestHeader {
    pub version: u8,
    pub uuid: [u8; 16],
    pub command: u8,
    pub target_host: String,
    pub target_port: u16,
    pub header_total_len: usize,
}

pub fn parse_vless_header(buf: &[u8]) -> Result<Option<VlessRequestHeader>, String> {
    if buf.len() < 18 {
        return Ok(None);
    }
    let version = buf[0];
    if version != 0x00 {
        return Err(format!("Unsupported VLESS version: {version}"));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    let cmd_offset = 18 + (buf[17] as usize);
    if buf.len() < cmd_offset + 1 {
        return Ok(None);
    }
    let command = buf[cmd_offset];
    if command == 0x03 {
        return Err("VLESS MUX (command 0x03) is not supported".to_string());
    }
    if command != 0x01 && command != 0x02 {
        return Err(format!("Unsupported VLESS command: {command}"));
    }
    if buf.len() < cmd_offset + 4 {
        return Ok(None);
    }
    let target_port = u16::from_be_bytes([buf[cmd_offset + 1], buf[cmd_offset + 2]]);
    if target_port == 0 {
        return Err("VLESS target port 0 is invalid".to_string());
    }
    let atyp = buf[cmd_offset + 3];
    let addr_offset = cmd_offset + 4;

    let (target_host, header_total_len) = match atyp {
        0x01 => {
            if buf.len() < addr_offset + 4 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(
                buf[addr_offset],
                buf[addr_offset + 1],
                buf[addr_offset + 2],
                buf[addr_offset + 3],
            );
            (ip.to_string(), addr_offset + 4)
        }
        0x02 => {
            if buf.len() < addr_offset + 1 {
                return Ok(None);
            }
            let dlen = buf[addr_offset] as usize;
            if dlen == 0 {
                return Err("Empty domain in VLESS header".to_string());
            }
            if buf.len() < addr_offset + 1 + dlen {
                return Ok(None);
            }
            let dom = std::str::from_utf8(&buf[addr_offset + 1..addr_offset + 1 + dlen])
                .map_err(|_| "Invalid UTF-8 domain in VLESS header".to_string())?
                .to_string();
            (dom, addr_offset + 1 + dlen)
        }
        0x03 => {
            if buf.len() < addr_offset + 16 {
                return Ok(None);
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&buf[addr_offset..addr_offset + 16]);
            (Ipv6Addr::from(raw).to_string(), addr_offset + 16)
        }
        _ => return Err(format!("Unsupported VLESS address type: {atyp}")),
    };

    Ok(Some(VlessRequestHeader {
        version,
        uuid,
        command,
        target_host,
        target_port,
        header_total_len,
    }))
}

pub fn uuid_str_to_bytes(uuid_str: &str) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    let mut byte_idx = 0;
    let mut high_nibble: Option<u8> = None;
    for &b in uuid_str.as_bytes() {
        if b == b'-' {
            continue;
        }
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if let Some(hi) = high_nibble.take() {
            if byte_idx >= 16 {
                return None;
            }
            out[byte_idx] = (hi << 4) | val;
            byte_idx += 1;
        } else {
            high_nibble = Some(val);
        }
    }
    if byte_idx == 16 && high_nibble.is_none() {
        Some(out)
    } else {
        None
    }
}

pub fn find_vless_user_label(state: &AppState, candidate: &[u8; 16]) -> Option<String> {
    state
        .hot_config()
        .lookup_vless_user(candidate)
        .map(str::to_string)
}

pub async fn handle_vless_stream_with_prefix<S>(
    mut stream: S,
    peer: SocketAddr,
    state: Arc<AppState>,
    prefix: &[u8],
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !state.hot_config().vless_enabled {
        return Err("VLESS service is disabled".to_string());
    }

    let mut buf = prefix.to_vec();
    let header_deadline = tokio::time::Instant::now() + VLESS_HEADER_TIMEOUT;
    let hdr = loop {
        if let Some(h) = parse_vless_header(&buf)? {
            break h;
        }
        if buf.len() > 1024 {
            return Err("VLESS header exceeded 1024 bytes".to_string());
        }
        let mut chunk = [0u8; 256];
        let n = tokio::time::timeout_at(header_deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| "VLESS header read timeout".to_string())?
            .map_err(|e| format!("VLESS read error: {e}"))?;
        if n == 0 {
            return Err("EOF while reading VLESS header".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let Some(user_label) = find_vless_user_label(&state, &hdr.uuid) else {
        return Err("Unauthorized VLESS UUID".to_string());
    };

    let initial_payload = &buf[hdr.header_total_len..];

    if hdr.command == 0x02 {
        if state.strict_chaining_enabled() {
            return Err("VLESS UDP blocked under strict upstream chaining".to_string());
        }
        let conn_guard = state.track_connection(peer, "VLESS-UDP", Some(&user_label));
        return handle_vless_udp(
            &mut stream,
            &hdr.target_host,
            hdr.target_port,
            initial_payload,
            &state,
            conn_guard,
        )
        .await;
    }

    let mut outbound = state
        .connect_outbound(&hdr.target_host, hdr.target_port)
        .await
        .map_err(|e| e.to_string())?;

    let conn_guard = state.track_connection(peer, "VLESS", Some(&user_label));

    stream
        .write_all(&[0x00, 0x00])
        .await
        .map_err(|e| format!("VLESS response header write failed: {e}"))?;

    if !initial_payload.is_empty() {
        outbound
            .write_all(initial_payload)
            .await
            .map_err(|e| format!("VLESS initial payload write failed: {e}"))?;
        conn_guard.record_bytes(initial_payload.len() as u64);
    }
    let _ = relay_bidirectional_idle(
        &mut stream,
        &mut outbound,
        DEFAULT_RELAY_IDLE_TIMEOUT,
        state.subscribe_shutdown(),
        std::sync::Arc::clone(&conn_guard.cancel),
        |n| conn_guard.record_bytes(n),
    )
    .await;
    Ok(())
}

pub(crate) async fn bind_vless_udp_full_cone(
    target_host: &str,
    target_port: u16,
    state: &AppState,
) -> Result<(UdpSocket, SocketAddr), crate::outbound::OutboundError> {
    let policy = state.proxy_outbound_policy();
    let addrs = resolve_and_validate(target_host, target_port, policy).await?;
    let mut last_err = None;
    for target_sa in addrs {
        let bind_addr = match target_sa {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        match UdpSocket::bind(bind_addr).await {
            Ok(sock) => return Ok((sock, target_sa)),
            Err(e) => {
                last_err = Some(format!("VLESS UDP bind failed: {e}"));
            }
        }
    }
    Err(crate::outbound::OutboundError::Io(
        last_err.unwrap_or_else(|| "No resolved UDP target".to_string()),
    ))
}

pub(crate) async fn handle_vless_udp<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    initial_payload: &[u8],
    state: &AppState,
    conn_guard: ConnectionGuard,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (udp, target_sa) = bind_vless_udp_full_cone(target_host, target_port, state)
        .await
        .map_err(|e| e.to_string())?;
    handle_vless_udp_with_socket(stream, udp, target_sa, initial_payload, state, conn_guard).await
}

pub(crate) async fn handle_vless_udp_with_socket<S>(
    stream: &mut S,
    udp: UdpSocket,
    target_sa: SocketAddr,
    initial_payload: &[u8],
    state: &AppState,
    conn_guard: ConnectionGuard,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const UPLINK_LIMIT: usize = 131_072;
    if initial_payload.len() > UPLINK_LIMIT {
        return Err("VLESS UDP uplink buffer exceeded 128KiB limit".to_string());
    }
    stream
        .write_all(&[0x00, 0x00])
        .await
        .map_err(|e| format!("VLESS UDP response header write failed: {e}"))?;

    let policy = state.proxy_outbound_policy();
    let mut up_buf = BytesMut::with_capacity(8192.max(initial_payload.len()));
    up_buf.extend_from_slice(initial_payload);

    let mut read_tmp = [0u8; 8192];
    let mut udp_rx = [0u8; 8192];
    let mut reply_frame = BytesMut::with_capacity(8192 + 2);
    let mut shutdown_rx = state.subscribe_shutdown();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        while up_buf.len() >= 2 {
            let pkt_len = u16::from_be_bytes([up_buf[0], up_buf[1]]) as usize;
            if up_buf.len() < 2 + pkt_len {
                break;
            }
            if state.strict_chaining_enabled() {
                return Ok(());
            }
            if pkt_len > 0
                && let Ok(sent) = udp.send_to(&up_buf[2..2 + pkt_len], target_sa).await
            {
                conn_guard.record_bytes(sent as u64);
            }
            if up_buf.len() == 2 + pkt_len {
                up_buf.clear();
            } else {
                up_buf.advance(2 + pkt_len);
            }
        }

        let sleep = tokio::time::sleep(VLESS_UDP_IDLE_TIMEOUT);
        tokio::pin!(sleep);

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = conn_guard.cancel.notified() => {
                break;
            }
            _ = &mut sleep => break,
            res = stream.read(&mut read_tmp) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if up_buf.len() + n > UPLINK_LIMIT {
                            return Err("VLESS UDP uplink buffer exceeded 128KiB limit".to_string());
                        }
                        up_buf.extend_from_slice(&read_tmp[..n]);
                    }
                }
            }
            res = udp.recv_from(&mut udp_rx) => {
                match res {
                    Ok((rn, src)) if rn > 0 && rn <= u16::MAX as usize => {
                        if !is_ip_allowed_by_policy(src.ip(), policy) {
                            continue;
                        }
                        reply_frame.clear();
                        reply_frame.extend_from_slice(&(rn as u16).to_be_bytes());
                        reply_frame.extend_from_slice(&udp_rx[..rn]);
                        if stream.write_all(&reply_frame).await.is_err() {
                            break;
                        }
                        conn_guard.record_bytes(rn as u64);
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                }
            }
        }
    }

    Ok(())
}
