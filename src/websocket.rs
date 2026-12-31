use crate::crypto::sha1_rfc6455_only;
use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, RELAY_BUFFER_BYTES};
use crate::state::AppState;
use crate::vless;
use base64::Engine;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_WS_FRAME_BYTES: usize = 1_048_576;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub fn compute_ws_accept_key(sec_ws_key: &str) -> String {
    let mut input = String::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.push_str(sec_ws_key.trim());
    input.push_str(WS_GUID);
    let digest = sha1_rfc6455_only(input.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

pub fn unmask_websocket_payload(payload: &mut [u8], mask_key: [u8; 4]) {
    let mask_u64 = u64::from_ne_bytes([
        mask_key[0],
        mask_key[1],
        mask_key[2],
        mask_key[3],
        mask_key[0],
        mask_key[1],
        mask_key[2],
        mask_key[3],
    ]);
    let (chunks, remainder) = payload.as_chunks_mut::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk);
        *chunk = (word ^ mask_u64).to_ne_bytes();
    }
    for (i, b) in remainder.iter_mut().enumerate() {
        *b ^= mask_key[i & 3];
    }
}

pub fn encode_ws_server_frame_into(opcode: u8, payload: &[u8], frame: &mut Vec<u8>) {
    frame.clear();
    let len = payload.len();
    frame.reserve(10 + len);
    frame.push(0x80 | (opcode & 0x0F));
    if len <= 125 {
        frame.push(len as u8);
    } else if len <= 65_535 {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
}

pub fn encode_ws_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    encode_ws_server_frame_into(opcode, payload, &mut frame);
    frame
}

pub async fn read_ws_client_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
    payload: &mut Vec<u8>,
) -> Result<Option<u8>, String> {
    payload.clear();
    let mut hdr = [0u8; 2];
    if !read_exact_with_prebuf(reader, prebuf, &mut hdr).await? {
        return Ok(None);
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    if !masked {
        return Err("RFC 6455 violation: client WebSocket frame must be masked".to_string());
    }
    let len7 = hdr[1] & 0x7F;
    let payload_len = match len7 {
        126 => {
            let mut b = [0u8; 2];
            if !read_exact_with_prebuf(reader, prebuf, &mut b).await? {
                return Ok(None);
            }
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            if !read_exact_with_prebuf(reader, prebuf, &mut b).await? {
                return Ok(None);
            }
            let raw = u64::from_be_bytes(b);
            if raw > MAX_WS_FRAME_BYTES as u64 {
                return Err("WebSocket frame exceeded 1 MiB limit".to_string());
            }
            raw as usize
        }
        small => small as usize,
    };
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err("WebSocket frame exceeded 1 MiB limit".to_string());
    }
    let mut mask = [0u8; 4];
    if !read_exact_with_prebuf(reader, prebuf, &mut mask).await? {
        return Ok(None);
    }
    if payload_len > 0 {
        payload.resize(payload_len, 0);
        if !read_exact_with_prebuf(reader, prebuf, payload).await? {
            payload.clear();
            return Ok(None);
        }
        unmask_websocket_payload(payload, mask);
    }
    Ok(Some(opcode))
}

pub async fn read_exact_with_prebuf<R: AsyncRead + Unpin>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
    dst: &mut [u8],
) -> Result<bool, String> {
    let mut filled = 0usize;
    if !prebuf.is_empty() {
        let take = prebuf.len().min(dst.len());
        dst[..take].copy_from_slice(&prebuf[..take]);
        prebuf.drain(..take);
        filled += take;
    }
    while filled < dst.len() {
        let n = reader
            .read(&mut dst[filled..])
            .await
            .map_err(|e| format!("WebSocket read error: {e}"))?;
        if n == 0 {
            return if filled == 0 {
                Ok(false)
            } else {
                Err("Unexpected EOF mid-WebSocket frame".to_string())
            };
        }
        filled += n;
    }
    Ok(true)
}

pub async fn serve_websocket_tunnel<S>(
    mut stream: S,
    peer: SocketAddr,
    ws_key: &str,
    leftover: &[u8],
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if !state.hot_config().vless_enabled {
        let _ = stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\n\
                  Content-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            )
            .await;
        return Err("VLESS service is disabled".to_string());
    }

    let accept = compute_ws_accept_key(ws_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| format!("WebSocket 101 write failed: {e}"))?;

    let (ws_bridge_io, vless_io) = tokio::io::duplex(65_536);
    let (mut ws_read, mut ws_write) = tokio::io::split(stream);
    let (mut app_read, mut app_write) = tokio::io::split(ws_bridge_io);
    let mut prebuf = leftover.to_vec();
    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);

    let mut rx_shutdown = state.subscribe_shutdown();
    let receive = async move {
        let mut payload = Vec::with_capacity(4096);
        loop {
            if *rx_shutdown.borrow() {
                break;
            }
            let sleep = tokio::time::sleep(DEFAULT_RELAY_IDLE_TIMEOUT);
            tokio::pin!(sleep);
            let frame_res = tokio::select! {
                _ = rx_shutdown.changed() => {
                    if *rx_shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                _ = &mut sleep => break,
                res = read_ws_client_frame(&mut ws_read, &mut prebuf, &mut payload) => res,
            };
            let Ok(Some(opcode)) = frame_res else { break };
            match opcode {
                0x00..=0x02 => {
                    if !payload.is_empty() && app_write.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                0x08 => break,
                0x09 => {
                    let _ = pong_tx.try_send(encode_ws_server_frame(0x0A, &payload));
                }
                0x0A => {}
                _ => break,
            }
            if payload.capacity() > 65_536 {
                payload.clear();
                payload.shrink_to(16_384);
            }
        }
        let _ = app_write.shutdown().await;
    };

    let mut tx_shutdown = state.subscribe_shutdown();
    let transmit = async move {
        let mut out_buf = vec![0u8; RELAY_BUFFER_BYTES];
        let mut frame_buf = Vec::with_capacity(10 + RELAY_BUFFER_BYTES);
        loop {
            if *tx_shutdown.borrow() {
                break;
            }
            let sleep = tokio::time::sleep(DEFAULT_RELAY_IDLE_TIMEOUT);
            tokio::pin!(sleep);
            tokio::select! {
                _ = tx_shutdown.changed() => {
                    if *tx_shutdown.borrow() {
                        break;
                    }
                }
                _ = &mut sleep => break,
                Some(ctrl_frame) = pong_rx.recv() => {
                    if ws_write.write_all(&ctrl_frame).await.is_err() {
                        break;
                    }
                }
                res = app_read.read(&mut out_buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            encode_ws_server_frame_into(0x08, &[], &mut frame_buf);
                            let _ = ws_write.write_all(&frame_buf).await;
                            let _ = ws_write.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            encode_ws_server_frame_into(0x02, &out_buf[..n], &mut frame_buf);
                            if ws_write.write_all(&frame_buf).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    };

    tokio::pin!(transmit);
    let result = tokio::select! {
        result = vless::handle_vless_stream_with_prefix(vless_io, peer, state, &[]) => result,
        () = receive => Ok(()),
        () = &mut transmit => return Ok(()),
    };
    tokio::time::timeout(Duration::from_secs(2), transmit)
        .await
        .map_err(|_| "WebSocket close timed out".to_string())?;
    result
}
