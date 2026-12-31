use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, RELAY_BUFFER_BYTES};
use crate::state::AppState;
use crate::vless::{find_vless_user_label, handle_vless_udp, parse_vless_header};
use crate::xhttp::{open_h2_streaming_ok, send_h2_data_backpressured, send_h2_empty};
use bytes::{Bytes, BytesMut};
use http::{Request, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const H2_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn handle_h2_stream_one(
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let mut body = req.into_body();
    let mut first_buf = Vec::with_capacity(256);
    let header_deadline = tokio::time::Instant::now() + H2_HEADER_READ_TIMEOUT;
    let hdr = loop {
        match parse_vless_header(&first_buf) {
            Ok(Some(h)) => break h,
            Ok(None) => {}
            Err(e) => {
                let _ = send_h2_empty(respond, StatusCode::BAD_REQUEST, None);
                return Err(e);
            }
        }
        if first_buf.len() > 1024 {
            let _ = send_h2_empty(respond, StatusCode::BAD_REQUEST, None);
            return Err("XHTTP VLESS header exceeded 1024 bytes".to_string());
        }
        match tokio::time::timeout_at(header_deadline, body.data()).await {
            Ok(Some(Ok(data))) => {
                let _ = body.flow_control().release_capacity(data.len());
                first_buf.extend_from_slice(&data);
            }
            Ok(Some(Err(e))) => return Err(format!("H2 XHTTP data error: {e}")),
            Ok(None) => {
                let _ = send_h2_empty(respond, StatusCode::BAD_REQUEST, None);
                return Err("EOF before complete VLESS header in XHTTP stream".to_string());
            }
            Err(_) => return Err("Timed out reading XHTTP VLESS header".to_string()),
        }
    };

    let Some(user_label) = find_vless_user_label(&state, &hdr.uuid) else {
        let _ = send_h2_empty(respond, StatusCode::FORBIDDEN, None);
        return Err("Unauthorized VLESS XHTTP UUID".to_string());
    };

    if hdr.command == 0x02 {
        if state.strict_chaining_enabled() {
            let _ = send_h2_empty(respond, StatusCode::FORBIDDEN, None);
            return Err("VLESS XHTTP UDP blocked under strict upstream chaining".to_string());
        }
        let mut send = open_h2_streaming_ok(respond)?;
        let (bridge_io, mut vless_io) = tokio::io::duplex(65_536);
        let (mut app_r, mut app_w) = tokio::io::split(bridge_io);
        let up_task = crate::OwnedTask::spawn(async move {
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
                if app_w.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = app_w.shutdown().await;
        });
        let mut down_task = crate::OwnedTask::spawn(async move {
            let mut rbuf = BytesMut::with_capacity(RELAY_BUFFER_BYTES * 2);
            loop {
                if rbuf.capacity() < RELAY_BUFFER_BYTES {
                    rbuf.reserve(RELAY_BUFFER_BYTES);
                }
                match app_r.read_buf(&mut rbuf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let chunk = rbuf.split().freeze();
                        if send_h2_data_backpressured(&mut send, chunk, false)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_h2_data_backpressured(&mut send, Bytes::new(), true).await;
        });
        let conn_guard = state.track_connection(peer, "VLESS-XHTTP-UDP", Some(&user_label));
        let init_payload = &first_buf[hdr.header_total_len..];
        let res = handle_vless_udp(
            &mut vless_io,
            &hdr.target_host,
            hdr.target_port,
            init_payload,
            &state,
            conn_guard,
        )
        .await;
        drop(vless_io);
        up_task.abort();
        let _ = up_task.await;
        if tokio::time::timeout(Duration::from_secs(2), &mut down_task)
            .await
            .is_err()
        {
            down_task.abort();
            let _ = down_task.await;
        }
        return res;
    }

    if hdr.command != 0x01 {
        let _ = send_h2_empty(respond, StatusCode::NOT_IMPLEMENTED, None);
        return Err("Unsupported VLESS command in XHTTP stream".to_string());
    }

    let mut outbound = match state
        .connect_outbound(&hdr.target_host, hdr.target_port)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            let _ = send_h2_empty(respond, e.http_status_code(), None);
            return Err(e.to_string());
        }
    };

    let conn_guard = Arc::new(state.track_connection(peer, "VLESS-XHTTP", Some(&user_label)));
    let mut send = open_h2_streaming_ok(respond)?;
    send_h2_data_backpressured(&mut send, Bytes::from_static(&[0x00, 0x00]), false).await?;

    let initial_payload = &first_buf[hdr.header_total_len..];
    if !initial_payload.is_empty() {
        tokio::time::timeout(
            DEFAULT_RELAY_IDLE_TIMEOUT,
            outbound.write_all(initial_payload),
        )
        .await
        .map_err(|_| "Initial payload timed out")?
        .map_err(|e| format!("XHTTP initial payload write failed: {e}"))?;
        conn_guard.record_bytes(initial_payload.len() as u64);
    }
    crate::xhttp::relay_h2_tcp(body, send, outbound, &state, &conn_guard).await;
    Ok(())
}
