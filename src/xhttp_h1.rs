use crate::http_proxy::ParsedHttp1Request;
use crate::state::AppState;
use crate::xhttp::{await_packet_up_response, await_stream_up_handshake, wait_packet_slot_space};
use crate::xhttp_parse::{XhttpEndpointKind, parse_xhttp_request};
use crate::xhttp_session::{
    DownlinkTransport, MAX_PACKET_UP_BODY_BYTES, StreamUpBody, XhttpSession,
};
use bytes::{Bytes, BytesMut};
use http::{Method, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

const H1_BODY_READ_TIMEOUT: Duration = Duration::from_secs(20);

async fn write_h1_status<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: StatusCode,
    allow: Option<&'static str>,
) -> Result<(), String> {
    let reason = status.canonical_reason().unwrap_or("Status");
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\
         Connection: close\r\n",
        status.as_u16()
    );
    if let Some(a) = allow {
        head.push_str(&format!("Allow: {a}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes())
        .await
        .map_err(|e| format!("XHTTP H1 write error: {e}"))?;
    let _ = w.flush().await;
    let _ = w.shutdown().await;
    Ok(())
}

pub async fn handle_http1_xhttp<S>(
    mut stream: S,
    peer: SocketAddr,
    req: &ParsedHttp1Request,
    leftover: &[u8],
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !state.hot_config().vless_enabled {
        let _ = write_h1_status(&mut stream, StatusCode::SERVICE_UNAVAILABLE, None).await;
        return Err("VLESS service is disabled".to_string());
    }
    let Ok(method) = Method::from_bytes(req.method.as_bytes()) else {
        let _ = write_h1_status(&mut stream, StatusCode::BAD_REQUEST, None).await;
        return Err("Invalid HTTP method".to_string());
    };
    match parse_xhttp_request(&method, &req.target, req.headers.as_slice()) {
        XhttpEndpointKind::StreamOne => {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                      Cache-Control: no-store\r\nX-Accel-Buffering: no\r\n\
                      Connection: close\r\n\r\n",
                )
                .await
                .map_err(|e| format!("XHTTP HTTP/1.1 200 write error: {e}"))?;
            crate::vless::handle_vless_stream_with_prefix(stream, peer, state, leftover).await
        }
        XhttpEndpointKind::SplitDownlink { session_id } => {
            handle_h1_split_downlink(&session_id, stream, peer, state).await
        }
        XhttpEndpointKind::StreamUpUplink { session_id } => {
            handle_h1_stream_up(&session_id, stream, peer, req, leftover, state).await
        }
        XhttpEndpointKind::PacketUpUplink { session_id, seq } => {
            handle_h1_packet_up(&session_id, seq, stream, peer, req, leftover, state).await
        }
        XhttpEndpointKind::MethodNotAllowed { allow, detail } => {
            let _ = write_h1_status(&mut stream, StatusCode::METHOD_NOT_ALLOWED, Some(allow)).await;
            Err(detail)
        }
        XhttpEndpointKind::Invalid(detail) => {
            let _ = write_h1_status(&mut stream, StatusCode::BAD_REQUEST, None).await;
            Err(detail)
        }
    }
}

async fn handle_h1_split_downlink<S: AsyncRead + AsyncWrite + Unpin>(
    session_id: &str,
    stream: S,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let (mut r, mut w) = tokio::io::split(stream);
    let (session, _) = match state.xhttp_sessions.get_or_create(session_id, peer, &state) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_h1_status(&mut w, e.status_code(), None).await;
            return Err(e.message().to_string());
        }
    };
    if let Err(code) = session.try_claim_downlink() {
        let _ = write_h1_status(&mut w, code, None).await;
        return Err(format!("XHTTP H1 downlink claim failed: {code}"));
    }
    if let Err(e) = w
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
              Cache-Control: no-store\r\nX-Accel-Buffering: no\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await
    {
        session.close();
        state.xhttp_sessions.remove_session(&session);
        return Err(format!("XHTTP H1 downlink header write failed: {e}"));
    }
    let _ = w.flush().await;
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    if let Err(code) = session.attach_downlink(DownlinkTransport::H1(tx)) {
        session.close();
        state.xhttp_sessions.remove_session(&session);
        return Err(format!("XHTTP H1 downlink attach failed: {code}"));
    }

    let mut shutdown_rx = state.subscribe_shutdown();
    let mut clean_eof = false;
    let mut discard = [0u8; 64];
    loop {
        let cancel_notified = session.cancel_notified();
        if session.is_closed() {
            break;
        }
        tokio::pin!(cancel_notified);
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut cancel_notified => break,
            rres = r.read(&mut discard) => match rres {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            },
            item = rx.recv() => match item {
                Some(chunk) => {
                    if chunk.is_empty() {
                        clean_eof = true;
                        break;
                    }
                    let hdr = format!("{:x}\r\n", chunk.len());
                    if session.bounded_io(async {
                        w.write_all(hdr.as_bytes()).await?;
                        w.write_all(&chunk).await?;
                        w.write_all(b"\r\n").await?;
                        w.flush().await
                    }).await.is_none() {
                        break;
                    }
                }
                None => break,
            }
        }
    }
    drop(rx);
    if clean_eof {
        tokio::time::timeout(session.idle_timeout(), async {
            w.write_all(b"0\r\n\r\n").await?;
            w.flush().await
        })
        .await
        .map_err(|_| "Downlink close timed out".to_string())?
        .map_err(|e| e.to_string())?;
    } else {
        session.close();
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), w.shutdown()).await;
    Ok(())
}

async fn handle_h1_stream_up<S: AsyncRead + AsyncWrite + Unpin>(
    session_id: &str,
    stream: S,
    peer: SocketAddr,
    _req: &ParsedHttp1Request,
    leftover: &[u8],
    state: Arc<AppState>,
) -> Result<(), String> {
    let (mut r, mut w) = tokio::io::split(stream);
    let (session, _) = match state.xhttp_sessions.get_or_create(session_id, peer, &state) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_h1_status(&mut w, e.status_code(), None).await;
            return Err(e.message().to_string());
        }
    };
    let mut handshake_rx = session.subscribe_handshake();
    let mut done_rx = session.subscribe_stream_up_done();
    let (tx, rx) = mpsc::channel::<Result<Bytes, String>>(32);
    let initial = match session.charge_stream(Bytes::copy_from_slice(leftover)) {
        Ok(data) => data,
        Err(code) => {
            let _ = write_h1_status(&mut w, code, None).await;
            return Err("Stream queue full".into());
        }
    };
    if let Err(code) = session.attach_stream_up(StreamUpBody::H1 { initial, rx }) {
        let _ = write_h1_status(&mut w, code, None).await;
        return Err(format!("XHTTP H1 stream-up rejected: {code}"));
    }

    let mut buf = [0u8; 8192];
    let mut sent_ok = false;
    let mut shutdown_rx = state.subscribe_shutdown();
    loop {
        let hs_opt = *handshake_rx.borrow();
        if !sent_ok && let Some(res) = hs_opt {
            match res {
                Ok(()) => {
                    w.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                          Cache-Control: no-store\r\nX-Accel-Buffering: no\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await
                    .map_err(|e| format!("XHTTP H1 stream-up 200 write failed: {e}"))?;
                    let _ = w.flush().await;
                    sent_ok = true;
                }
                Err(code) => {
                    let _ = write_h1_status(&mut w, code, None).await;
                    return Err(format!("XHTTP H1 stream-up handshake failed: {code}"));
                }
            }
        }
        if *done_rx.borrow() || session.is_closed() {
            break;
        }
        let cancel_notified = session.cancel_notified();
        if session.is_closed() {
            break;
        }
        tokio::pin!(cancel_notified);
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut cancel_notified => break,
            _ = done_rx.changed(), if sent_ok => {}
            _ = handshake_rx.changed(), if !sent_ok => {}
            read_res = r.read(&mut buf) => match read_res {
                Ok(0) => break,
                Ok(n) => {
                    let Ok(data) = session.charge_stream(Bytes::copy_from_slice(&buf[..n])) else {
                        session.close();
                        if !sent_ok {let _ = write_h1_status(&mut w,StatusCode::TOO_MANY_REQUESTS,None).await;}
                        return Err("Stream queue full".into());
                    };
                    if session.bounded_io(tx.send(Ok(data))).await.is_none() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.try_send(Err(format!("XHTTP H1 stream-up read error: {e}")));
                    break;
                }
            }
        }
    }
    drop(tx);
    if !sent_ok {
        let code = await_stream_up_handshake(&session, &mut handshake_rx, &state)
            .await
            .err()
            .unwrap_or(StatusCode::OK);
        let _ = write_h1_status(&mut w, code, None).await;
    } else {
        let _ = w.shutdown().await;
    }
    Ok(())
}

async fn handle_h1_packet_up<S: AsyncRead + AsyncWrite + Unpin>(
    session_id: &str,
    seq: u64,
    mut stream: S,
    peer: SocketAddr,
    req: &ParsedHttp1Request,
    leftover: &[u8],
    state: Arc<AppState>,
) -> Result<(), String> {
    let (session, _) = match state.xhttp_sessions.get_or_create(session_id, peer, &state) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_h1_status(&mut stream, e.status_code(), None).await;
            return Err(e.message().to_string());
        }
    };
    let mut slot = match session.reserve_packet_slot(seq) {
        Ok(s) => s,
        Err(code) => {
            let _ = write_h1_status(&mut stream, code, None).await;
            return Err(format!("XHTTP H1 packet-up seq {seq} rejected: {code}"));
        }
    };
    let mut handshake_rx = session.subscribe_handshake();
    let closed = session.cancel_notified();
    if session.is_closed() {
        return Err("Session closed".into());
    }
    let body = tokio::select! {
        _ = closed => Err(StatusCode::GONE),
        result = read_h1_packet_body(&session,&mut slot,&mut stream,req,leftover,&state) => result,
    };
    let pkt = match body {
        Ok(b) => b,
        Err(code) => {
            drop(slot);
            let _ = write_h1_status(&mut stream, code, None).await;
            return Err(format!(
                "XHTTP H1 packet-up body failed on seq {seq}: {code}"
            ));
        }
    };
    let is_empty = pkt.is_empty();
    if let Err(code) = slot.commit(pkt) {
        let _ = write_h1_status(&mut stream, code, None).await;
        return Err(format!(
            "XHTTP H1 packet-up commit failed on seq {seq}: {code}"
        ));
    }

    let status =
        match await_packet_up_response(&session, seq, is_empty, &mut handshake_rx, &state).await {
            Ok(()) => StatusCode::OK,
            Err(code) => code,
        };
    write_h1_status(&mut stream, status, None).await?;
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(format!("XHTTP H1 packet-up seq {seq} failed: {status}"))
    }
}

async fn read_h1_packet_body<S: AsyncRead + Unpin>(
    session: &XhttpSession,
    slot: &mut crate::xhttp_session::PacketSlotGuard,
    stream: &mut S,
    req: &ParsedHttp1Request,
    leftover: &[u8],
    state: &AppState,
) -> Result<Bytes, StatusCode> {
    if req
        .header("Transfer-Encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"))
    {
        return read_h1_chunked_body(session, slot, stream, leftover, state).await;
    }
    if let Some(cl_raw) = req.header("Content-Length") {
        let len = cl_raw
            .trim()
            .parse::<usize>()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if len > MAX_PACKET_UP_BODY_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let deadline = tokio::time::Instant::now() + H1_BODY_READ_TIMEOUT;
        wait_packet_slot_space(session, slot, len, state, deadline).await?;
        let mut buf = BytesMut::with_capacity(len);
        let initial_take = len.min(leftover.len());
        if initial_take > 0 {
            buf.extend_from_slice(&leftover[..initial_take]);
        }
        while buf.len() < len {
            let mut chunk = [0u8; 8192];
            let need = (len - buf.len()).min(chunk.len());
            let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..need]))
                .await
                .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            if n == 0 {
                return Err(StatusCode::BAD_REQUEST);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        return Ok(buf.freeze());
    }
    if leftover.len() > MAX_PACKET_UP_BODY_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if !leftover.is_empty() {
        wait_packet_slot_space(
            session,
            slot,
            leftover.len(),
            state,
            tokio::time::Instant::now() + H1_BODY_READ_TIMEOUT,
        )
        .await?;
    }
    Ok(Bytes::copy_from_slice(leftover))
}

async fn read_h1_chunked_body<S: AsyncRead + Unpin>(
    session: &XhttpSession,
    slot: &mut crate::xhttp_session::PacketSlotGuard,
    stream: &mut S,
    leftover: &[u8],
    state: &AppState,
) -> Result<Bytes, StatusCode> {
    let mut raw = BytesMut::from(leftover);
    let mut out = BytesMut::new();
    let deadline = tokio::time::Instant::now() + H1_BODY_READ_TIMEOUT;
    loop {
        let Some(crlf) = raw.windows(2).position(|w| w == b"\r\n") else {
            if raw.len() >= 8192 {
                return Err(StatusCode::BAD_REQUEST);
            }
            read_more_h1(&mut raw, stream, deadline).await?;
            continue;
        };
        if crlf > 8192 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let size_line = std::str::from_utf8(&raw[..crlf]).map_err(|_| StatusCode::BAD_REQUEST)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| StatusCode::BAD_REQUEST)?;
        let _ = raw.split_to(crlf + 2);
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_PACKET_UP_BODY_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        wait_packet_slot_space(session, slot, chunk_len, state, deadline).await?;
        let mut remaining = chunk_len;
        while remaining > 0 {
            if raw.is_empty() {
                read_more_h1(&mut raw, stream, deadline).await?;
            }
            let n = remaining.min(raw.len());
            out.extend_from_slice(&raw.split_to(n));
            remaining -= n;
        }
        while raw.len() < 2 {
            read_more_h1(&mut raw, stream, deadline).await?;
        }
        if &raw[..2] != b"\r\n" {
            return Err(StatusCode::BAD_REQUEST);
        }
        let _ = raw.split_to(2);
    }
    Ok(out.freeze())
}

async fn read_more_h1<S: AsyncRead + Unpin>(
    buf: &mut BytesMut,
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<(), StatusCode> {
    if buf.len() > MAX_PACKET_UP_BODY_BYTES + 64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut tmp = [0u8; 8192];
    let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if n == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    buf.extend_from_slice(&tmp[..n]);
    Ok(())
}
