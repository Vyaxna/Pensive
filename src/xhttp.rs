use crate::outbound::DEFAULT_CONNECT_TIMEOUT;
use crate::panel;
use crate::state::AppState;
use crate::trusttunnel;
use crate::xhttp_h1::handle_http1_xhttp as handle_h1_dispatch;
use crate::xhttp_parse::{XhttpEndpointKind, is_xhttp_path_str, parse_xhttp_request};
use crate::xhttp_session::{DownlinkTransport, StreamUpBody, XhttpSession};
use crate::xhttp_stream_one::handle_h2_stream_one;
use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

const H2_PACKET_BODY_TIMEOUT: Duration = Duration::from_secs(20);

pub async fn send_h2_data_backpressured(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<(), String> {
    if data.is_empty() {
        if end_stream {
            send.send_data(Bytes::new(), true)
                .map_err(|e| format!("H2 end_stream send failed: {e}"))?;
        }
        return Ok(());
    }

    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = match poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(n)) if n > 0 => n,
            Some(Ok(_)) => return Err("H2 stream returned zero capacity".to_string()),
            Some(Err(e)) => return Err(format!("H2 capacity error: {e}")),
            None => return Err("H2 stream closed before capacity granted".to_string()),
        };
        let chunk = data.split_to(cap.min(data.len()));
        let is_last = end_stream && data.is_empty();
        send.send_data(chunk, is_last)
            .map_err(|e| format!("H2 send_data failed: {e}"))?;
    }
    Ok(())
}

pub(crate) async fn relay_h2_tcp(
    mut body: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
    outbound: crate::download::DownloadStream,
    state: &AppState,
    guard: &crate::state::ConnectionGuard,
) {
    use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, RELAY_BUFFER_BYTES};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Instant, sleep_until};

    let (mut reader, mut writer) = tokio::io::split(outbound);
    let mut shutdown = state.subscribe_shutdown();
    let progress = parking_lot::Mutex::new((Instant::now(), 0u64));
    let record = |n: usize| {
        if n != 0 {
            let mut progress = progress.lock();
            progress.0 = Instant::now();
            progress.1 += n as u64;
            if progress.1 >= 65_536 {
                guard.record_bytes(std::mem::take(&mut progress.1));
            }
        }
    };
    let upload = async {
        while let Some(data) = body.data().await {
            let Ok(data) = data else {
                return false;
            };
            if writer.write_all(&data).await.is_err() {
                return false;
            }
            record(data.len());
            if body.flow_control().release_capacity(data.len()).is_err() {
                return false;
            }
        }
        writer.shutdown().await.is_ok()
    };
    let download = async {
        let mut buf = BytesMut::with_capacity(RELAY_BUFFER_BYTES * 2);
        loop {
            buf.reserve(RELAY_BUFFER_BYTES);
            let n = tokio::select! {
                _ = poll_fn(|cx| send.poll_reset(cx)) => return,
                result = reader.read_buf(&mut buf) => match result {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                }
            };
            if send_h2_data_backpressured(&mut send, buf.split().freeze(), false)
                .await
                .is_err()
            {
                return;
            }
            record(n);
        }
    };
    let idle = async {
        loop {
            let last = progress.lock().0;
            sleep_until(last + DEFAULT_RELAY_IDLE_TIMEOUT).await;
            if progress.lock().0 == last {
                return;
            }
        }
    };
    let relay = async {
        tokio::pin!(download);
        tokio::select! {
            ok = upload => if ok { download.await; },
            _ = &mut download => {}
        }
    };
    tokio::select! {
        _ = shutdown.changed() => {},
        _ = guard.cancel.notified() => {},
        _ = idle => {},
        _ = relay => {},
    }
    guard.record_bytes(progress.into_inner().1);
    let _ = send.send_data(Bytes::new(), true);
}

pub async fn serve_h2_multiplexed<S>(
    io: S,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2_conn = h2::server::Builder::new()
        .initial_window_size(if state.low_resource {
            131_072
        } else {
            1_048_576
        })
        .initial_connection_window_size(if state.low_resource {
            524_288
        } else {
            2_097_152
        })
        .max_concurrent_streams(if state.low_resource { 32 } else { 256 })
        .max_frame_size(16_384)
        .max_header_list_size(32_768)
        .max_pending_accept_reset_streams(32)
        .max_local_error_reset_streams(Some(64))
        .handshake(io)
        .await
        .map_err(|e| format!("H2 server handshake error: {e}"))?;

    let mut shutdown_rx = state.subscribe_shutdown();
    let mut streams = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    h2_conn.graceful_shutdown();
                    break;
                }
            }
            done = streams.join_next(), if !streams.is_empty() => {
                if let Some(Err(_)) = done {
                    tracing::warn!("HTTP/2 worker stopped");
                }
            }
            next = h2_conn.accept() => {
                let Some(result) = next else { break };
                let (req, respond) = match result {
                    Ok(pair) => pair,
                    Err(_) => {
                        tracing::debug!("H2 stream accept ended");
                        break;
                    }
                };
                let Some(stream_permit) = state.try_acquire_stream_permit() else {
                    let _ = send_h2_empty(respond, StatusCode::SERVICE_UNAVAILABLE, None);
                    continue;
                };
                let st = Arc::clone(&state);
                let task_guard = st.enter_task();
                streams.spawn(async move {
                    let _task_guard = task_guard;
                    let _stream_permit = stream_permit;
                    if req.method() == Method::CONNECT {
                        let _ =
                            trusttunnel::handle_trusttunnel_h2_stream(req, respond, peer, st).await;
                    } else if is_xhttp_request(&req, &st) {
                        let _ = handle_xhttp_h2_stream(req, respond, peer, st).await;
                    } else {
                        let _ = panel::handle_panel_h2_request(req, respond, peer, st).await;
                    }
                });
            }
        }
    }
    streams.shutdown().await;
    Ok(())
}

pub fn is_xhttp_request<B>(req: &Request<B>, _state: &AppState) -> bool {
    let pq = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path(), |pq| pq.as_str());
    is_xhttp_path_str(pq)
}

pub(crate) fn send_h2_empty(
    mut respond: h2::server::SendResponse<Bytes>,
    status: StatusCode,
    allow: Option<&'static str>,
) -> Result<(), String> {
    let mut builder = Response::builder()
        .status(status)
        .header("cache-control", "no-store");
    if let Some(a) = allow {
        builder = builder.header("allow", a);
    }
    let resp = builder.body(()).map_err(|e| e.to_string())?;
    let _ = respond.send_response(resp, true);
    Ok(())
}

pub(crate) fn open_h2_streaming_ok(
    mut respond: h2::server::SendResponse<Bytes>,
) -> Result<h2::SendStream<Bytes>, String> {
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .header("x-accel-buffering", "no")
        .body(())
        .map_err(|e| e.to_string())?;
    respond
        .send_response(resp, false)
        .map_err(|e| format!("XHTTP send_response failed: {e}"))
}

async fn handle_xhttp_h2_stream(
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    if !state.hot_config().vless_enabled {
        let _ = send_h2_empty(respond, StatusCode::SERVICE_UNAVAILABLE, None);
        return Err("VLESS XHTTP service is disabled".to_string());
    }
    let pq = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path(), |pq| pq.as_str());
    match parse_xhttp_request(req.method(), pq, req.headers()) {
        XhttpEndpointKind::StreamOne => handle_h2_stream_one(req, respond, peer, state).await,
        XhttpEndpointKind::SplitDownlink { session_id } => {
            handle_h2_split_downlink(&session_id, respond, peer, state).await
        }
        XhttpEndpointKind::StreamUpUplink { session_id } => {
            handle_h2_stream_up(&session_id, req, respond, peer, state).await
        }
        XhttpEndpointKind::PacketUpUplink { session_id, seq } => {
            handle_h2_packet_up(&session_id, seq, req, respond, peer, state).await
        }
        XhttpEndpointKind::MethodNotAllowed { allow, detail } => {
            let _ = send_h2_empty(respond, StatusCode::METHOD_NOT_ALLOWED, Some(allow));
            Err(detail)
        }
        XhttpEndpointKind::Invalid(detail) => {
            let _ = send_h2_empty(respond, StatusCode::BAD_REQUEST, None);
            Err(detail)
        }
    }
}

async fn handle_h2_split_downlink(
    session_id: &str,
    respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let (session, _) = match state.xhttp_sessions.get_or_create(session_id, peer, &state) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = send_h2_empty(respond, e.status_code(), None);
            return Err(e.message().to_string());
        }
    };
    if let Err(code) = session.try_claim_downlink() {
        let _ = send_h2_empty(respond, code, None);
        return Err(format!("XHTTP downlink claim failed: {code}"));
    }
    let send = match open_h2_streaming_ok(respond) {
        Ok(s) => s,
        Err(e) => {
            session.close();
            state.xhttp_sessions.remove_session(&session);
            return Err(e);
        }
    };
    if let Err(code) = session.attach_downlink(DownlinkTransport::H2(send)) {
        session.close();
        state.xhttp_sessions.remove_session(&session);
        return Err(format!("XHTTP downlink attach failed: {code}"));
    }
    Ok(())
}

async fn handle_h2_stream_up(
    session_id: &str,
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let (session, _) = match state.xhttp_sessions.get_or_create(session_id, peer, &state) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = send_h2_empty(respond, e.status_code(), None);
            return Err(e.message().to_string());
        }
    };
    let mut handshake_rx = session.subscribe_handshake();
    let mut done_rx = session.subscribe_stream_up_done();
    if let Err(code) = session.attach_stream_up(StreamUpBody::H2(req.into_body())) {
        let _ = send_h2_empty(respond, code, None);
        return Err(format!("XHTTP stream-up attach rejected: {code}"));
    }

    if let Err(code) = await_stream_up_handshake(&session, &mut handshake_rx, &state).await {
        let _ = send_h2_empty(respond, code, None);
        return Err(format!("XHTTP stream-up handshake failed: {code}"));
    }
    let mut send = open_h2_streaming_ok(respond)?;
    let mut shutdown_rx = state.subscribe_shutdown();
    loop {
        if *done_rx.borrow() || session.is_closed() {
            break;
        }
        let cancel_notified = session.cancel_notified();
        tokio::pin!(cancel_notified);
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut cancel_notified => break,
            _ = poll_fn(|cx| send.poll_reset(cx)) => {
                session.close();
                break;
            }
            _res = done_rx.changed() => {
                if *done_rx.borrow() {
                    break;
                }
            }
        }
    }
    let _ = send_h2_data_backpressured(&mut send, Bytes::new(), true).await;
    Ok(())
}

async fn handle_h2_packet_up(
    session_id: &str,
    seq: u64,
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let (session, _) = match state.xhttp_sessions.get_or_create(session_id, peer, &state) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = send_h2_empty(respond, e.status_code(), None);
            return Err(e.message().to_string());
        }
    };
    let mut slot = match session.reserve_packet_slot(seq) {
        Ok(s) => s,
        Err(code) => {
            let _ = send_h2_empty(respond, code, None);
            return Err(format!("XHTTP packet-up seq {seq} rejected: {code}"));
        }
    };
    let mut handshake_rx = session.subscribe_handshake();
    let body = req.into_body();
    let pkt = match read_h2_packet_body(&session, &mut slot, body, &state).await {
        Ok(b) => b,
        Err(code) => {
            let _ = send_h2_empty(respond, code, None);
            return Err(format!("XHTTP packet-up body failed on seq {seq}: {code}"));
        }
    };
    let is_empty = pkt.is_empty();
    if let Err(code) = slot.commit(pkt) {
        let _ = send_h2_empty(respond, code, None);
        return Err(format!(
            "XHTTP packet-up commit failed on seq {seq}: {code}"
        ));
    }

    match await_packet_up_response(&session, seq, is_empty, &mut handshake_rx, &state).await {
        Ok(()) => send_h2_empty(respond, StatusCode::OK, None),
        Err(code) => {
            let _ = send_h2_empty(respond, code, None);
            Err(format!(
                "XHTTP packet-up handshake rejected seq {seq}: {code}"
            ))
        }
    }
}

async fn read_h2_packet_body(
    session: &XhttpSession,
    slot: &mut crate::xhttp_session::PacketSlotGuard,
    mut body: h2::RecvStream,
    state: &AppState,
) -> Result<Bytes, StatusCode> {
    let mut first: Option<Bytes> = None;
    let mut combined: Option<BytesMut> = None;
    let mut shutdown_rx = state.subscribe_shutdown();
    let deadline = tokio::time::Instant::now() + H2_PACKET_BODY_TIMEOUT;
    loop {
        let cancel_notified = session.cancel_notified();
        tokio::pin!(cancel_notified);
        if session.is_closed() {
            return Err(StatusCode::GONE);
        }
        let next = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
                continue;
            }
            _ = &mut cancel_notified => return Err(StatusCode::GONE),
            _ = tokio::time::sleep_until(deadline) => {
                session.close();
                return Err(StatusCode::REQUEST_TIMEOUT);
            }
            d = body.data() => d,
        };
        match next {
            Some(Ok(chunk)) => {
                if !chunk.is_empty() {
                    wait_packet_slot_space(session, slot, chunk.len(), state, deadline).await?;
                    if let Some(buf) = combined.as_mut() {
                        buf.extend_from_slice(&chunk);
                    } else if let Some(prev) = first.take() {
                        let mut buf = BytesMut::with_capacity(prev.len() + chunk.len());
                        buf.extend_from_slice(&prev);
                        buf.extend_from_slice(&chunk);
                        combined = Some(buf);
                    } else {
                        first = Some(chunk.clone());
                    }
                }
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            Some(Err(_)) => {
                session.close();
                return Err(StatusCode::BAD_REQUEST);
            }
            None => break,
        }
    }
    Ok(if let Some(buf) = combined {
        buf.freeze()
    } else {
        first.unwrap_or_default()
    })
}

pub(crate) async fn wait_packet_slot_space(
    session: &XhttpSession,
    slot: &mut crate::xhttp_session::PacketSlotGuard,
    add_len: usize,
    state: &AppState,
    deadline: tokio::time::Instant,
) -> Result<(), StatusCode> {
    let mut shutdown_rx = state.subscribe_shutdown();
    loop {
        let space_notified = session.space_notified();
        let cancel_notified = session.cancel_notified();
        tokio::pin!(space_notified);
        tokio::pin!(cancel_notified);
        if *shutdown_rx.borrow() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(StatusCode::REQUEST_TIMEOUT);
        }
        if slot.try_reserve_chunk(add_len)? {
            return Ok(());
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            _ = &mut cancel_notified => return Err(StatusCode::GONE),
            _ = tokio::time::sleep_until(deadline) => return Err(StatusCode::REQUEST_TIMEOUT),
            _ = &mut space_notified => {}
        }
    }
}

pub(crate) async fn await_stream_up_handshake(
    session: &XhttpSession,
    handshake_rx: &mut watch::Receiver<Option<Result<(), StatusCode>>>,
    state: &AppState,
) -> Result<(), StatusCode> {
    let mut shutdown_rx = state.subscribe_shutdown();
    loop {
        if let Some(res) = *handshake_rx.borrow() {
            return res;
        }
        if session.is_closed() {
            return Err(StatusCode::GONE);
        }
        let cancel_notified = session.cancel_notified();
        tokio::pin!(cancel_notified);
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            _ = &mut cancel_notified => {
                return handshake_rx.borrow().unwrap_or(Err(StatusCode::GONE));
            }
            res = handshake_rx.changed() => {
                if res.is_err() {
                    return handshake_rx.borrow().unwrap_or(Err(StatusCode::GONE));
                }
            }
        }
    }
}

pub(crate) async fn await_packet_up_response(
    session: &XhttpSession,
    seq: u64,
    is_empty: bool,
    handshake_rx: &mut watch::Receiver<Option<Result<(), StatusCode>>>,
    state: &AppState,
) -> Result<(), StatusCode> {
    if seq > 0 {
        if let Some(Err(code)) = *handshake_rx.borrow() {
            return Err(code);
        }
        return if session.is_closed() {
            Err(StatusCode::GONE)
        } else {
            Ok(())
        };
    }
    if session.is_authenticated() {
        return Ok(());
    }
    let mut shutdown_rx = state.subscribe_shutdown();
    let mut header_rx = session.subscribe_header_parsed();
    let split_wait_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let full_deadline =
        tokio::time::Instant::now() + session.pairing_timeout().max(DEFAULT_CONNECT_TIMEOUT);
    loop {
        if let Some(res) = *handshake_rx.borrow() {
            return res;
        }
        if session.is_closed() {
            return Err(StatusCode::GONE);
        }
        let header_done = session.is_header_parsed() || *header_rx.borrow();
        let active_deadline = if header_done {
            full_deadline
        } else {
            split_wait_deadline
        };
        let cancel_notified = session.cancel_notified();
        tokio::pin!(cancel_notified);
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            _ = &mut cancel_notified => {
                return handshake_rx.borrow().unwrap_or(Err(StatusCode::GONE));
            }
            res = handshake_rx.changed() => {
                if res.is_err() {
                    return handshake_rx.borrow().unwrap_or(Err(StatusCode::GONE));
                }
            }
            res = header_rx.changed(), if !header_done => {
                if res.is_err() {
                    return handshake_rx.borrow().unwrap_or(Err(StatusCode::GONE));
                }
            }
            _ = tokio::time::sleep_until(active_deadline) => {
                if !session.is_header_parsed() {
                    if is_empty {
                        session.close();
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    return Ok(());
                }
                if tokio::time::Instant::now() < full_deadline {
                    continue;
                }
                session.close();
                return Err(StatusCode::GATEWAY_TIMEOUT);
            }
        }
    }
}

pub async fn handle_http1_xhttp<S>(
    stream: S,
    peer: SocketAddr,
    req: &crate::http_proxy::ParsedHttp1Request,
    leftover: &[u8],
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_h1_dispatch(stream, peer, req, leftover, state).await
}
