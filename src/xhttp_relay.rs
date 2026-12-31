use crate::download::DownloadStream;
use crate::outbound::RELAY_BUFFER_BYTES;
use crate::state::{AppState, ConnectionGuard};
use crate::vless::{
    VLESS_HEADER_TIMEOUT, VLESS_UDP_IDLE_TIMEOUT, VlessRequestHeader, bind_vless_udp_full_cone,
    find_vless_user_label, handle_vless_udp_with_socket, parse_vless_header,
};
use crate::xhttp::send_h2_data_backpressured;
use crate::xhttp_session::{DownlinkTransport, UplinkSource, XhttpSession};
use bytes::{Bytes, BytesMut};
use http::StatusCode;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, watch};

const H2_REPORT_BATCH_BYTES: u64 = 65_536;

struct SessionCleanupGuard {
    session: Arc<XhttpSession>,
    state: Arc<AppState>,
}

impl Drop for SessionCleanupGuard {
    fn drop(&mut self) {
        self.session.close();
        self.state.xhttp_sessions.remove_session(&self.session);
    }
}

pub(crate) fn split_session_driver(
    session: Arc<XhttpSession>,
    state: Arc<AppState>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let task = state.enter_task();
    let cleanup = SessionCleanupGuard { session, state };
    async move {
        let _task = task;
        let guard = cleanup;
        if drive_split_session(&guard.session, &guard.state)
            .await
            .is_err()
        {
            tracing::debug!("Split session closed with error");
        }
    }
}

async fn wait_downlink_reset(dl: &mut Option<DownlinkTransport>) {
    match dl.as_mut() {
        Some(DownlinkTransport::H2(send)) => {
            let _ = poll_fn(|cx| send.poll_reset(cx)).await;
        }
        Some(DownlinkTransport::H1(tx)) => tx.closed().await,
        None => std::future::pending::<()>().await,
    }
}

async fn send_downlink_bytes(
    dl: &mut DownlinkTransport,
    data: Bytes,
    end_stream: bool,
) -> Result<(), String> {
    match dl {
        DownlinkTransport::H2(send) => send_h2_data_backpressured(send, data, end_stream).await,
        DownlinkTransport::H1(tx) => {
            if !data.is_empty() || end_stream {
                tx.send(data)
                    .await
                    .map_err(|_| "XHTTP HTTP/1.1 downlink channel closed".to_string())?;
                if end_stream {
                    tx.closed().await;
                }
            }
            Ok(())
        }
    }
}

async fn read_vless_header_from_session(
    session: &XhttpSession,
    uplink: &mut UplinkSource,
    downlink: &mut Option<DownlinkTransport>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(VlessRequestHeader, Bytes), String> {
    let mut buf = Vec::with_capacity(256);
    let mut active_deadline = tokio::time::Instant::now() + session.pairing_timeout();
    let hdr = loop {
        match parse_vless_header(&buf) {
            Ok(Some(h)) => {
                session.mark_header_parsed();
                break h;
            }
            Ok(None) => {}
            Err(e) => {
                session.publish_handshake(Err(StatusCode::BAD_REQUEST));
                return Err(e);
            }
        }
        if buf.len() > 1024 {
            session.publish_handshake(Err(StatusCode::BAD_REQUEST));
            return Err("XHTTP VLESS header exceeded 1024 bytes".to_string());
        }
        if downlink.is_none() {
            *downlink = session.take_downlink();
        }
        let dl_notified = session.downlink_notified();
        let cancel_notified = session.cancel_notified();
        tokio::pin!(dl_notified);
        tokio::pin!(cancel_notified);
        if session.is_closed() {
            return Err("XHTTP session closed before VLESS header".to_string());
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err("Server shutting down".to_string());
                }
            }
            _ = &mut cancel_notified => {
                return Err("XHTTP session cancelled before VLESS header".to_string());
            }
            _ = wait_downlink_reset(downlink), if downlink.is_some() => {
                return Err("XHTTP downlink closed before VLESS header".to_string());
            }
            _ = &mut dl_notified, if downlink.is_none() => {
                *downlink = session.take_downlink();
            }
            _ = tokio::time::sleep_until(active_deadline) => {
                if buf.is_empty() {
                    return Err("Timed out waiting for XHTTP uplink".to_string());
                }
                session.publish_handshake(Err(StatusCode::REQUEST_TIMEOUT));
                return Err("Timed out reading XHTTP VLESS header".to_string());
            }
            chunk_res = uplink.next_chunk(session) => {
                match chunk_res? {
                    Some(chunk) => {
                        if buf.is_empty() && !chunk.is_empty() {
                            let hdr_cap = VLESS_HEADER_TIMEOUT.min(session.pairing_timeout());
                            active_deadline = tokio::time::Instant::now() + hdr_cap;
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    None => {
                        session.publish_handshake(Err(StatusCode::BAD_REQUEST));
                        return Err("EOF before complete VLESS header in XHTTP stream".to_string());
                    }
                }
            }
        }
    };
    let initial_payload = Bytes::copy_from_slice(&buf[hdr.header_total_len..]);
    Ok((hdr, initial_payload))
}

async fn wait_for_downlink(
    session: &XhttpSession,
    mut downlink: Option<DownlinkTransport>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<DownlinkTransport, String> {
    if let Some(dl) = downlink.take().or_else(|| session.take_downlink()) {
        return Ok(dl);
    }
    let deadline = tokio::time::Instant::now() + session.pairing_timeout();
    loop {
        let dl_notified = session.downlink_notified();
        let cancel_notified = session.cancel_notified();
        tokio::pin!(dl_notified);
        tokio::pin!(cancel_notified);
        if let Some(dl) = session.take_downlink() {
            return Ok(dl);
        }
        if session.is_closed() {
            return Err("XHTTP session closed while waiting for downlink".to_string());
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err("Server shutting down".to_string());
                }
            }
            _ = &mut cancel_notified => {
                return Err("XHTTP session cancelled while waiting for downlink".to_string());
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err("Timed out waiting for XHTTP GET downlink".to_string());
            }
            _ = &mut dl_notified => {}
        }
    }
}

async fn drive_split_session(
    session: &Arc<XhttpSession>,
    state: &Arc<AppState>,
) -> Result<(), String> {
    if !state.hot_config().vless_enabled {
        session.publish_handshake(Err(StatusCode::SERVICE_UNAVAILABLE));
        return Err("VLESS XHTTP service is disabled".to_string());
    }
    let mut shutdown_rx = state.subscribe_shutdown();
    let mut uplink = UplinkSource::Pending;
    let mut downlink = session.take_downlink();

    let (hdr, initial_payload) =
        read_vless_header_from_session(session, &mut uplink, &mut downlink, &mut shutdown_rx)
            .await?;

    let Some(user_label) = find_vless_user_label(state, &hdr.uuid) else {
        session.publish_handshake(Err(StatusCode::FORBIDDEN));
        return Err("Unauthorized VLESS XHTTP UUID".to_string());
    };

    if hdr.command == 0x02 {
        if state.strict_chaining_enabled() {
            session.publish_handshake(Err(StatusCode::FORBIDDEN));
            return Err("VLESS XHTTP UDP blocked under strict upstream chaining".to_string());
        }
        let udp_res = bind_vless_udp_full_cone(&hdr.target_host, hdr.target_port, state).await;
        let (udp, target_sa) = match udp_res {
            Ok(pair) => pair,
            Err(e) => {
                session.publish_handshake(Err(e.http_status_code()));
                return Err(e.to_string());
            }
        };
        session.publish_handshake(Ok(()));
        let dl = wait_for_downlink(session, downlink, &mut shutdown_rx).await?;
        let cg = state.track_connection(session.peer, "VLESS-XHTTP-UDP", Some(&user_label));
        return relay_split_udp(
            session,
            uplink,
            dl,
            udp,
            target_sa,
            initial_payload,
            state,
            cg,
        )
        .await;
    }

    if hdr.command != 0x01 {
        session.publish_handshake(Err(StatusCode::NOT_IMPLEMENTED));
        return Err("Unsupported VLESS command in XHTTP session".to_string());
    }

    let outbound = connect_with_cancel(
        session,
        state,
        &hdr.target_host,
        hdr.target_port,
        &mut downlink,
        &mut shutdown_rx,
    )
    .await?;

    session.publish_handshake(Ok(()));
    let dl = wait_for_downlink(session, downlink, &mut shutdown_rx).await?;
    let cg = Arc::new(state.track_connection(session.peer, "VLESS-XHTTP", Some(&user_label)));
    relay_split_tcp(session, uplink, dl, outbound, initial_payload, state, cg).await
}

async fn connect_with_cancel(
    session: &XhttpSession,
    state: &AppState,
    host: &str,
    port: u16,
    downlink: &mut Option<DownlinkTransport>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<DownloadStream, String> {
    let connect_fut = state.connect_outbound(host, port);
    tokio::pin!(connect_fut);
    loop {
        if downlink.is_none() {
            *downlink = session.take_downlink();
        }
        let dl_notified = session.downlink_notified();
        let cancel_notified = session.cancel_notified();
        tokio::pin!(dl_notified);
        tokio::pin!(cancel_notified);
        if session.is_closed() {
            return Err("XHTTP session closed during outbound connect".to_string());
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Err("Server shutting down".to_string());
                }
            }
            _ = &mut cancel_notified => {
                return Err("XHTTP session cancelled during outbound connect".to_string());
            }
            _ = wait_downlink_reset(downlink), if downlink.is_some() => {
                return Err("XHTTP downlink reset during outbound connect".to_string());
            }
            _ = &mut dl_notified, if downlink.is_none() => {
                *downlink = session.take_downlink();
            }
            res = &mut connect_fut => {
                return res.map_err(|e| {
                    session.publish_handshake(Err(e.http_status_code()));
                    e.to_string()
                });
            }
        }
    }
}

async fn wait_for_idle_tick(session: &XhttpSession, idle_timeout: Duration) {
    let interval = idle_timeout
        .min(Duration::from_secs(15))
        .max(Duration::from_millis(50));
    loop {
        let elapsed = session.time_since_activity();
        if elapsed >= idle_timeout {
            return;
        }
        tokio::time::sleep(idle_timeout.saturating_sub(elapsed).min(interval)).await;
    }
}

enum DownlinkStep {
    Data(usize),
    Eof,
    Stop,
}

fn spawn_split_uplink_task<W>(
    session: &Arc<XhttpSession>,
    mut uplink: UplinkSource,
    mut out_w: W,
    idle_timeout: Duration,
    cancel: Arc<Notify>,
    conn_guard: Option<Arc<ConnectionGuard>>,
    state: &AppState,
) -> crate::OwnedTask
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let up_sess = Arc::clone(session);
    let mut up_shutdown = state.subscribe_shutdown();
    crate::OwnedTask::spawn(async move {
        let mut pending = 0u64;
        loop {
            let cancel_notified = up_sess.cancel_notified();
            if up_sess.is_closed() {
                break;
            }
            tokio::pin!(cancel_notified);
            tokio::select! {
                _ = up_shutdown.changed() => {
                    if *up_shutdown.borrow() {
                        break;
                    }
                }
                _ = cancel.notified() => break,
                _ = &mut cancel_notified => break,
                _ = wait_for_idle_tick(&up_sess, idle_timeout) => break,
                res = uplink.next_chunk(&up_sess) => match res {
                    Ok(Some(chunk)) => {
                        up_sess.touch_activity();
                        if up_sess.bounded_io(out_w.write_all(&chunk)).await.is_none() {
                            break;
                        }
                        if let Some(ref cg) = conn_guard {
                            pending = pending.saturating_add(chunk.len() as u64);
                            if pending >= H2_REPORT_BATCH_BYTES {
                                cg.record_bytes(pending);
                                pending = 0;
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
        if pending > 0
            && let Some(ref cg) = conn_guard
        {
            cg.record_bytes(pending);
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), out_w.shutdown()).await;
    })
}

async fn pump_downlink_loop<R>(
    session: &Arc<XhttpSession>,
    mut src_r: R,
    dl: DownlinkTransport,
    idle_timeout: Duration,
    cancel: &Notify,
    conn_guard: Option<&ConnectionGuard>,
    state: &AppState,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut down_shutdown = state.subscribe_shutdown();
    let mut dl_opt = Some(dl);
    let mut pending_down = 0u64;
    let mut rbuf = BytesMut::with_capacity(RELAY_BUFFER_BYTES * 2);
    loop {
        if rbuf.capacity() < RELAY_BUFFER_BYTES {
            rbuf.reserve(RELAY_BUFFER_BYTES);
        }
        let cancel_notified = session.cancel_notified();
        tokio::pin!(cancel_notified);
        if session.is_closed() {
            break;
        }
        let step = tokio::select! {
            _ = down_shutdown.changed() => {
                if *down_shutdown.borrow() { DownlinkStep::Stop } else { continue }
            }
            _ = cancel.notified() => DownlinkStep::Stop,
            _ = &mut cancel_notified => DownlinkStep::Stop,
            _ = wait_downlink_reset(&mut dl_opt) => DownlinkStep::Stop,
            _ = wait_for_idle_tick(session, idle_timeout) => DownlinkStep::Stop,
            res = src_r.read_buf(&mut rbuf) => match res {
                Ok(0) => DownlinkStep::Eof,
                Err(_) => DownlinkStep::Stop,
                Ok(n) => DownlinkStep::Data(n),
            }
        };
        let n = match step {
            DownlinkStep::Data(n) => n,
            DownlinkStep::Eof => {
                if let Some(ref mut transport) = dl_opt {
                    let _ = session
                        .bounded_io(send_downlink_bytes(transport, Bytes::new(), true))
                        .await;
                }
                break;
            }
            DownlinkStep::Stop => break,
        };
        session.touch_activity();
        let Ok(chunk) = session.charge_stream(rbuf.split().freeze()) else {
            break;
        };
        let Some(ref mut transport) = dl_opt else {
            break;
        };
        if session
            .bounded_io(send_downlink_bytes(transport, chunk, false))
            .await
            .is_none()
        {
            break;
        }
        if let Some(cg) = conn_guard {
            pending_down = pending_down.saturating_add(n as u64);
            if pending_down >= H2_REPORT_BATCH_BYTES {
                cg.record_bytes(pending_down);
                pending_down = 0;
            }
        }
    }
    if pending_down > 0
        && let Some(cg) = conn_guard
    {
        cg.record_bytes(pending_down);
    }
    session.close();
}

#[allow(clippy::too_many_arguments)]
async fn relay_split_udp(
    session: &Arc<XhttpSession>,
    uplink: UplinkSource,
    dl: DownlinkTransport,
    udp: UdpSocket,
    target_sa: SocketAddr,
    initial_payload: Bytes,
    state: &Arc<AppState>,
    conn_guard: ConnectionGuard,
) -> Result<(), String> {
    let (bridge_io, mut vless_io) = tokio::io::duplex(65_536);
    let (app_r, app_w) = tokio::io::split(bridge_io);
    let udp_idle = session.idle_timeout().min(VLESS_UDP_IDLE_TIMEOUT);
    let cg_cancel = Arc::clone(&conn_guard.cancel);
    let up_task = spawn_split_uplink_task(session, uplink, app_w, udp_idle, cg_cancel, None, state);

    let (down_sess, down_cancel, down_state) = (
        Arc::clone(session),
        Arc::clone(&conn_guard.cancel),
        Arc::clone(state),
    );
    let mut down_task = crate::OwnedTask::spawn(async move {
        pump_downlink_loop(
            &down_sess,
            app_r,
            dl,
            udp_idle,
            &down_cancel,
            None,
            &down_state,
        )
        .await;
    });

    let udp_fut = handle_vless_udp_with_socket(
        &mut vless_io,
        udp,
        target_sa,
        &initial_payload,
        state,
        conn_guard,
    );
    let res = udp_fut.await;
    drop(vless_io);
    session.close();
    let _ = up_task.await;
    if tokio::time::timeout(Duration::from_secs(2), &mut down_task)
        .await
        .is_err()
    {
        down_task.abort();
        let _ = down_task.await;
    }
    res
}

async fn relay_split_tcp(
    session: &Arc<XhttpSession>,
    uplink: UplinkSource,
    mut dl: DownlinkTransport,
    outbound: DownloadStream,
    initial_payload: Bytes,
    state: &Arc<AppState>,
    conn_guard: Arc<ConnectionGuard>,
) -> Result<(), String> {
    session
        .bounded_io(send_downlink_bytes(
            &mut dl,
            Bytes::from_static(&[0x00, 0x00]),
            false,
        ))
        .await
        .ok_or("XHTTP downlink unavailable")?;
    let (out_r, mut out_w) = tokio::io::split(outbound);
    if !initial_payload.is_empty() {
        session
            .bounded_io(out_w.write_all(&initial_payload))
            .await
            .ok_or("XHTTP initial payload write failed")?;
        conn_guard.record_bytes(initial_payload.len() as u64);
        session.touch_activity();
    }

    drop(initial_payload);
    let idle_timeout = session.idle_timeout();
    let cg_cancel = Arc::clone(&conn_guard.cancel);
    let cg_opt = Some(Arc::clone(&conn_guard));
    let up_task = spawn_split_uplink_task(
        session,
        uplink,
        out_w,
        idle_timeout,
        cg_cancel,
        cg_opt,
        state,
    );
    pump_downlink_loop(
        session,
        out_r,
        dl,
        idle_timeout,
        &conn_guard.cancel,
        Some(&conn_guard),
        state,
    )
    .await;
    let _ = up_task.await;
    Ok(())
}
