#![forbid(unsafe_code)]

pub extern crate rustls as craftls;

macro_rules! redact_debug {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

pub mod config;
pub mod crypto;
pub mod crypto_vault;
pub mod dns;
pub mod dns_cache;
pub mod download;
pub mod http_proxy;
pub mod mtproto;
pub mod mtproto_obf2;
pub mod outbound;
pub mod outbound_hops;
pub mod panel;
pub mod panel_api;
pub mod panel_api_proto;
mod panel_commit;
mod panel_edge;
pub mod panel_http;
pub mod panel_metrics;
pub mod panel_payloads;
pub mod panel_probes;
pub mod reality;
pub mod reality_provider;
mod resources;
pub mod socks5;
pub mod state;
pub mod state_hot;
pub mod state_outbound;
pub mod state_pki;
pub mod state_rate_limit;
pub mod tls_io;
pub mod trusttunnel;
pub mod vless;
pub mod websocket;
pub mod xhttp;
pub mod xhttp_h1;
pub mod xhttp_parse;
pub mod xhttp_registry;
pub mod xhttp_relay;
pub mod xhttp_session;
pub mod xhttp_stream_one;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;

pub(crate) struct OwnedTask(tokio::task::JoinHandle<()>);

impl OwnedTask {
    pub(crate) fn spawn(future: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(future))
    }

    pub(crate) fn abort(&self) {
        self.0.abort();
    }
}

impl Future for OwnedTask {
    type Output = Result<(), tokio::task::JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        self.abort();
    }
}

pub const MAX_CONCURRENT_CONNECTIONS: usize = 2048;
pub const INITIAL_PEEK_TIMEOUT: Duration = Duration::from_secs(10);
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
pub const SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialProto {
    Socks5,
    Socks4,
    HttpOrPanel,
    MtprotoFakeTls,
    MtprotoCloakFallback,
    MtprotoObfuscated2,
    TlsOrVlessOrTrustTunnel,
    Unknown,
}

pub fn classify_initial_bytes_with_cloak(
    buf: &[u8],
    mtproto_secret: Option<&[u8; 16]>,
    cloak_domain: Option<&str>,
) -> InitialProto {
    if buf.is_empty() {
        return InitialProto::Unknown;
    }

    if let Some(sec) = mtproto_secret
        && buf.len() >= 64
        && mtproto_obf2::verify_obfuscated2_header(buf, sec).is_some()
    {
        return InitialProto::MtprotoObfuscated2;
    }

    match buf[0] {
        0x05 => return InitialProto::Socks5,
        0x04 => return InitialProto::Socks4,
        0x16 => {
            if let Some(sec) = mtproto_secret
                && buf.len() >= 43
                && mtproto::verify_faketls_client_hello(buf, sec)
            {
                return InitialProto::MtprotoFakeTls;
            }
            if let Some(cloak) = cloak_domain
                && !cloak.is_empty()
                && let Some(sni) = mtproto::extract_tls_client_hello_sni(buf)
                && sni.eq_ignore_ascii_case(cloak)
            {
                return InitialProto::MtprotoCloakFallback;
            }
            return InitialProto::TlsOrVlessOrTrustTunnel;
        }
        _ => {}
    }

    if is_http_method_prefix(buf) {
        return InitialProto::HttpOrPanel;
    }

    InitialProto::Unknown
}

fn is_http_method_prefix(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"CONNECT ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"PRI * ",
    ];
    METHODS.iter().any(|m| {
        let cmp_len = buf.len().min(m.len());
        cmp_len >= 3 && buf[..cmp_len] == m[..cmp_len]
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub async fn run_server(state: Arc<state::AppState>) -> std::io::Result<()> {
    let socket = bind_server_socket(state.listen_port())?;
    run_bound_server(state, socket).await
}

pub fn bind_server_socket(bind_port: u16) -> std::io::Result<TcpSocket> {
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], bind_port));
    let socket = TcpSocket::new_v4()?;
    let _ = socket.set_reuseaddr(true);
    let _ = socket.set_keepalive(true);
    socket.bind(bind_addr)?;
    Ok(socket)
}

pub async fn run_bound_server(
    state: Arc<state::AppState>,
    socket: TcpSocket,
) -> std::io::Result<()> {
    let tcp_listener = socket.listen(1024)?;
    let _panel_verification = state.panel_discovery.as_ref().map(|_| {
        let panel = Arc::clone(&state);
        OwnedTask::spawn(async move {
            if let Some(edge) = &panel.panel_discovery {
                edge.run(panel.tls_strict_256bit).await;
            }
        })
    });
    let ip_state = Arc::clone(&state);
    let discovery = OwnedTask::spawn(async move {
        ip_state.ensure_public_ip_for_host(None).await;
    });
    let result = serve_listener(tcp_listener, state, wait_for_shutdown_signal()).await;
    discovery.abort();
    let _ = discovery.await;
    result
}

pub async fn serve_listener<F>(
    tcp_listener: TcpListener,
    state: Arc<state::AppState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let local_port = tcp_listener.local_addr()?.port();
    let connection_limit = if state.low_resource {
        64
    } else {
        MAX_CONCURRENT_CONNECTIONS
    };
    tracing::info!(
        port = local_port,
        auth_mode = %state.auth_mode().as_str(),
        dns_mode = %state.dns_mode.as_str(),
        tls_strict_256bit = state.tls_strict_256bit,
        allow_private_targets = state.allow_private_targets,
        worker_threads = state.worker_threads,
        low_resource = state.low_resource,
        download_kib_per_second = state.download_budget.as_ref().map_or(0, |v| v.kib_per_second()),
        connection_limit,
        "Parsa multi-protocol listener online"
    );

    if state.auth_mode() == config::AuthMode::None {
        tracing::warn!(
            "SECURITY WARNING: Parsa is running in open-access mode (auth_mode='none')."
        );
    }

    let reaper_state = Arc::clone(&state);
    let mut reaper_shutdown = state.subscribe_shutdown();
    let reaper_task = OwnedTask::spawn(async move {
        let mut pressure = resources::Pressure::default();
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = reaper_shutdown.changed() => {
                    if *reaper_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if *reaper_shutdown.borrow() {
                        break;
                    }
                    let worker = Arc::clone(&reaper_state);
                    pressure = tokio::task::spawn_blocking(move || {
                        if worker.low_resource {
                            pressure.sample();
                        }
                        worker.periodic_maintenance();
                        pressure
                    }).await.unwrap_or_else(|_| {
                        tracing::warn!("Periodic maintenance worker stopped");
                        resources::Pressure::default()
                    });
                }
            }
        }
    });

    let conn_limiter = Arc::new(Semaphore::new(connection_limit));
    let mut next_warning = tokio::time::Instant::now();
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            finished = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(_)) = finished {
                    tracing::warn!("Connection worker stopped");
                }
            }
            accept_res = tcp_listener.accept() => {
                let (stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(kind = ?e.kind(), "TCP accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                let permit = match Arc::clone(&conn_limiter).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let now = tokio::time::Instant::now();
                        if now >= next_warning {
                            tracing::warn!(connection_limit, "Connection limit reached; dropping");
                            next_warning = now + Duration::from_secs(30);
                        }
                        continue;
                    }
                };
                let peer_ip = state::peer_socket_ip(peer_addr);
                let Some(ip_guard) = state.per_ip_limiter.try_acquire(peer_ip) else {
                    tracing::warn!("Per-IP connection limit reached; dropping");
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let st = Arc::clone(&state);
                let task_guard = st.enter_task();
                connections.spawn(async move {
                    let _task_guard = task_guard;
                    let _permit = permit;
                    let _ip_guard = ip_guard;
                    if handle_tcp_stream(stream, peer_addr, st).await.is_err() {
                        tracing::debug!("Session closed with error");
                    }
                });
            }
        }
    }

    drop(tcp_listener);
    tracing::info!("Received shutdown signal; draining active connections");
    state.trigger_shutdown();
    let remaining = state.wait_for_drain(SHUTDOWN_DRAIN_GRACE).await;
    if remaining == 0 {
        tracing::info!("All active connections drained cleanly");
    } else {
        tracing::warn!(
            remaining,
            "Shutdown drain timeout elapsed with active tasks"
        );
    }
    connections.shutdown().await;
    state.xhttp_sessions.shutdown_drivers().await;
    if reaper_task.await.is_err() {
        tracing::warn!("Maintenance task stopped during shutdown");
    }
    tokio::task::spawn_blocking(move || state.persist())
        .await
        .map_err(std::io::Error::other)?
        .map_err(std::io::Error::other)?;
    Ok(())
}

pub async fn handle_tcp_stream(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<state::AppState>,
) -> Result<(), String> {
    let hot = state.hot_config();
    let mtp_secret = hot.mtproto_secret;
    let proto = {
        let mut peek_buf = [0u8; 2048];
        let mut stop = state.subscribe_shutdown();
        let n = tokio::select! {
            biased;
            _ = stop.wait_for(|requested| *requested) => return Ok(()),
            result = peek_initial_frame(&stream, &mut peek_buf) => result?,
        };
        if n == 0 {
            return Ok(());
        }
        classify_initial_bytes_with_cloak(
            &peek_buf[..n],
            Some(&mtp_secret),
            hot.mtproto_cloak_domain.as_deref(),
        )
    };

    match proto {
        InitialProto::Socks5 => socks5::handle_socks5(stream, peer, state).await,
        InitialProto::Socks4 => socks5::handle_socks4(stream, peer, state).await,
        InitialProto::HttpOrPanel => http_proxy::handle_http_or_panel(stream, peer, state).await,
        InitialProto::MtprotoFakeTls => {
            mtproto::handle_mtproto_faketls(stream, peer, state, mtp_secret).await
        }
        InitialProto::MtprotoCloakFallback => {
            mtproto::handle_mtproto_cloak_fallback(stream, peer, state, &[]).await
        }
        InitialProto::MtprotoObfuscated2 => {
            mtproto_obf2::handle_mtproto_obfuscated2(stream, peer, state, mtp_secret).await
        }
        InitialProto::TlsOrVlessOrTrustTunnel => handle_tls_stream(stream, peer, state).await,
        InitialProto::Unknown => http_proxy::handle_http_or_panel(stream, peer, state).await,
    }
}

async fn peek_initial_frame(stream: &TcpStream, buf: &mut [u8; 2048]) -> Result<usize, String> {
    let deadline = tokio::time::Instant::now() + INITIAL_PEEK_TIMEOUT;
    let mut n = tokio::time::timeout_at(deadline, stream.peek(buf))
        .await
        .map_err(|_| "Initial peek timeout".to_string())?
        .map_err(|e| format!("Peek error: {e}"))?;
    if n == 0 {
        return Ok(0);
    }
    let wait_until = (tokio::time::Instant::now() + Duration::from_millis(250)).min(deadline);
    loop {
        let target_len = if buf[0] == 0x16 {
            if n >= 5 {
                let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                (5 + rec_len).min(buf.len())
            } else {
                5
            }
        } else if buf[0] != 0x05 && buf[0] != 0x04 && !is_http_method_prefix(&buf[..n]) && n < 64 {
            64
        } else {
            break;
        };
        if n >= target_len || tokio::time::Instant::now() >= wait_until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        match stream.peek(buf).await {
            Ok(new_n) if new_n > n => n = new_n,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(n)
}

pub(crate) struct PrefixedIo<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedIo<S> {
    pub(crate) fn new(inner: S, prefix: &[u8]) -> Self {
        Self {
            inner,
            prefix: prefix.to_vec(),
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn dispatch_decrypted_tls_stream<S>(
    mut tls_stream: S,
    peer: SocketAddr,
    state: Arc<state::AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut first = [0u8; 512];
    let n = tokio::time::timeout(INITIAL_PEEK_TIMEOUT, tls_stream.read(&mut first))
        .await
        .map_err(|_| "Post-TLS read timeout".to_string())?
        .map_err(|e| format!("Post-TLS read failed: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    let prefix = &first[..n];

    let is_h2_preface =
        prefix.starts_with(b"PRI *") || (prefix.len() < 5 && b"PRI *".starts_with(prefix));
    if is_h2_preface {
        let prefixed = PrefixedIo::new(tls_stream, prefix);
        return xhttp::serve_h2_multiplexed(prefixed, peer, state).await;
    }

    if is_http_method_prefix(prefix) {
        http_proxy::handle_tls_http_with_prefix(tls_stream, peer, state, prefix).await
    } else {
        vless::handle_vless_stream_with_prefix(tls_stream, peer, state, prefix).await
    }
}

async fn handle_tls_stream(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<state::AppState>,
) -> Result<(), String> {
    reality::handle_incoming_tls(stream, peer, state).await
}

pub fn run_self_test() -> Result<(), String> {
    crypto::verify_x25519_and_hkdf_self_test()?;
    reality::verify_reality_self_test()?;

    let cfg = config::Argon2Config::default();
    let hash = crypto::hash_password_argon2id_with("self_test_secret", &cfg)?;
    if !crypto::verify_password_argon2id_bounded("self_test_secret", &hash, &cfg)? {
        return Err("Argon2id self-test verification failed".to_string());
    }

    let link_local = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let loopback = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let public_dns = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    if !dns::is_bogon_or_private_ip(link_local)
        || !dns::is_bogon_or_private_ip(loopback)
        || dns::is_bogon_or_private_ip(public_dns)
    {
        return Err("SSRF IP policy self-test failed".to_string());
    }

    let smuggle = b"POST / HTTP/1.1\r\nHost: a\r\n\
        Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    if http_proxy::parse_http1_headers(smuggle).is_ok() {
        return Err("HTTP request smuggling self-test failed".to_string());
    }

    let sec = [0x42u8; 16];
    let ch = mtproto::build_faketls_client_hello(&sec, "www.speedtest.net");
    if mtproto::extract_tls_client_hello_sni(&ch).as_deref() != Some("www.speedtest.net") {
        return Err("TLS ClientHello SNI self-test failed".to_string());
    }

    let vk = crypto_vault::VaultKey::derive_from_passphrase("parsa-self-test-master-key")?;
    let sealed = vk.seal("parsa:selftest", b"vault-ok")?;
    let opened = vk.open("parsa:selftest", &sealed)?;
    if opened.as_slice() != b"vault-ok" {
        return Err("Vault AES-256-GCM self-test failed".to_string());
    }

    let totp = crypto_vault::TotpSecret::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")?;
    if totp.code_for_step(1) != "287082" {
        return Err("RFC 6238 TOTP self-test vector failed".to_string());
    }

    Ok(())
}
