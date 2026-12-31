use crate::crypto::cached_tls_client_config;
use crate::dns::{
    OutboundPolicy, ResolutionError, resolve_and_validate, sanitize_and_validate_host,
};
use crate::tls_io::{CraftTlsConnector, CraftTlsStream};
use http::StatusCode;
use rustls_pki_types::ServerName;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const RELAY_BUFFER_BYTES: usize = 8_192;
pub const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundError {
    InvalidTarget(String),
    PolicyBlocked(String),
    DnsFailed(String),
    ConnectionRefused(String),
    Timeout(String),
    TlsFailed(String),
    UpstreamRejected(String),
    Io(String),
}

impl OutboundError {
    pub fn http_status_line(&self) -> &'static str {
        match self {
            Self::InvalidTarget(_) => "400 Bad Request",
            Self::PolicyBlocked(_) => "403 Forbidden",
            Self::Timeout(_) => "504 Gateway Timeout",
            Self::DnsFailed(_)
            | Self::ConnectionRefused(_)
            | Self::TlsFailed(_)
            | Self::UpstreamRejected(_)
            | Self::Io(_) => "502 Bad Gateway",
        }
    }

    pub fn http_status_code(&self) -> StatusCode {
        match self {
            Self::InvalidTarget(_) => StatusCode::BAD_REQUEST,
            Self::PolicyBlocked(_) => StatusCode::FORBIDDEN,
            Self::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::DnsFailed(_)
            | Self::ConnectionRefused(_)
            | Self::TlsFailed(_)
            | Self::UpstreamRejected(_)
            | Self::Io(_) => StatusCode::BAD_GATEWAY,
        }
    }

    pub fn socks5_reply_code(&self) -> u8 {
        match self {
            Self::PolicyBlocked(_) => 0x02,
            Self::ConnectionRefused(_) => 0x05,
            Self::InvalidTarget(_) => 0x01,
            Self::DnsFailed(_)
            | Self::Timeout(_)
            | Self::TlsFailed(_)
            | Self::UpstreamRejected(_)
            | Self::Io(_) => 0x04,
        }
    }
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(m) => write!(f, "Invalid target: {m}"),
            Self::PolicyBlocked(m) => write!(f, "Blocked by outbound security policy: {m}"),
            Self::DnsFailed(m) => write!(f, "DNS resolution failed: {m}"),
            Self::ConnectionRefused(m) => write!(f, "Connection refused: {m}"),
            Self::Timeout(m) => write!(f, "Outbound timeout: {m}"),
            Self::TlsFailed(m) => write!(f, "Outbound TLS failed: {m}"),
            Self::UpstreamRejected(m) => write!(f, "Upstream proxy rejected request: {m}"),
            Self::Io(m) => write!(f, "Outbound I/O error: {m}"),
        }
    }
}

impl std::error::Error for OutboundError {}

impl From<ResolutionError> for OutboundError {
    fn from(value: ResolutionError) -> Self {
        match value {
            ResolutionError::InvalidTarget(m) => Self::InvalidTarget(m),
            ResolutionError::BlockedByPolicy(m) => Self::PolicyBlocked(m),
            ResolutionError::DnsFailed(m) => Self::DnsFailed(m),
        }
    }
}

pub enum OutboundStream {
    Tcp(TcpStream),
    Tls(Box<CraftTlsStream<TcpStream>>),
}

impl AsyncRead for OutboundStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub fn interleave_happy_eyeballs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for sa in addrs {
        match sa {
            SocketAddr::V6(_) => v6.push(sa),
            SocketAddr::V4(_) => v4.push(sa),
        }
    }
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        let mut pushed = false;
        if let Some(a) = i6.next() {
            out.push(a);
            pushed = true;
        }
        if let Some(a) = i4.next() {
            out.push(a);
            pushed = true;
        }
        if !pushed {
            break;
        }
    }
    out
}

async fn connect_tcp_single(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), OutboundError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|e| OutboundError::Io(format!("Socket create for {addr} failed: {e}")))?;
    let _ = socket.set_keepalive(true);
    match tokio::time::timeout(timeout, socket.connect(addr)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok((stream, addr))
        }
        Ok(Err(e)) => {
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                Err(OutboundError::ConnectionRefused(format!("{addr}: {e}")))
            } else {
                Err(OutboundError::Io(format!("Connect to {addr} failed: {e}")))
            }
        }
        Err(_) => Err(OutboundError::Timeout(format!(
            "Connect to {addr} timed out"
        ))),
    }
}

pub async fn connect_direct_validated(
    host: &str,
    port: u16,
    policy: OutboundPolicy,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), OutboundError> {
    let addrs = interleave_happy_eyeballs(resolve_and_validate(host, port, policy).await?);
    if addrs.len() == 1 {
        return connect_tcp_single(addrs[0], timeout).await;
    }

    let mut set: JoinSet<Result<(TcpStream, SocketAddr), OutboundError>> = JoinSet::new();
    let mut iter = addrs.into_iter().take(6);
    let mut last_err = OutboundError::Io("No validated addresses reachable".to_string());

    if let Some(first) = iter.next() {
        set.spawn(connect_tcp_single(first, timeout));
    }

    loop {
        if let Some(next_addr) = iter.next() {
            let stagger = tokio::time::sleep(HAPPY_EYEBALLS_STAGGER);
            tokio::pin!(stagger);
            tokio::select! {
                _ = &mut stagger => {
                    set.spawn(connect_tcp_single(next_addr, timeout));
                }
                joined = set.join_next() => {
                    match joined {
                        Some(Ok(Ok(pair))) => {
                            set.abort_all();
                            return Ok(pair);
                        }
                        Some(Ok(Err(e))) => {
                            last_err = e;
                            set.spawn(connect_tcp_single(next_addr, timeout));
                        }
                        Some(Err(e)) => {
                            last_err = OutboundError::Io(format!("Connect task error: {e}"));
                            set.spawn(connect_tcp_single(next_addr, timeout));
                        }
                        None => {
                            set.spawn(connect_tcp_single(next_addr, timeout));
                        }
                    }
                }
            }
        } else {
            match set.join_next().await {
                Some(Ok(Ok(pair))) => {
                    set.abort_all();
                    return Ok(pair);
                }
                Some(Ok(Err(e))) => last_err = e,
                Some(Err(e)) => last_err = OutboundError::Io(format!("Connect task error: {e}")),
                None => return Err(last_err),
            }
        }
    }
}

pub async fn connect_direct_tls_validated(
    host: &str,
    port: u16,
    policy: OutboundPolicy,
    strict_256bit: bool,
    timeout: Duration,
) -> Result<OutboundStream, OutboundError> {
    let cleaned_host = sanitize_and_validate_host(host, port)?;
    let (tcp, _addr) = connect_direct_validated(&cleaned_host, port, policy, timeout).await?;
    let tls_cfg = cached_tls_client_config(strict_256bit).map_err(OutboundError::TlsFailed)?;
    let connector = CraftTlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(cleaned_host.clone())
        .map_err(|_| OutboundError::InvalidTarget(format!("Invalid TLS SNI: {cleaned_host}")))?;
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            OutboundError::Timeout(format!("TLS handshake timeout: {cleaned_host}:{port}"))
        })?
        .map_err(|e| OutboundError::TlsFailed(format!("{cleaned_host}:{port}: {e}")))?;
    Ok(OutboundStream::Tls(Box::new(tls)))
}

pub fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

const RELAY_REPORT_BATCH_BYTES: u64 = 65_536;

struct RelayBuffer {
    data: Box<[u8]>,
    offset: usize,
    end: usize,
    eof: bool,
    closed: bool,
    needs_flush: bool,
}

impl RelayBuffer {
    fn new() -> Self {
        Self {
            data: vec![0; RELAY_BUFFER_BYTES].into_boxed_slice(),
            offset: 0,
            end: 0,
            eof: false,
            closed: false,
            needs_flush: false,
        }
    }

    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut (impl AsyncRead + Unpin),
        dest: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<std::io::Result<u64>> {
        if self.closed {
            return Poll::Pending;
        }
        if self.offset == self.end && !self.eof {
            let mut buf = ReadBuf::new(&mut self.data);
            if Pin::new(source).poll_read(cx, &mut buf)?.is_pending() {
                if self.needs_flush {
                    std::task::ready!(Pin::new(dest).poll_flush(cx))?;
                    self.needs_flush = false;
                }
                return Poll::Pending;
            }
            self.offset = 0;
            self.end = buf.filled().len();
            self.eof = self.end == 0;
        }
        if self.eof {
            std::task::ready!(Pin::new(dest).poll_shutdown(cx))?;
            self.closed = true;
            return Poll::Ready(Ok(0));
        }
        let written =
            std::task::ready!(Pin::new(dest).poll_write(cx, &self.data[self.offset..self.end]))?;
        if written == 0 {
            return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
        }
        self.needs_flush = true;
        self.offset += written;
        Poll::Ready(Ok(written as u64))
    }
}

pub async fn relay_bidirectional_idle<A, B, F>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    cancel: std::sync::Arc<tokio::sync::Notify>,
    on_bytes: F,
) -> u64
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
    F: Fn(u64),
{
    let mut up = RelayBuffer::new();
    let mut down = RelayBuffer::new();
    let mut total = 0u64;
    let mut pending = 0u64;
    let mut deadline = tokio::time::Instant::now() + idle_timeout;
    let idle = tokio::time::sleep_until(deadline);
    let cancelled = cancel.notified();
    tokio::pin!(idle, cancelled);

    while !(up.closed && down.closed || *shutdown_rx.borrow()) {
        let step = std::future::poll_fn(|cx| {
            let mut bytes = 0;
            for _ in 0..4 {
                let sent = up.poll_step(cx, a, b);
                let received = down.poll_step(cx, b, a);
                if sent.is_pending() && received.is_pending() {
                    return if bytes == 0 {
                        Poll::Pending
                    } else {
                        Poll::Ready((bytes, false))
                    };
                }
                let mut stop = false;
                for result in [sent, received] {
                    match result {
                        Poll::Ready(Ok(n)) => bytes += n,
                        Poll::Ready(Err(_)) => stop = true,
                        Poll::Pending => {}
                    }
                }
                if stop || (up.closed && down.closed) || bytes == 0 {
                    return Poll::Ready((bytes, stop));
                }
            }
            Poll::Ready((bytes, false))
        });
        let (bytes, failed) = tokio::select! {
            biased;
            _ = &mut cancelled => break,
            update = shutdown_rx.changed() => {
                if update.is_err() { break; }
                continue;
            }
            _ = &mut idle => {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                idle.as_mut().reset(deadline);
                continue;
            }
            result = step => result,
        };
        total = total.saturating_add(bytes);
        pending = pending.saturating_add(bytes);
        if pending >= RELAY_REPORT_BATCH_BYTES {
            on_bytes(pending);
            pending = 0;
        }
        if failed {
            break;
        }
        deadline = tokio::time::Instant::now() + idle_timeout;
        tokio::task::consume_budget().await;
    }
    if pending > 0 {
        on_bytes(pending);
    }
    total
}
