use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, relay_bidirectional_idle};
use crate::panel;
use crate::state::ProxyAccess;
use crate::state::{AppState, AuthError, peer_socket_ip};
use crate::websocket;
use crate::xhttp;
use base64::Engine;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_HTTP_HEADER_BYTES: usize = 32_768;
pub const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(12);

const HTTP_400_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request";
const HTTP_400_EMPTY: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_407_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"Parsa\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_429_RATE_LIMITED: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\n\
Connection: close\r\n\r\n";
const HTTP_431_HEADERS_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_500_INTERNAL: &[u8] =
    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_503_DISABLED: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_503_OVERLOADED: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Length: 0\r\n\
Connection: close\r\n\r\n";

#[derive(Debug, Clone)]
pub struct ParsedHttp1Request {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body_offset: usize,
}

impl ParsedHttp1Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn parse_http1_headers(buf: &[u8]) -> Result<Option<ParsedHttp1Request>, String> {
    if buf.len() > MAX_HTTP_HEADER_BYTES {
        return Err("HTTP header exceeded 32 KiB limit".to_string());
    }
    let Some(end_idx) = find_double_crlf(buf) else {
        return Ok(None);
    };
    let head_bytes = &buf[..end_idx];
    for (idx, &b) in head_bytes.iter().enumerate() {
        if b == b'\n' && (idx == 0 || head_bytes[idx - 1] != b'\r') {
            return Err("Bare LF in HTTP headers rejected".to_string());
        }
        if b == b'\r' && (idx + 1 >= head_bytes.len() || head_bytes[idx + 1] != b'\n') {
            return Err("Bare CR in HTTP headers rejected".to_string());
        }
        if b == 0 {
            return Err("NUL byte in HTTP headers rejected".to_string());
        }
    }

    let body_offset = end_idx + 4;
    let text = std::str::from_utf8(head_bytes)
        .map_err(|_| "Non-UTF8 bytes in HTTP headers".to_string())?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next().ok_or("Empty HTTP request line")?;
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or("Missing HTTP method")?;
    let target = parts.next().ok_or("Missing HTTP target")?;
    let version = parts.next().ok_or("Missing HTTP version")?;
    if parts.next().is_some() {
        return Err("Unexpected extra token in HTTP request line".to_string());
    }
    if method.is_empty() || !is_valid_http_token(method) {
        return Err("Invalid HTTP method token".to_string());
    }
    if target.is_empty() || target.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("Invalid HTTP request target".to_string());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("Unsupported HTTP version: {version}"));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err("Unexpected empty line inside HTTP header block".to_string());
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("Obsolete line folding (obs-fold) rejected".to_string());
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| "Malformed HTTP header line".to_string())?;
        if k.is_empty() || !is_valid_http_token(k) {
            return Err("Invalid HTTP header field name".to_string());
        }
        if v.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err("Control character in HTTP header value".to_string());
        }
        headers.push((k.to_string(), v.trim().to_string()));
        if headers.len() > 128 {
            return Err("Too many HTTP headers".to_string());
        }
    }

    let parsed = ParsedHttp1Request {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
        body_offset,
    };
    validate_request_framing(&parsed)?;
    Ok(Some(parsed))
}

fn validate_request_framing(req: &ParsedHttp1Request) -> Result<(), String> {
    let mut has_te = false;
    let mut cl_value: Option<usize> = None;
    let mut host_count = 0usize;

    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            let lower = v.to_ascii_lowercase();
            let valid_te = lower.split(',').map(str::trim).all(|tok| {
                matches!(
                    tok,
                    "chunked" | "gzip" | "deflate" | "compress" | "identity"
                )
            });
            if !valid_te || lower.is_empty() {
                return Err("Unsupported or malformed Transfer-Encoding".to_string());
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            for part in v.split(',') {
                let t = part.trim();
                if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("Malformed Content-Length header".to_string());
                }
                let parsed = t
                    .parse::<usize>()
                    .map_err(|_| "Content-Length integer overflow".to_string())?;
                if let Some(prev) = cl_value
                    && prev != parsed
                {
                    return Err("Conflicting duplicate Content-Length headers".to_string());
                }
                cl_value = Some(parsed);
            }
        } else if k.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return Err("Duplicate Host headers rejected".to_string());
            }
        }
    }

    if has_te && cl_value.is_some() {
        return Err("Ambiguous Transfer-Encoding + Content-Length rejected".to_string());
    }
    if req.method.eq_ignore_ascii_case("CONNECT") && (has_te || cl_value.unwrap_or(0) > 0) {
        return Err("HTTP CONNECT must not include a request body".to_string());
    }
    Ok(())
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub async fn handle_http_or_panel(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    handle_http_stream_inner(stream, peer, state, &[], false).await
}

pub async fn handle_tls_http_with_prefix<S>(
    stream: S,
    peer: SocketAddr,
    state: Arc<AppState>,
    prefix: &[u8],
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_http_stream_inner(stream, peer, state, prefix, true).await
}

async fn handle_http_stream_inner<S>(
    mut stream: S,
    peer: SocketAddr,
    state: Arc<AppState>,
    prefix: &[u8],
    is_tls: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = Vec::with_capacity(4096);
    buf.extend_from_slice(prefix);
    let header_deadline = tokio::time::Instant::now() + HTTP_READ_TIMEOUT;

    let req = loop {
        match parse_http1_headers(&buf) {
            Ok(Some(parsed)) => break parsed,
            Ok(None) => {}
            Err(e) => {
                let _ = stream.write_all(HTTP_400_BAD_REQUEST).await;
                return Err(e);
            }
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = stream.write_all(HTTP_431_HEADERS_LARGE).await;
            return Err("HTTP header too large".to_string());
        }
        let mut chunk = [0u8; 2048];
        let n = tokio::time::timeout_at(header_deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| "HTTP header read timeout".to_string())?
            .map_err(|e| format!("HTTP header read error: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let leftover = buf.split_off(req.body_offset);
    drop(buf);

    if req.method.eq_ignore_ascii_case("CONNECT") {
        return handle_http_connect(stream, peer, &req, leftover, state).await;
    }

    if req
        .header("Upgrade")
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        && let Some(ws_key) = req.header("Sec-WebSocket-Key")
    {
        return websocket::serve_websocket_tunnel(stream, peer, ws_key, &leftover, state).await;
    }

    if crate::xhttp_parse::is_xhttp_path_str(&req.target) {
        return xhttp::handle_http1_xhttp(stream, peer, &req, &leftover, state).await;
    }

    if req.target.starts_with("http://") || req.target.starts_with("https://") {
        return handle_http_forward_proxy(stream, peer, &req, &leftover, state).await;
    }

    panel::handle_panel_request(stream, peer, req, leftover, is_tls, state).await
}

async fn write_proxy_auth_error<S: AsyncWrite + Unpin>(stream: &mut S, err: &AuthError) {
    let resp = match err {
        AuthError::RateLimited(_) => HTTP_429_RATE_LIMITED,
        AuthError::Overloaded(_) => HTTP_503_OVERLOADED,
        AuthError::Internal(_) => HTTP_500_INTERNAL,
    };
    let _ = stream.write_all(resp).await;
}

async fn authorize_http_proxy<S: AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    req: &ParsedHttp1Request,
    state: &AppState,
) -> Result<Option<(String, String)>, String> {
    if !state.hot_config().http_proxy_enabled {
        let _ = stream.write_all(HTTP_503_DISABLED).await;
        return Err("HTTP proxy service is disabled".to_string());
    }
    let peer_ip = peer_socket_ip(peer);
    let creds = extract_proxy_basic_auth(req);
    let cred_refs = creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    match state.proxy_access(peer_ip, cred_refs).await {
        Ok(ProxyAccess::Authenticated) => Ok(creds),
        Ok(ProxyAccess::Passwordless) => Ok(None),
        Ok(ProxyAccess::Denied) => {
            let _ = stream.write_all(HTTP_407_AUTH_REQUIRED).await;
            Err("HTTP proxy authentication required".to_string())
        }
        Err(e) => {
            write_proxy_auth_error(stream, &e).await;
            Err(e.to_string())
        }
    }
}

async fn write_outbound_err<S: AsyncWrite + Unpin>(
    stream: &mut S,
    err: crate::outbound::OutboundError,
) -> String {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        err.http_status_line()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    err.to_string()
}

async fn handle_http_connect<S>(
    mut stream: S,
    peer: SocketAddr,
    req: &ParsedHttp1Request,
    leftover: Vec<u8>,
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let creds = authorize_http_proxy(&mut stream, peer, req, &state).await?;
    let (host, port) = match split_host_port(&req.target, 443) {
        Ok(hp) => hp,
        Err(e) => {
            let _ = stream.write_all(HTTP_400_EMPTY).await;
            return Err(e);
        }
    };
    let mut outbound = match state.connect_outbound(&host, port).await {
        Ok(s) => s,
        Err(e) => return Err(write_outbound_err(&mut stream, e).await),
    };
    let conn_guard = state.track_connection(
        peer,
        "HTTP-CONNECT",
        creds.as_ref().map(|(u, _)| u.as_str()),
    );
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| format!("HTTP CONNECT 200 write failed: {e}"))?;
    if !leftover.is_empty() {
        tokio::time::timeout(DEFAULT_RELAY_IDLE_TIMEOUT, outbound.write_all(&leftover))
            .await
            .map_err(|_| "HTTP CONNECT initial write timeout".to_string())?
            .map_err(|e| format!("HTTP CONNECT initial write failed: {e}"))?;
        conn_guard.record_bytes(leftover.len() as u64);
    }
    drop(leftover);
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

async fn handle_http_forward_proxy<S>(
    mut stream: S,
    peer: SocketAddr,
    req: &ParsedHttp1Request,
    leftover: &[u8],
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let creds = authorize_http_proxy(&mut stream, peer, req, &state).await?;
    let (is_https, without_scheme) = if let Some(rest) = req.target.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = req.target.strip_prefix("http://") {
        (false, rest)
    } else {
        let _ = stream.write_all(HTTP_400_EMPTY).await;
        return Err("Unsupported forward proxy URI scheme".to_string());
    };
    let (authority, path) = split_authority_and_path(without_scheme);
    if authority.contains('@') {
        let _ = stream.write_all(HTTP_400_EMPTY).await;
        return Err("Userinfo in proxy target URI is prohibited".to_string());
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = match split_host_port(authority, default_port) {
        Ok(hp) => hp,
        Err(e) => {
            let _ = stream.write_all(HTTP_400_EMPTY).await;
            return Err(e);
        }
    };
    let outbound_res = if is_https {
        state.connect_outbound_tls(&host, port).await
    } else {
        state.connect_outbound(&host, port).await
    };
    let mut outbound = match outbound_res {
        Ok(s) => s,
        Err(e) => return Err(write_outbound_err(&mut stream, e).await),
    };

    let proto_label = if is_https {
        "HTTPS-Forward"
    } else {
        "HTTP-Forward"
    };
    let conn_guard =
        state.track_connection(peer, proto_label, creds.as_ref().map(|(u, _)| u.as_str()));

    let nominated = collect_connection_nominated_headers(req);
    let mut rebuilt = format!("{} {} {}\r\n", req.method, path, req.version);
    let host_header_val = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else {
        crate::outbound::format_authority(&host, port)
    };
    rebuilt.push_str(&format!("Host: {host_header_val}\r\n"));

    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if lower == "host" || should_strip_proxy_header(&lower) || nominated.contains(&lower) {
            continue;
        }
        rebuilt.push_str(&format!("{k}: {v}\r\n"));
    }
    rebuilt.push_str("Connection: close\r\n\r\n");

    outbound
        .write_all(rebuilt.as_bytes())
        .await
        .map_err(|e| format!("Forward proxy write failed: {e}"))?;
    if !leftover.is_empty() {
        outbound
            .write_all(leftover)
            .await
            .map_err(|e| format!("Forward proxy body write failed: {e}"))?;
        conn_guard.record_bytes(leftover.len() as u64);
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

fn split_authority_and_path(without_scheme: &str) -> (&str, String) {
    let slash_idx = without_scheme.find('/');
    let query_idx = without_scheme.find('?');
    match (slash_idx, query_idx) {
        (Some(s), Some(q)) if q < s => (&without_scheme[..q], format!("/{}", &without_scheme[q..])),
        (Some(s), _) => (&without_scheme[..s], without_scheme[s..].to_string()),
        (None, Some(q)) => (&without_scheme[..q], format!("/{}", &without_scheme[q..])),
        (None, None) => (without_scheme, "/".to_string()),
    }
}

pub fn collect_connection_nominated_headers(req: &ParsedHttp1Request) -> HashSet<String> {
    let mut set = HashSet::new();
    for val in req.headers_named("connection") {
        for token in val.split(',') {
            let t = token.trim().to_ascii_lowercase();
            if !t.is_empty() && t != "transfer-encoding" && t != "content-length" {
                set.insert(t);
            }
        }
    }
    set
}

pub fn should_strip_proxy_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-connection"
            | "proxy-authenticate"
            | "te"
            | "trailers"
            | "upgrade"
            | "forwarded"
            | "x-forwarded-for"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-real-ip"
            | "via"
    )
}

pub fn extract_proxy_basic_auth(req: &ParsedHttp1Request) -> Option<(String, String)> {
    let val = req.header("Proxy-Authorization")?;
    decode_basic_credentials(val)
}

pub(crate) fn decode_basic_credentials(value: &str) -> Option<(String, String)> {
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

pub fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let auth = authority.trim();
    if auth.is_empty() {
        return Err("Empty authority".to_string());
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let (v6, after) = rest.split_once(']').ok_or("Malformed IPv6 authority")?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| "Invalid IPv6 port")?
        } else {
            return Err("Invalid trailing characters after IPv6 literal".to_string());
        };
        if port == 0 {
            return Err("Port 0 is invalid".to_string());
        }
        return Ok((v6.to_string(), port));
    }
    if auth.parse::<std::net::Ipv6Addr>().is_ok() {
        if default_port == 0 {
            return Err("Port 0 is invalid".to_string());
        }
        return Ok((auth.to_string(), default_port));
    }
    let colon_count = auth.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return Err("Malformed unbracketed IPv6 authority".to_string());
    }
    if let Some((h, p)) = auth.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| "Invalid port in authority".to_string())?;
        if port == 0 {
            return Err("Port 0 is invalid".to_string());
        }
        return Ok((h.to_string(), port));
    }
    if default_port == 0 {
        return Err("Port 0 is invalid".to_string());
    }
    Ok((auth.to_string(), default_port))
}
