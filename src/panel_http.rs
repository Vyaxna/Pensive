use crate::crypto::sha256;
use crate::xhttp::send_h2_data_backpressured;
use bytes::Bytes;
use http::{Response, StatusCode};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_PANEL_BODY_BYTES: usize = 262_144;
pub const PANEL_BODY_TIMEOUT: Duration = Duration::from_secs(10);

pub const STRICT_CSP: &str = "default-src 'none'; img-src 'self' data:; \
    style-src 'self'; font-src 'self'; connect-src 'self'; \
    script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

pub struct PanelResponse {
    pub status: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub cache_control: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
}

impl PanelResponse {
    pub fn new(status: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            cache_control: "no-store",
            extra_headers: Vec::new(),
        }
    }

    pub fn with_headers(
        status: &'static str,
        content_type: &'static str,
        body: Vec<u8>,
        extra_headers: Vec<(&'static str, String)>,
    ) -> Self {
        Self {
            status,
            content_type,
            body,
            cache_control: "no-store",
            extra_headers,
        }
    }

    pub fn static_asset(
        content_type: &'static str,
        bytes: &[u8],
        if_none_match: Option<&str>,
    ) -> Self {
        let digest = sha256(bytes);
        let etag = format!("\"{}\"", hex::encode(&digest[..12]));
        let matches = if_none_match.is_some_and(|hdr| {
            hdr.split(',')
                .map(str::trim)
                .any(|t| t == etag || t == "*" || t.strip_prefix("W/") == Some(etag.as_str()))
        });
        if matches {
            Self {
                status: "304 Not Modified",
                content_type,
                body: Vec::new(),
                cache_control: "no-cache",
                extra_headers: vec![("ETag", etag)],
            }
        } else {
            Self {
                status: "200 OK",
                content_type,
                body: bytes.to_vec(),
                cache_control: "no-cache",
                extra_headers: vec![("ETag", etag)],
            }
        }
    }
}

pub fn parse_status_code(status_line: &str) -> StatusCode {
    status_line
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

pub async fn write_http1_panel_response<S>(
    stream: &mut S,
    resp: &PanelResponse,
    is_tls: bool,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    let cl_hdr = if resp.status.starts_with("304 ")
        || resp
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", resp.body.len())
    };
    let mut head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\n{cl_hdr}\
         Cache-Control: {}\r\nX-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {STRICT_CSP}\r\nConnection: close\r\n",
        resp.status, resp.content_type, resp.cache_control
    );
    if is_tls {
        head.push_str("Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n");
    }
    for (k, v) in &resp.extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("HTTP header write error: {e}"))?;
    if !resp.body.is_empty() {
        stream
            .write_all(&resp.body)
            .await
            .map_err(|e| format!("HTTP body write error: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("HTTP flush failed: {e}"))?;
    if is_tls {
        let _ = stream.shutdown().await;
    }
    Ok(())
}

pub async fn write_h2_panel_response(
    mut respond: h2::server::SendResponse<Bytes>,
    resp: PanelResponse,
    is_tls: bool,
) -> Result<(), String> {
    let mut builder = Response::builder()
        .status(parse_status_code(resp.status))
        .header("content-type", resp.content_type)
        .header("cache-control", resp.cache_control)
        .header("x-frame-options", "DENY")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("content-security-policy", STRICT_CSP);
    if is_tls {
        builder = builder.header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        );
    }
    for (k, v) in &resp.extra_headers {
        builder = builder.header(k.to_ascii_lowercase().as_str(), v.as_str());
    }
    let h2_resp = builder.body(()).map_err(|e| e.to_string())?;
    let end_immediately = resp.body.is_empty();
    let mut send = respond
        .send_response(h2_resp, end_immediately)
        .map_err(|e| format!("H2 panel send_response failed: {e}"))?;
    if !end_immediately {
        send_h2_data_backpressured(&mut send, Bytes::from(resp.body), true).await?;
    }
    Ok(())
}

pub async fn read_http1_body_bounded<S>(
    stream: &mut S,
    leftover: Vec<u8>,
    content_len: Option<usize>,
    is_chunked: bool,
) -> Result<Vec<u8>, &'static str>
where
    S: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + PANEL_BODY_TIMEOUT;
    if is_chunked && content_len.is_some() {
        return Err("400 Bad Request");
    }
    if is_chunked {
        return read_chunked_body_bounded(stream, leftover, deadline).await;
    }
    let target_len = content_len.unwrap_or(0);
    if target_len > MAX_PANEL_BODY_BYTES {
        return Err("413 Payload Too Large");
    }
    let mut body = leftover;
    while body.len() < target_len {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| "408 Request Timeout")?
            .map_err(|_| "400 Bad Request")?;
        if n == 0 {
            return Err("400 Bad Request");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(target_len);
    Ok(body)
}

async fn read_chunked_body_bounded<S>(
    stream: &mut S,
    mut raw: Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, &'static str>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if raw.len() - pos > 256 {
                return Err("400 Bad Request");
            }
            read_more_or_err(stream, &mut raw, deadline).await?;
        };
        if line_end - pos > 256 {
            return Err("400 Bad Request");
        }
        let size_line = std::str::from_utf8(&raw[pos..line_end]).map_err(|_| "400 Bad Request")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("400 Bad Request");
        }
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| "400 Bad Request")?;
        pos = line_end + 2;
        if chunk_size == 0 {
            // The panel has no use for request trailers. Require the final blank line.
            while raw.len() - pos < 2 {
                read_more_or_err(stream, &mut raw, deadline).await?;
            }
            if &raw[pos..pos + 2] != b"\r\n" {
                return Err("400 Bad Request");
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_PANEL_BODY_BYTES {
            return Err("413 Payload Too Large");
        }
        while raw.len() < pos + chunk_size + 2 {
            read_more_or_err(stream, &mut raw, deadline).await?;
        }
        if &raw[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            return Err("400 Bad Request");
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size + 2;
        if pos > 4096 {
            raw.drain(..pos);
            pos = 0;
        }
    }
    Ok(out)
}

async fn read_more_or_err<S: AsyncRead + Unpin>(
    stream: &mut S,
    raw: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<(), &'static str> {
    if raw.len() > MAX_PANEL_BODY_BYTES + 4096 {
        return Err("413 Payload Too Large");
    }
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout_at(deadline, stream.read(&mut buf))
        .await
        .map_err(|_| "408 Request Timeout")?
        .map_err(|_| "400 Bad Request")?;
    if n == 0 {
        return Err("400 Bad Request");
    }
    raw.extend_from_slice(&buf[..n]);
    Ok(())
}

pub async fn read_h2_body_bounded(body: &mut h2::RecvStream) -> Result<Vec<u8>, &'static str> {
    let deadline = tokio::time::Instant::now() + PANEL_BODY_TIMEOUT;
    let mut out = Vec::new();
    while let Some(chunk_res) = tokio::time::timeout_at(deadline, body.data())
        .await
        .map_err(|_| "408 Request Timeout")?
    {
        let chunk = chunk_res.map_err(|_| "400 Bad Request")?;
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| "400 Bad Request")?;
        if out.len().saturating_add(chunk.len()) > MAX_PANEL_BODY_BYTES {
            return Err("413 Payload Too Large");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn extract_cookie_values_from_headers(
    headers: &[(String, String)],
    cookie_name: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for part in v.split(';') {
            if let Some((ck, cv)) = part.trim().split_once('=')
                && ck.trim() == cookie_name
            {
                out.push(cv.trim().to_string());
            }
        }
    }
    out
}

pub fn extract_cookie_from_headers(
    headers: &[(String, String)],
    cookie_name: &str,
) -> Option<String> {
    extract_cookie_values_from_headers(headers, cookie_name)
        .into_iter()
        .next()
}

pub fn extract_basic_auth_from_headers(headers: &[(String, String)]) -> Option<(String, String)> {
    let auth = header_ci(headers, "authorization")?;
    crate::http_proxy::decode_basic_credentials(auth)
}

pub fn check_same_origin_headers(headers: &[(String, String)]) -> bool {
    for name in [
        "origin",
        "host",
        "sec-fetch-site",
        "x-csrf-token",
        "x-forwarded-proto",
        "cf-visitor",
        "authorization",
    ] {
        if headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .nth(1)
            .is_some()
        {
            return false;
        }
    }
    if let Some(site) = header_ci(headers, "sec-fetch-site")
        && !["same-origin", "none"]
            .iter()
            .any(|s| site.trim().eq_ignore_ascii_case(s))
    {
        return false;
    }
    let Some(origin) = header_ci(headers, "origin") else {
        return true;
    };
    let Some(host) = header_ci(headers, "host") else {
        return false;
    };
    let Some((scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return false,
    };
    let parse = |raw: &str| {
        let value = raw.parse::<http::uri::Authority>().ok()?;
        if value.host().is_empty() || raw.contains('@') || raw.ends_with(':') {
            return None;
        }
        let suffix = raw.strip_prefix(value.host())?;
        let port = if suffix.is_empty() {
            default_port
        } else {
            let digits = suffix.strip_prefix(':')?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            digits.parse::<u16>().ok()?
        };
        Some((value, port))
    };
    match (parse(authority), parse(host.trim())) {
        (Some((a, pa)), Some((b, pb))) => pa == pb && a.host().eq_ignore_ascii_case(b.host()),
        _ => false,
    }
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn parse_urlencoded(input: &[u8]) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let s = String::from_utf8_lossy(input);
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_val) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
        {
            out.push(hex_val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
