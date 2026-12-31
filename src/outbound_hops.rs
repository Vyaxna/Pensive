use crate::dns::{OutboundPolicy, sanitize_and_validate_host};
use crate::outbound::{
    OutboundError, OutboundStream, connect_direct_tls_validated, connect_direct_validated,
    format_authority,
};
use base64::Engine;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 8192;

redact_debug!(UpstreamHopConfig);
#[derive(Clone)]
pub struct UpstreamHopConfig {
    pub id: String,
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub timeout_sec: u64,
    pub username: String,
    pub password: String,
    pub status: String,
    pub latency_ms: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
}

pub async fn connect_via_upstream_hop(
    hop: &UpstreamHopConfig,
    target_host: &str,
    target_port: u16,
    hop_policy: OutboundPolicy,
    strict_256bit: bool,
) -> Result<OutboundStream, OutboundError> {
    let clean_target = sanitize_and_validate_host(target_host, target_port)?;
    let timeout = Duration::from_secs(hop.timeout_sec.clamp(2, 30));
    let scheme = hop.scheme.trim().to_ascii_lowercase();

    match scheme.as_str() {
        "http" => {
            let (tcp, _) =
                connect_direct_validated(&hop.host, hop.port, hop_policy, timeout).await?;
            let mut stream = OutboundStream::Tcp(tcp);
            handshake_upstream_http_hop(&mut stream, hop, &clean_target, target_port, timeout)
                .await?;
            Ok(stream)
        }
        "https" => {
            let mut stream = connect_direct_tls_validated(
                &hop.host,
                hop.port,
                hop_policy,
                strict_256bit,
                timeout,
            )
            .await?;
            handshake_upstream_http_hop(&mut stream, hop, &clean_target, target_port, timeout)
                .await?;
            Ok(stream)
        }
        "socks5" => {
            let (mut tcp, _) =
                connect_direct_validated(&hop.host, hop.port, hop_policy, timeout).await?;
            handshake_upstream_socks5_hop(&mut tcp, hop, &clean_target, target_port, timeout)
                .await?;
            Ok(OutboundStream::Tcp(tcp))
        }
        other => Err(OutboundError::InvalidTarget(format!(
            "Unsupported upstream proxy scheme: {other}"
        ))),
    }
}

pub async fn handshake_upstream_http_hop(
    stream: &mut OutboundStream,
    hop: &UpstreamHopConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(), OutboundError> {
    let authority = format_authority(target_host, target_port);
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !hop.username.is_empty() {
        let b64 = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", hop.username, hop.password));
        req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| OutboundError::Timeout("Upstream HTTP CONNECT write timed out".to_string()))?
        .map_err(|e| OutboundError::Io(format!("Upstream HTTP CONNECT write error: {e}")))?;

    let mut resp = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if resp.len() >= MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(OutboundError::UpstreamRejected(
                "Upstream HTTP CONNECT response header too large".to_string(),
            ));
        }
        let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| {
                OutboundError::Timeout("Upstream HTTP CONNECT read timed out".to_string())
            })?
            .map_err(|e| OutboundError::Io(format!("Upstream HTTP CONNECT read error: {e}")))?;
        if n == 0 {
            return Err(OutboundError::UpstreamRejected(
                "Upstream closed connection before HTTP CONNECT reply".to_string(),
            ));
        }
        resp.extend_from_slice(&chunk[..n]);
    }

    let head = String::from_utf8_lossy(&resp);
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(OutboundError::UpstreamRejected(format!(
            "HTTP CONNECT rejected: {status_line}"
        )));
    }
    Ok(())
}

pub async fn handshake_upstream_socks5_hop(
    stream: &mut TcpStream,
    hop: &UpstreamHopConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(), OutboundError> {
    let use_auth = !hop.username.is_empty();
    let greeting: &[u8] = if use_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };

    tokio::time::timeout(timeout, stream.write_all(greeting))
        .await
        .map_err(|_| OutboundError::Timeout("Upstream SOCKS5 greeting write timeout".to_string()))?
        .map_err(|e| OutboundError::Io(format!("Upstream SOCKS5 greeting write failed: {e}")))?;

    let mut method_rep = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut method_rep))
        .await
        .map_err(|_| OutboundError::Timeout("Upstream SOCKS5 greeting read timeout".to_string()))?
        .map_err(|e| OutboundError::Io(format!("Upstream SOCKS5 greeting read failed: {e}")))?;

    if method_rep[0] != 0x05 {
        return Err(OutboundError::UpstreamRejected(
            "Upstream SOCKS5 invalid version".to_string(),
        ));
    }

    match method_rep[1] {
        0x00 => {}
        0x02 => {
            if !use_auth {
                return Err(OutboundError::UpstreamRejected(
                    "Upstream SOCKS5 requires authentication".to_string(),
                ));
            }
            let auth_msg = socks_credentials(&hop.username, &hop.password)
                .map_err(|msg| OutboundError::InvalidTarget(msg.into()))?;
            tokio::time::timeout(timeout, stream.write_all(&auth_msg))
                .await
                .map_err(|_| {
                    OutboundError::Timeout("Upstream SOCKS5 auth write timeout".to_string())
                })?
                .map_err(|e| {
                    OutboundError::Io(format!("Upstream SOCKS5 auth write failed: {e}"))
                })?;
            let mut auth_rep = [0u8; 2];
            tokio::time::timeout(timeout, stream.read_exact(&mut auth_rep))
                .await
                .map_err(|_| {
                    OutboundError::Timeout("Upstream SOCKS5 auth read timeout".to_string())
                })?
                .map_err(|e| OutboundError::Io(format!("Upstream SOCKS5 auth read failed: {e}")))?;
            if auth_rep[1] != 0x00 {
                return Err(OutboundError::UpstreamRejected(
                    "Upstream SOCKS5 rejected credentials".to_string(),
                ));
            }
        }
        other => {
            return Err(OutboundError::UpstreamRejected(format!(
                "Upstream SOCKS5 rejected auth methods ({other:#x})"
            )));
        }
    }

    let hb = target_host.as_bytes();
    if hb.len() > 255 {
        return Err(OutboundError::InvalidTarget(
            "Target hostname exceeds SOCKS5 255-byte limit".to_string(),
        ));
    }
    let mut cmd = Vec::with_capacity(7 + hb.len());
    cmd.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    cmd.extend_from_slice(hb);
    cmd.extend_from_slice(&target_port.to_be_bytes());
    tokio::time::timeout(timeout, stream.write_all(&cmd))
        .await
        .map_err(|_| OutboundError::Timeout("Upstream SOCKS5 CONNECT write timeout".to_string()))?
        .map_err(|e| OutboundError::Io(format!("Upstream SOCKS5 CONNECT write failed: {e}")))?;

    let mut rep_hdr = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut rep_hdr))
        .await
        .map_err(|_| OutboundError::Timeout("Upstream SOCKS5 reply read timeout".to_string()))?
        .map_err(|e| OutboundError::Io(format!("Upstream SOCKS5 reply read failed: {e}")))?;
    if rep_hdr[0] != 0x05 {
        return Err(OutboundError::UpstreamRejected(
            "Invalid SOCKS5 reply version from upstream".to_string(),
        ));
    }
    if rep_hdr[1] != 0x00 {
        return Err(OutboundError::UpstreamRejected(format!(
            "Upstream SOCKS5 CONNECT error code: {}",
            rep_hdr[1]
        )));
    }
    let tail_len = match rep_hdr[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut dlen = [0u8; 1];
            tokio::time::timeout(timeout, stream.read_exact(&mut dlen))
                .await
                .map_err(|_| {
                    OutboundError::Timeout("Upstream SOCKS5 reply domain len timeout".to_string())
                })?
                .map_err(|e| {
                    OutboundError::Io(format!("Upstream SOCKS5 reply domain len error: {e}"))
                })?;
            (dlen[0] as usize) + 2
        }
        other => {
            return Err(OutboundError::UpstreamRejected(format!(
                "Upstream SOCKS5 invalid ATYP in reply: {other}"
            )));
        }
    };
    let mut discard = vec![0u8; tail_len];
    tokio::time::timeout(timeout, stream.read_exact(&mut discard))
        .await
        .map_err(|_| OutboundError::Timeout("Upstream SOCKS5 reply tail timeout".to_string()))?
        .map_err(|e| OutboundError::Io(format!("Upstream SOCKS5 reply tail error: {e}")))?;
    Ok(())
}

pub async fn probe_upstream_hop(
    hop: &UpstreamHopConfig,
    hop_policy: OutboundPolicy,
    strict_256bit: bool,
) -> ProbeResult {
    let start = Instant::now();
    let timeout = Duration::from_secs(hop.timeout_sec.clamp(2, 15));
    let scheme = hop.scheme.trim().to_ascii_lowercase();

    let result: Result<String, String> = match scheme.as_str() {
        "http" => match connect_direct_validated(&hop.host, hop.port, hop_policy, timeout).await {
            Ok((_tcp, addr)) => Ok(format!("TCP reachable at {addr} (HTTP proxy)")),
            Err(e) => Err(e.to_string()),
        },
        "https" => match connect_direct_tls_validated(
            &hop.host,
            hop.port,
            hop_policy,
            strict_256bit,
            timeout,
        )
        .await
        {
            Ok(_tls) => Ok(format!(
                "Verified TLS handshake succeeded to {}:{}",
                hop.host, hop.port
            )),
            Err(e) => Err(e.to_string()),
        },
        "socks5" => {
            match connect_direct_validated(&hop.host, hop.port, hop_policy, timeout).await {
                Ok((mut tcp, addr)) => {
                    let use_auth = !hop.username.is_empty();
                    let greeting: &[u8] = if use_auth {
                        &[0x05, 0x02, 0x00, 0x02]
                    } else {
                        &[0x05, 0x01, 0x00]
                    };
                    match tokio::time::timeout(timeout, async {
                        tcp.write_all(greeting).await?;
                        let mut rep = [0u8; 2];
                        tcp.read_exact(&mut rep).await?;
                        Ok::<[u8; 2], std::io::Error>(rep)
                    })
                    .await
                    {
                        Ok(Ok([0x05, 0x00])) => {
                            Ok(format!("SOCKS5 no-auth handshake verified at {addr}"))
                        }
                        Ok(Ok([0x05, 0x02])) => {
                            probe_socks5_auth(&mut tcp, hop, addr, timeout).await
                        }
                        Ok(Ok([v, m])) => Err(format!(
                            "SOCKS5 handshake rejected (ver={v:#x}, method={m:#x})"
                        )),
                        Ok(Err(e)) => Err(format!("SOCKS5 handshake I/O error: {e}")),
                        Err(_) => Err("SOCKS5 handshake timed out".to_string()),
                    }
                }
                Err(e) => Err(e.to_string()),
            }
        }
        other => Err(format!("Unsupported scheme: {other}")),
    };

    let latency_ms = start.elapsed().as_millis() as u64;
    match result {
        Ok(detail) => ProbeResult {
            ok: true,
            latency_ms,
            detail,
        },
        Err(err) => ProbeResult {
            ok: false,
            latency_ms,
            detail: err,
        },
    }
}

async fn probe_socks5_auth(
    tcp: &mut TcpStream,
    hop: &UpstreamHopConfig,
    addr: std::net::SocketAddr,
    timeout: Duration,
) -> Result<String, String> {
    if hop.username.is_empty() {
        return Err(format!("SOCKS5 proxy at {addr} requires authentication"));
    }
    let auth_msg = socks_credentials(&hop.username, &hop.password)?;
    match tokio::time::timeout(timeout, async {
        tcp.write_all(&auth_msg).await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        Ok::<[u8; 2], std::io::Error>(ar)
    })
    .await
    {
        Ok(Ok([_, 0x00])) => Ok(format!("SOCKS5 authenticated handshake verified at {addr}")),
        Ok(Ok([_, code])) => Err(format!("SOCKS5 credentials rejected (code {code})")),
        Ok(Err(e)) => Err(format!("SOCKS5 auth I/O error: {e}")),
        Err(_) => Err("SOCKS5 auth timed out".to_string()),
    }
}

fn socks_credentials(username: &str, password: &str) -> Result<Vec<u8>, &'static str> {
    let len =
        |s: &str| u8::try_from(s.len()).map_err(|_| "Upstream SOCKS5 credentials exceed 255 bytes");
    let (user, pass) = (len(username)?, len(password)?);
    let mut bytes = Vec::with_capacity(3 + username.len() + password.len());
    bytes.extend_from_slice(&[1, user]);
    bytes.extend_from_slice(username.as_bytes());
    bytes.push(pass);
    bytes.extend_from_slice(password.as_bytes());
    Ok(bytes)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_respect_encoded_byte_limits() {
        let max = "a".repeat(255);
        assert_eq!(socks_credentials(&max, &max).unwrap().len(), 513);
        assert!(socks_credentials(&"é".repeat(128), "ok").is_err());
        assert!(socks_credentials("ok", &"a".repeat(256)).is_err());
    }
}
