use crate::dns::is_ip_allowed_by_policy;
use crate::http_proxy::split_host_port;
use crate::state::ProxyAccess;
use crate::state::{AppState, AuthError, ConnectionGuard, peer_socket_ip};
use crate::xhttp::send_h2_data_backpressured;
use bytes::{BufMut, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

pub const UDP2_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_UDP2_BUFFER_BYTES: usize = 65_536;
pub const MAX_UDP2_FRAME_BYTES: usize = 16_384;
const MAX_UDP2_PEERS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustTunnelUdp2Frame<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

pub fn encode_trusttunnel_ip(ip: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            out[12..16].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                out[12..16].copy_from_slice(&v4.octets());
            } else {
                out.copy_from_slice(&v6.octets());
            }
        }
    }
    out
}

pub fn decode_trusttunnel_ip(raw: &[u8; 16]) -> IpAddr {
    let prefix_zero = raw[..12].iter().all(|&b| b == 0);
    let is_v6_loopback_or_unspec =
        prefix_zero && raw[12] == 0 && raw[13] == 0 && raw[14] == 0 && raw[15] <= 1;
    if prefix_zero && !is_v6_loopback_or_unspec {
        IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(*raw))
    }
}

pub fn parse_trusttunnel_udp2_client_frame(
    buf: &[u8],
) -> Result<Option<(TrustTunnelUdp2Frame<'_>, usize)>, String> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if !(37..=MAX_UDP2_FRAME_BYTES).contains(&body_len) {
        return Err(format!(
            "Invalid TrustTunnel _udp2 frame length: {body_len}"
        ));
    }
    let total_len = 4 + body_len;
    if buf.len() < total_len {
        return Ok(None);
    }
    let body = &buf[4..total_len];
    let mut src_raw = [0u8; 16];
    src_raw.copy_from_slice(&body[0..16]);
    let src_port = u16::from_be_bytes([body[16], body[17]]);

    let mut dst_raw = [0u8; 16];
    dst_raw.copy_from_slice(&body[18..34]);
    let dst_port = u16::from_be_bytes([body[34], body[35]]);

    let app_len = body[36] as usize;
    if 37 + app_len > body.len() {
        return Err("TrustTunnel _udp2 app header exceeds frame length".to_string());
    }
    let payload = &body[37 + app_len..];

    Ok(Some((
        TrustTunnelUdp2Frame {
            src: SocketAddr::new(decode_trusttunnel_ip(&src_raw), src_port),
            dst: SocketAddr::new(decode_trusttunnel_ip(&dst_raw), dst_port),
            payload,
        },
        total_len,
    )))
}

pub fn encode_trusttunnel_udp2_server_frame(
    remote_src: SocketAddr,
    client_dst: SocketAddr,
    payload: &[u8],
) -> Bytes {
    let body_len = (36 + payload.len()) as u32;
    let mut out = BytesMut::with_capacity(4 + 36 + payload.len());
    out.put_u32(body_len);
    out.put_slice(&encode_trusttunnel_ip(remote_src.ip()));
    out.put_u16(remote_src.port());
    out.put_slice(&encode_trusttunnel_ip(client_dst.ip()));
    out.put_u16(client_dst.port());
    out.put_slice(payload);
    out.freeze()
}

pub async fn handle_trusttunnel_h2_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    if !state.hot_config().trusttunnel_enabled {
        let resp = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(())
            .map_err(|e| e.to_string())?;
        let _ = respond.send_response(resp, true);
        return Err("TrustTunnel service is disabled".to_string());
    }

    let peer_ip = peer_socket_ip(peer);
    let mut creds = extract_h2_proxy_auth(&req);
    let cred_refs = creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    match state.proxy_access(peer_ip, cred_refs).await {
        Ok(ProxyAccess::Authenticated) => {}
        Ok(ProxyAccess::Passwordless) => creds = None,
        Ok(ProxyAccess::Denied) => {
            let resp = Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header("proxy-authenticate", "Basic realm=\"Parsa TrustTunnel\"")
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = respond.send_response(resp, true);
            return Err("TrustTunnel authentication failed".to_string());
        }
        Err(AuthError::RateLimited(m)) => {
            let resp = Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("retry-after", "60")
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = respond.send_response(resp, true);
            return Err(m);
        }
        Err(AuthError::Overloaded(m)) => {
            let resp = Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header("retry-after", "2")
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = respond.send_response(resp, true);
            return Err(m);
        }
        Err(AuthError::Internal(m)) => {
            let resp = Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = respond.send_response(resp, true);
            return Err(m);
        }
    }

    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    if authority == "_check" || authority.starts_with("_check:") {
        let resp = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .map_err(|e| e.to_string())?;
        let mut send = respond
            .send_response(resp, false)
            .map_err(|e| e.to_string())?;
        send_h2_data_backpressured(&mut send, Bytes::new(), true).await?;
        return Ok(());
    }

    if authority == "_udp2" || authority.starts_with("_udp2:") {
        if state.strict_chaining_enabled() {
            let resp = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = respond.send_response(resp, true);
            return Err("TrustTunnel _udp2 blocked under strict upstream chaining".to_string());
        }
        let conn_guard = state.track_connection(
            peer,
            "TrustTunnel-UDP2",
            creds.as_ref().map(|(u, _)| u.as_str()),
        );
        return handle_trusttunnel_udp2(req.into_body(), respond, state, conn_guard).await;
    }

    let (target_host, target_port) = split_host_port(&authority, 443)?;
    let outbound = match state.connect_outbound(&target_host, target_port).await {
        Ok(s) => s,
        Err(e) => {
            let resp = Response::builder()
                .status(e.http_status_code())
                .body(())
                .map_err(|err| err.to_string())?;
            let _ = respond.send_response(resp, true);
            return Err(e.to_string());
        }
    };

    let conn_guard = Arc::new(state.track_connection(
        peer,
        "TrustTunnel-H2",
        creds.as_ref().map(|(u, _)| u.as_str()),
    ));

    let resp = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|e| e.to_string())?;
    let send = respond
        .send_response(resp, false)
        .map_err(|e| format!("TrustTunnel H2 response error: {e}"))?;

    crate::xhttp::relay_h2_tcp(req.into_body(), send, outbound, &state, &conn_guard).await;
    Ok(())
}

async fn handle_trusttunnel_udp2(
    mut body: h2::RecvStream,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<AppState>,
    conn_guard: ConnectionGuard,
) -> Result<(), String> {
    let resp = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|e| e.to_string())?;
    let mut send = respond
        .send_response(resp, false)
        .map_err(|e| e.to_string())?;

    let udp_v4 = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("TrustTunnel _udp2 IPv4 bind failed: {e}"))?;
    let udp_v6 = UdpSocket::bind("[::]:0").await.ok();
    let policy = state.proxy_outbound_policy();
    let mut shutdown_rx = state.subscribe_shutdown();

    let mut buf = Vec::with_capacity(4096);
    let mut rbuf_v4 = vec![0u8; 4096];
    let mut rbuf_v6 = vec![0u8; 4096];
    let mut return_routes: HashMap<SocketAddr, (SocketAddr, u64)> = HashMap::new();
    let mut route_seq = 0u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let sleep = tokio::time::sleep(UDP2_IDLE_TIMEOUT);
        tokio::pin!(sleep);

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut sleep => break,
            chunk_opt = body.data() => {
                let Some(Ok(chunk)) = chunk_opt else { break };
                let _ = body.flow_control().release_capacity(chunk.len());
                if buf.len() + chunk.len() > MAX_UDP2_BUFFER_BYTES {
                    return Err("TrustTunnel _udp2 buffer limit exceeded".to_string());
                }
                buf.extend_from_slice(&chunk);
                loop {
                    let consumed = {
                        let Some((frame, consumed)) = parse_trusttunnel_udp2_client_frame(&buf)?
                        else {
                            break;
                        };
                        if state.strict_chaining_enabled() {return Ok(());}
                        if frame.dst.port() > 0 && is_ip_allowed_by_policy(frame.dst.ip(), policy)
                        {
                            if return_routes.len() >= MAX_UDP2_PEERS
                                && !return_routes.contains_key(&frame.dst)
                                && let Some(oldest) = return_routes
                                    .iter()
                                    .min_by_key(|(_, (_, seq))| *seq)
                                    .map(|(k, _)| *k)
                            {
                                return_routes.remove(&oldest);
                            }
                            route_seq = route_seq.wrapping_add(1);
                            return_routes.insert(frame.dst, (frame.src, route_seq));
                            let sent = match frame.dst {
                                SocketAddr::V4(_) => {
                                    udp_v4.send_to(frame.payload, frame.dst).await.is_ok()
                                }
                                SocketAddr::V6(_) => match udp_v6.as_ref() {
                                    Some(sock6) => {
                                        sock6.send_to(frame.payload, frame.dst).await.is_ok()
                                    }
                                    None => false,
                                },
                            };
                            if sent {
                                conn_guard.record_bytes(frame.payload.len() as u64);
                            }
                        }
                        consumed
                    };
                    buf.drain(..consumed);
                }
            }
            res = udp_v4.recv_from(&mut rbuf_v4) => {
                if let Ok((rn, from_sa)) = res {
                    let norm_src = SocketAddr::new(peer_socket_ip(from_sa), from_sa.port());
                    let Some(&(client_dst, _)) = return_routes.get(&norm_src) else {
                        continue;
                    };
                    let reply = encode_trusttunnel_udp2_server_frame(
                        norm_src,
                        client_dst,
                        &rbuf_v4[..rn],
                    );
                    if send_h2_data_backpressured(&mut send, reply, false).await.is_err() {
                        break;
                    }
                    conn_guard.record_bytes(rn as u64);
                }
            }
            res = async {
                match udp_v6.as_ref() {
                    Some(sock6) => sock6.recv_from(&mut rbuf_v6).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((rn, from_sa)) = res {
                    let norm_src = SocketAddr::new(peer_socket_ip(from_sa), from_sa.port());
                    let Some(&(client_dst, _)) = return_routes.get(&norm_src) else {
                        continue;
                    };
                    let reply = encode_trusttunnel_udp2_server_frame(
                        norm_src,
                        client_dst,
                        &rbuf_v6[..rn],
                    );
                    if send_h2_data_backpressured(&mut send, reply, false).await.is_err() {
                        break;
                    }
                    conn_guard.record_bytes(rn as u64);
                }
            }
        }
    }

    let _ = send_h2_data_backpressured(&mut send, Bytes::new(), true).await;
    Ok(())
}

fn extract_h2_proxy_auth<B>(req: &Request<B>) -> Option<(String, String)> {
    let hdr = req.headers().get("proxy-authorization")?.to_str().ok()?;
    crate::http_proxy::decode_basic_credentials(hdr)
}

pub fn generate_trusttunnel_toml(
    state: &AppState,
    mode: &str,
    browser_host_hdr: Option<&str>,
) -> String {
    let resolved = crate::panel_payloads::resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    let secret = state.proxy_client_secret.read();
    let host = if resolved.is_empty() {
        "127.0.0.1"
    } else {
        resolved.as_str()
    };
    let sni = if s.trusttunnel_sni.is_empty() {
        host
    } else {
        &s.trusttunnel_sni
    };
    let safe_mode = match mode {
        "socks" | "socks5" => "socks",
        _ => "tun",
    };
    format!(
        r#"[endpoint]
address = {address}
certificate_domain = {host}
custom_sni = {sni}
username = {user}
password = {pass}
protocol = "http2"
skip_verification = false

[listener]
mode = "{safe_mode}"
socks5_listen = "127.0.0.1:{socks_port}"

[dns]
upstreams = [
  "https://dns.quad9.net/dns-query",
  "tls://dns.quad9.net",
  "9.9.9.9:53"
]
"#,
        safe_mode = safe_mode,
        address = serde_json::Value::String(crate::outbound::format_authority(host, s.port)),
        host = serde_json::Value::from(host),
        sni = serde_json::Value::from(sni),
        user = serde_json::Value::from(s.proxy_username.as_str()),
        pass = serde_json::Value::from(secret.as_str()),
        socks_port = s.trusttunnel_client_socks_port,
    )
}
