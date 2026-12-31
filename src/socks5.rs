use crate::config::AuthMode;
use crate::dns::{is_ip_allowed_by_policy, resolve_and_validate};
use crate::outbound::{DEFAULT_RELAY_IDLE_TIMEOUT, relay_bidirectional_idle};
use crate::state::ProxyAccess;
use crate::state::{AppState, AuthError, ConnectionGuard, peer_socket_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
pub const UDP_ASSOCIATE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

fn zero_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

pub fn select_udp_target_addr(
    addrs: &[SocketAddr],
    has_v4: bool,
    has_v6: bool,
) -> Option<SocketAddr> {
    addrs.iter().copied().find(|sa| match sa {
        SocketAddr::V4(_) => has_v4,
        SocketAddr::V6(_) => has_v6,
    })
}

pub async fn handle_socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    if !state.hot_config().socks_enabled {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err("SOCKS service is disabled".to_string());
    }

    let peer_ip = peer_socket_ip(peer);
    let authed_user = tokio::time::timeout(
        SOCKS_HANDSHAKE_TIMEOUT,
        negotiate_socks5_auth(&mut stream, peer_ip, &state),
    )
    .await
    .map_err(|_| "SOCKS5 auth timeout".to_string())??;

    let mut hdr = [0u8; 4];
    tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| "SOCKS5 command read timeout".to_string())?
        .map_err(|e| format!("SOCKS5 command read error: {e}"))?;

    if hdr[0] != 0x05 || hdr[2] != 0x00 {
        let _ = write_socks5_reply(&mut stream, 0x01, zero_addr()).await;
        return Err("Invalid SOCKS5 request header".to_string());
    }
    let cmd = hdr[1];
    let atyp = hdr[3];
    let (target_host, target_port) = tokio::time::timeout(
        SOCKS_HANDSHAKE_TIMEOUT,
        read_socks5_target(&mut stream, atyp),
    )
    .await
    .map_err(|_| "SOCKS5 target read timeout".to_string())??;

    match cmd {
        0x01 => {
            let mut outbound = match state.connect_outbound(&target_host, target_port).await {
                Ok(s) => s,
                Err(e) => {
                    let rep = e.socks5_reply_code();
                    let _ = write_socks5_reply(&mut stream, rep, zero_addr()).await;
                    return Err(e.to_string());
                }
            };
            let local_bind = stream.local_addr().unwrap_or_else(|_| zero_addr());
            write_socks5_reply(&mut stream, 0x00, local_bind).await?;

            let conn_guard = state.track_connection(peer, "SOCKS5", authed_user.as_deref());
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
        0x03 => {
            if state.strict_chaining_enabled() {
                let zero = SocketAddr::from(([0, 0, 0, 0], 0));
                let _ = write_socks5_reply(&mut stream, 0x02, zero).await;
                return Err("SOCKS5 UDP ASSOCIATE blocked under strict upstream chaining".into());
            }
            let bind_ip = match stream.local_addr().map(|a| a.ip()) {
                Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                }
                _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            };
            let client_udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
                .await
                .map_err(|e| format!("SOCKS5 UDP bind failed: {e}"))?;
            let udp_local = client_udp
                .local_addr()
                .map_err(|e| format!("SOCKS5 UDP local_addr failed: {e}"))?;
            let cfg_ip = state.settings.read().host.trim().parse::<IpAddr>().ok();
            let advertised_ip = cfg_ip
                .or_else(|| stream.local_addr().ok().map(peer_socket_ip))
                .unwrap_or(udp_local.ip());
            let advertised_addr = SocketAddr::new(advertised_ip, udp_local.port());
            write_socks5_reply(&mut stream, 0x00, advertised_addr).await?;

            let conn_guard = state.track_connection(peer, "SOCKS5-UDP", authed_user.as_deref());
            run_socks5_udp_associate(stream, client_udp, peer_ip, state, conn_guard).await
        }
        _ => {
            let _ = write_socks5_reply(&mut stream, 0x07, zero_addr()).await;
            Err(format!("Unsupported SOCKS5 command: {cmd}"))
        }
    }
}

async fn write_socks5_reply(
    stream: &mut TcpStream,
    rep: u8,
    bind_addr: SocketAddr,
) -> Result<(), String> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, rep, 0x00]);
    match bind_addr {
        SocketAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                reply.push(0x01);
                reply.extend_from_slice(&v4.octets());
                reply.extend_from_slice(&v6.port().to_be_bytes());
            } else {
                reply.push(0x04);
                reply.extend_from_slice(&v6.ip().octets());
                reply.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
    }
    stream
        .write_all(&reply)
        .await
        .map_err(|e| format!("SOCKS5 reply write failed: {e}"))
}

async fn negotiate_socks5_auth(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    state: &AppState,
) -> Result<Option<String>, String> {
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|e| format!("SOCKS5 greeting read error: {e}"))?;
    if greeting[0] != 0x05 || greeting[1] == 0 {
        return Err("Invalid SOCKS5 greeting".to_string());
    }
    let nmethods = greeting[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| format!("SOCKS5 methods read error: {e}"))?;

    let can_no_auth = matches!(
        state.proxy_access(peer_ip, None).await,
        Ok(ProxyAccess::Passwordless)
    );
    if can_no_auth && methods.contains(&0x00) {
        stream
            .write_all(&[0x05, 0x00])
            .await
            .map_err(|e| format!("SOCKS5 no-auth reply failed: {e}"))?;
        return Ok(None);
    }

    if state.auth_mode() == AuthMode::IpOnly && !can_no_auth {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err("SOCKS5 peer IP not allowlisted".to_string());
    }

    if !methods.contains(&0x02) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err("Client does not offer required SOCKS5 username/password auth".to_string());
    }

    stream
        .write_all(&[0x05, 0x02])
        .await
        .map_err(|e| format!("SOCKS5 auth method select failed: {e}"))?;

    let mut sub_hdr = [0u8; 2];
    stream
        .read_exact(&mut sub_hdr)
        .await
        .map_err(|e| format!("SOCKS5 RFC1929 header read failed: {e}"))?;
    if sub_hdr[0] != 0x01 {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        return Err("Invalid SOCKS5 RFC1929 version".to_string());
    }
    let ulen = sub_hdr[1] as usize;
    let mut ubuf = vec![0u8; ulen];
    stream
        .read_exact(&mut ubuf)
        .await
        .map_err(|e| format!("SOCKS5 user read: {e}"))?;
    let mut plen_buf = [0u8; 1];
    stream
        .read_exact(&mut plen_buf)
        .await
        .map_err(|e| format!("SOCKS5 pass len: {e}"))?;
    let mut pbuf = vec![0u8; plen_buf[0] as usize];
    stream
        .read_exact(&mut pbuf)
        .await
        .map_err(|e| format!("SOCKS5 pass read: {e}"))?;

    let user = String::from_utf8(ubuf).map_err(|_| "Invalid UTF-8 SOCKS5 username".to_string())?;
    let pass = String::from_utf8(pbuf).map_err(|_| "Invalid UTF-8 SOCKS5 password".to_string())?;
    match state.proxy_access(peer_ip, Some((&user, &pass))).await {
        Ok(access @ (ProxyAccess::Authenticated | ProxyAccess::Passwordless)) => {
            stream
                .write_all(&[0x01, 0x00])
                .await
                .map_err(|e| format!("SOCKS5 auth success write failed: {e}"))?;
            Ok((access == ProxyAccess::Authenticated).then_some(user))
        }
        Ok(ProxyAccess::Denied) => {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            Err("SOCKS5 authentication rejected".to_string())
        }
        Err(AuthError::RateLimited(m))
        | Err(AuthError::Overloaded(m))
        | Err(AuthError::Internal(m)) => {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            Err(m)
        }
    }
}

async fn read_socks5_target<R: AsyncRead + Unpin>(
    stream: &mut R,
    atyp: u8,
) -> Result<(String, u16), String> {
    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream
                .read_exact(&mut ip)
                .await
                .map_err(|e| format!("IPv4 read: {e}"))?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| format!("Domain len: {e}"))?;
            if len[0] == 0 {
                return Err("Empty SOCKS5 domain".to_string());
            }
            let mut dom = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut dom)
                .await
                .map_err(|e| format!("Domain read: {e}"))?;
            String::from_utf8(dom).map_err(|_| "Invalid UTF-8 domain".to_string())?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream
                .read_exact(&mut ip)
                .await
                .map_err(|e| format!("IPv6 read: {e}"))?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => return Err(format!("Unsupported SOCKS5 ATYP: {atyp}")),
    };
    let mut port_buf = [0u8; 2];
    stream
        .read_exact(&mut port_buf)
        .await
        .map_err(|e| format!("Port read error: {e}"))?;
    Ok((host, u16::from_be_bytes(port_buf)))
}

async fn run_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    client_udp: UdpSocket,
    peer_ip: IpAddr,
    state: Arc<AppState>,
    conn_guard: ConnectionGuard,
) -> Result<(), String> {
    let out_v4 = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("SOCKS5 outbound IPv4 UDP bind failed: {e}"))?;
    let out_v6 = UdpSocket::bind("[::]:0").await.ok();

    let mut cli_buf = vec![0u8; 4096];
    let mut v4_buf = vec![0u8; 4096];
    let mut v6_buf = vec![0u8; 4096];
    let mut reply_buf = Vec::with_capacity(4128);
    let mut tcp_eof = [0u8; 1];
    let mut client_udp_addr: Option<SocketAddr> = None;
    let policy = state.proxy_outbound_policy();
    let mut shutdown_rx = state.subscribe_shutdown();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let sleep = tokio::time::sleep(UDP_ASSOCIATE_IDLE_TIMEOUT);
        tokio::pin!(sleep);

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut sleep => break,
            res = tcp_ctrl.read(&mut tcp_eof) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = client_udp.recv_from(&mut cli_buf) => {
                let Ok((n, src)) = res else { break };
                if peer_socket_ip(src) != peer_ip {
                    continue;
                }
                if state.strict_chaining_enabled() { break; }
                client_udp_addr = Some(src);
                if let Ok((target, target_port, payload)) =
                    parse_socks5_udp_packet(&cli_buf[..n])
                {
                    let target_sa_opt = match target {
                        Socks5UdpTarget::Ip(ip) => {
                            if target_port > 0 && is_ip_allowed_by_policy(ip, policy) {
                                let candidate = [SocketAddr::new(ip, target_port)];
                                select_udp_target_addr(&candidate, true, out_v6.is_some())
                            } else {
                                None
                            }
                        }
                        Socks5UdpTarget::Domain(dom) => {
                            resolve_and_validate(dom, target_port, policy)
                                .await
                                .ok()
                                .and_then(|addrs| {
                                    select_udp_target_addr(&addrs, true, out_v6.is_some())
                                })
                        }
                    };
                    if let Some(target_sa) = target_sa_opt {
                        if state.strict_chaining_enabled() { break; }
                        let sent = match target_sa {
                            SocketAddr::V4(_) => out_v4.send_to(payload, target_sa).await.is_ok(),
                            SocketAddr::V6(_) => match out_v6.as_ref() {
                                Some(sock6) => sock6.send_to(payload, target_sa).await.is_ok(),
                                None => false,
                            },
                        };
                        if sent {
                            conn_guard.record_bytes(payload.len() as u64);
                        }
                    }
                }
            }
            res = out_v4.recv_from(&mut v4_buf) => {
                if let Ok((n, from_sa)) = res
                    && let Some(cli) = client_udp_addr
                {
                    encode_socks5_udp_into(from_sa, &v4_buf[..n], &mut reply_buf);
                    if client_udp.send_to(&reply_buf, cli).await.is_ok() {
                        conn_guard.record_bytes(n as u64);
                    }
                }
            }
            res = async {
                match out_v6.as_ref() {
                    Some(sock6) => sock6.recv_from(&mut v6_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, from_sa)) = res
                    && let Some(cli) = client_udp_addr
                {
                    encode_socks5_udp_into(from_sa, &v6_buf[..n], &mut reply_buf);
                    if client_udp.send_to(&reply_buf, cli).await.is_ok() {
                        conn_guard.record_bytes(n as u64);
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5UdpTarget<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

pub fn parse_socks5_udp_packet(pkt: &[u8]) -> Result<(Socks5UdpTarget<'_>, u16, &[u8]), String> {
    if pkt.len() < 10 {
        return Err("SOCKS5 UDP packet too short".to_string());
    }
    if pkt[0] != 0x00 || pkt[1] != 0x00 {
        return Err("SOCKS5 UDP RSV bytes must be zero".to_string());
    }
    if pkt[2] != 0x00 {
        return Err("SOCKS5 UDP fragmentation not supported".to_string());
    }
    let atyp = pkt[3];
    match atyp {
        0x01 => {
            let ip = IpAddr::V4(Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]));
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((Socks5UdpTarget::Ip(ip), port, &pkt[10..]))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            if dlen == 0 || pkt.len() < 5 + dlen + 2 {
                return Err("SOCKS5 UDP domain truncated or empty".to_string());
            }
            let host = std::str::from_utf8(&pkt[5..5 + dlen])
                .map_err(|_| "Invalid domain UTF-8".to_string())?;
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Ok((Socks5UdpTarget::Domain(host), port, &pkt[7 + dlen..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return Err("SOCKS5 UDP IPv6 truncated".to_string());
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&pkt[4..20]);
            let ip = IpAddr::V6(Ipv6Addr::from(raw));
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((Socks5UdpTarget::Ip(ip), port, &pkt[22..]))
        }
        _ => Err(format!("Unsupported UDP ATYP: {atyp}")),
    }
}

pub fn encode_socks5_udp_into(src: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            } else {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
    }
    out.extend_from_slice(payload);
}

pub fn encode_socks5_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    encode_socks5_udp_into(src, payload, &mut out);
    out
}

pub async fn handle_socks4(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    if !state.hot_config().socks_enabled {
        let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        return Err("SOCKS service is disabled".to_string());
    }

    let peer_ip = peer_socket_ip(peer);
    let mut hdr = [0u8; 8];
    tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| "SOCKS4 header timeout".to_string())?
        .map_err(|e| format!("SOCKS4 header read error: {e}"))?;
    if hdr[0] != 0x04 || hdr[1] != 0x01 {
        let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        return Err("Unsupported SOCKS4 command (only CONNECT 0x01 supported)".to_string());
    }
    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let ip_bytes = [hdr[4], hdr[5], hdr[6], hdr[7]];
    let user_id = tokio::time::timeout(
        SOCKS_HANDSHAKE_TIMEOUT,
        read_cstring_bounded(&mut stream, 256),
    )
    .await
    .map_err(|_| "SOCKS4 userid timeout".to_string())??;

    let is_socks4a = ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0;
    let target_host = if is_socks4a {
        tokio::time::timeout(
            SOCKS_HANDSHAKE_TIMEOUT,
            read_cstring_bounded(&mut stream, 256),
        )
        .await
        .map_err(|_| "SOCKS4a domain timeout".to_string())??
    } else {
        Ipv4Addr::from(ip_bytes).to_string()
    };

    let mut creds = user_id.split_once(':');
    match state.proxy_access(peer_ip, creds).await {
        Ok(ProxyAccess::Authenticated) => {}
        Ok(ProxyAccess::Passwordless) => creds = None,
        Ok(ProxyAccess::Denied) => {
            let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return Err("SOCKS4 unauthorized".to_string());
        }
        Err(e) => {
            let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return Err(e.to_string());
        }
    }

    let mut outbound = match state.connect_outbound(&target_host, port).await {
        Ok(s) => s,
        Err(e) => {
            let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return Err(e.to_string());
        }
    };

    let proto_label = if is_socks4a { "SOCKS4a" } else { "SOCKS4" };
    let conn_guard = state.track_connection(peer, proto_label, creds.map(|(u, _)| u));

    stream
        .write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| format!("SOCKS4 reply failed: {e}"))?;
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

async fn read_cstring_bounded<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_len: usize,
) -> Result<String, String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < max_len {
        stream
            .read_exact(&mut b)
            .await
            .map_err(|e| format!("CString read error: {e}"))?;
        if b[0] == 0 {
            return String::from_utf8(out).map_err(|_| "Invalid UTF-8 in CString".to_string());
        }
        out.push(b[0]);
    }
    Err("CString exceeded maximum length".to_string())
}
