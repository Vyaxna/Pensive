use crate::config::{AuthMode, CidrRule, parse_and_validate_reality_decoy};
use crate::dns_cache::global_dns_cache;
use crate::state::{AppState, PersistedSettings, VlessUser};
use base64::Engine;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::atomic::Ordering;

pub fn resolve_display_host(state: &AppState, browser_host_hdr: Option<&str>) -> String {
    let cfg_host = state.settings.read().host.clone();
    if !cfg_host.is_empty() && !crate::state_outbound::is_private_ip_str(&cfg_host) {
        return cfg_host;
    }
    let browser_host = browser_host_hdr
        .map(crate::state_outbound::extract_host_from_header)
        .filter(|h| !h.is_empty() && *h != "0.0.0.0");
    if let Some(h) = browser_host
        && let Ok(ip) = h.parse::<IpAddr>()
        && !crate::dns::is_bogon_or_private_ip(ip)
    {
        return ip.to_string();
    }
    if let Some(detected) = state.detected_public_ip.read().clone() {
        return detected;
    }
    if let Some(h) = browser_host {
        return h.to_string();
    }
    if !cfg_host.is_empty() {
        return cfg_host;
    }
    String::new()
}

fn active_addresses(state: &AppState) -> Vec<IpAddr> {
    let mut addresses: Vec<_> = state
        .active_conns
        .iter()
        .map(|c| c.ip.to_canonical())
        .collect();
    addresses.sort_unstable();
    addresses
}

fn matching_count(addresses: &[IpAddr], rule: &CidrRule) -> usize {
    let (low, high) = match *rule {
        CidrRule::V4 { net, mask, .. } => {
            (IpAddr::V4(net.into()), IpAddr::V4((net | !mask).into()))
        }
        CidrRule::V6 { net, mask, .. } => {
            (IpAddr::V6(net.into()), IpAddr::V6((net | !mask).into()))
        }
    };
    let start = addresses.partition_point(|addr| *addr < low);
    addresses[start..].partition_point(|addr| *addr <= high)
}

pub fn build_activity_payload(state: &AppState, client_ip: IpAddr) -> String {
    let (rules, revision, mode) = {
        let Some(settings) = state.settings.try_read() else {
            return r#"{"busy":true}"#.to_owned();
        };
        (
            settings
                .authorized_ips
                .iter()
                .map(|entry| entry.rule.clone())
                .collect::<Vec<_>>(),
            state.dashboard_revision.load(Ordering::Acquire),
            settings.auth_mode,
        )
    };
    let addresses = active_addresses(state);
    let activity: Vec<_> = rules
        .iter()
        .map(|rule| {
            (
                matching_count(&addresses, rule),
                state.used_bytes_for_rule(&rule.canonical_string()),
            )
        })
        .collect();
    json!({
        "revision":revision,
        "total_bytes":state.total_bytes.load(Ordering::Relaxed),
        "uptime":state.uptime_string(),
        "active_connections_count":addresses.len(),
        "my_ip_authorized":(client_ip.is_loopback() && mode != AuthMode::Either) || rules.iter().any(|r| r.matches(client_ip)),
        "activity":activity
    })
    .to_string()
}

pub fn build_init_payload(
    state: &AppState,
    client_ip: IpAddr,
    browser_host_hdr: Option<&str>,
) -> String {
    let host = resolve_display_host(state, browser_host_hdr);
    let (s, proxy_secret, revision) = {
        let settings = state.settings.read();
        let secret = state.proxy_client_secret.read();
        (
            settings.clone(),
            secret.clone(),
            state.dashboard_revision.load(Ordering::Acquire),
        )
    };
    let (cert_sha256, expires_at) = {
        let pki = state.pki.read();
        (pki.server_cert_sha256.clone(), pki.expires_at_iso.clone())
    };
    let port = s.port;
    let endpoint = if host.is_empty() {
        format!("127.0.0.1:{port}")
    } else {
        crate::outbound::format_authority(&host, port)
    };

    let (socks5_uri, http_proxy_uri, https_proxy_uri) = if host.is_empty() {
        (String::new(), String::new(), String::new())
    } else {
        let u = percent_encode_query_component(&s.proxy_username);
        let p = percent_encode_query_component(proxy_secret.as_str());
        (
            format!("socks5://{u}:{p}@{endpoint}"),
            format!("http://{u}:{p}@{endpoint}"),
            format!("https://{u}:{p}@{endpoint}"),
        )
    };

    let addresses = active_addresses(state);
    let authorized_ips: Vec<Value> = s
        .authorized_ips
        .iter()
        .map(|e| {
            let canonical = e.rule.canonical_string();
            let active_streams = matching_count(&addresses, &e.rule);
            json!({
                "ip": canonical, "label": e.label, "active_streams": active_streams,
                "used_bytes": state.used_bytes_for_rule(&canonical)
            })
        })
        .collect();

    let mut proxies_map = serde_json::Map::new();
    for (id, p) in &s.proxies {
        proxies_map.insert(
            id.clone(),
            json!({
                "id": p.id, "label": p.label, "scheme": p.scheme, "host": p.host,
                "port": p.port, "timeout": p.timeout_sec, "username": p.username,
                "status": p.status, "latency_ms": p.latency_ms, "last_error": p.last_error
            }),
        );
    }

    let sub_json = build_subscription_json(state, browser_host_hdr);
    let sub_url = sub_json
        .get("subscription_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let (dns_hits, dns_misses, dns_entries) = global_dns_cache().stats();

    let credential_locks = json!({
        "admin_username_pinned": state.admin_username_pinned,
        "admin_password_pinned": state.admin_password_pinned,
        "proxy_username_pinned": state.proxy_username_pinned,
        "proxy_password_pinned": state.proxy_password_pinned,
    });

    json!({
        "my_ip": client_ip.to_string(),
        "my_ip_authorized": state.is_ip_allowlisted(client_ip),
        "auth_mode": s.auth_mode.as_str(),
        "auth_mode_pinned": state.auth_mode_pinned,
        "host_pinned": state.host_pinned,
        "credential_locks": credential_locks,
        "open_access_allowed": state.allow_open_access,
        "allow_private_targets": state.allow_private_targets,
        "tls_strict_256bit": state.tls_strict_256bit,
        "dns_mode": state.dns_mode.as_str(),
        "log_format": state.log_format.as_str(),
        "worker_threads": state.worker_threads,
        "vault_encryption_enabled": state.vault_encryption_enabled(),
        "admin_totp_enabled": state.admin_totp_enabled(),
        "dns_cache": {
            "hits": dns_hits,
            "misses": dns_misses,
            "entries": dns_entries
        },
        "total_bytes": state.total_bytes.load(Ordering::Relaxed),
        "active_connections_count": addresses.len(),
        "revision": revision,
        "uptime": state.uptime_string(),
        "authorized_ips": authorized_ips,
        "services": {
            "http_proxy": s.http_proxy_enabled,
            "socks": s.socks_enabled,
            "vless": s.vless_enabled,
            "trusttunnel": s.trusttunnel_enabled,
            "mtproto": s.mtproto_enabled
        },
        "proxy": {
            "host": host,
            "port": port,
            "endpoint": endpoint,
            "tls_version": "TLS 1.3",
            "tls_cert_sha256": cert_sha256,
            "tls_cert_expires_at": expires_at,
            "username": s.proxy_username,
            "password": proxy_secret.as_str(),
            "socks5_uri": socks5_uri,
            "http_proxy_uri": http_proxy_uri,
            "https_proxy_uri": https_proxy_uri
        },
        "proxies": proxies_map,
        "mtproto": build_mtproto_json(state, browser_host_hdr),
        "trusttunnel": build_trusttunnel_json(state, browser_host_hdr),
        "vless": build_vless_json(state, browser_host_hdr),
        "subscription": sub_json,
        "settings": {
            "host": host,
            "port": port,
            "admin_username": s.admin_username,
            "proxy_username": s.proxy_username,
            "mtproto_cloak_domain": s.mtproto_cloak_domain,
            "trusttunnel_sni": s.trusttunnel_sni,
            "auth_mode": s.auth_mode.as_str(),
            "require_credentials_for_allowlisted": s.auth_mode == AuthMode::Dual,
            "outbound_proxy_id": s.outbound_proxy_id,
            "outbound_fallback_mode": s.outbound_fallback_mode,
            "tls_cert_expires_at": expires_at,
            "subscription_url": sub_url
        }
    })
    .to_string()
}

pub fn build_mtproto_json(state: &AppState, browser_host_hdr: Option<&str>) -> Value {
    let host = resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    let domain_hex = hex::encode(s.mtproto_cloak_domain.as_bytes());
    let ee_secret = format!("ee{}{}", s.mtproto_secret_hex, domain_hex);
    let dd_secret = format!("dd{}", s.mtproto_secret_hex);
    let (tme_ee, tme_dd) = if host.is_empty() {
        (String::new(), String::new())
    } else {
        (
            format!(
                "https://t.me/proxy?server={}&port={}&secret={}",
                percent_encode_query_component(&host),
                s.port,
                ee_secret
            ),
            format!(
                "https://t.me/proxy?server={}&port={}&secret={}",
                percent_encode_query_component(&host),
                s.port,
                dd_secret
            ),
        )
    };
    json!({
        "enabled": s.mtproto_enabled,
        "server_address": host,
        "port": s.port,
        "secret_mode": s.mtproto_secret_mode,
        "cloak_domain": s.mtproto_cloak_domain,
        "cloak_fallback": s.mtproto_cloak_fallback,
        "secret_hex": s.mtproto_secret_hex,
        "ee_secret": ee_secret,
        "dd_secret": dd_secret,
        "tme_ee_uri": tme_ee,
        "tme_dd_uri": tme_dd
    })
}

pub fn build_trusttunnel_json(state: &AppState, browser_host_hdr: Option<&str>) -> Value {
    let host = resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    let secret = state.proxy_client_secret.read();
    json!({
        "enabled": s.trusttunnel_enabled,
        "server_address": host,
        "port": s.port,
        "cert_domain": host,
        "custom_sni": s.trusttunnel_sni,
        "username": s.proxy_username,
        "password": secret.as_str(),
        "client_socks_port": s.trusttunnel_client_socks_port
    })
}

fn format_vless_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

pub fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn build_vless_xhttp_uri(
    uuid: &str,
    host: &str,
    port: u16,
    sni: &str,
    path: &str,
    mode: &str,
    fp: &str,
    tag: &str,
    reality_pbk: &str,
    reality_sid: &str,
) -> String {
    if host.is_empty() {
        return String::new();
    }
    let eff_sni = if sni.is_empty() {
        "www.microsoft.com"
    } else {
        sni
    };
    let enc_sni = percent_encode_query_component(eff_sni);
    let enc_fp = percent_encode_query_component(fp);
    let enc_pbk = percent_encode_query_component(reality_pbk);
    let enc_sid = percent_encode_query_component(reality_sid);
    let enc_path = percent_encode_query_component(path);
    let enc_mode = percent_encode_query_component(mode);
    let enc_tag = percent_encode_query_component(tag);
    let host_part = format_vless_host(host);

    format!(
        "vless://{uuid}@{host_part}:{port}?encryption=none&security=reality\
         &sni={enc_sni}&fp={enc_fp}&pbk={enc_pbk}&sid={enc_sid}&spx=%2F\
         &type=xhttp&path={enc_path}&mode={enc_mode}#{enc_tag}"
    )
}

fn subscription_link(s: &PersistedSettings, host: &str, user: &VlessUser) -> String {
    if !s.vless_enabled || host.is_empty() {
        return String::new();
    }
    format!(
        "https://{}/sub/{}",
        crate::outbound::format_authority(host, s.port),
        user.subscription_token
    )
}

pub fn build_vless_json(state: &AppState, browser_host_hdr: Option<&str>) -> Value {
    let host = resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    let (decoy_host, _) = parse_and_validate_reality_decoy(&s.reality_decoy)
        .unwrap_or_else(|_| ("www.microsoft.com".to_string(), 443));

    let users: Vec<Value> = s
        .vless_users
        .iter()
        .map(|u| {
            let uri = build_vless_xhttp_uri(
                &u.id,
                &host,
                s.port,
                &decoy_host,
                "/xhttp-pensive",
                "stream-one",
                &s.vless_fingerprint,
                &u.label,
                &s.reality_public_key,
                &s.reality_short_id,
            );
            json!({
                "id": u.id,
                "label": u.label,
                "subscription_url": subscription_link(&s,&host,u),
                "vless_uri": uri
            })
        })
        .collect();

    json!({
        "enabled": s.vless_enabled,
        "server_address": host,
        "port": s.port,
        "fingerprint": s.vless_fingerprint,
        "reality_public_key": s.reality_public_key,
        "reality_short_id": s.reality_short_id,
        "reality_decoy": s.reality_decoy,
        "sub_xhttp_one": s.sub_xhttp_one,
        "sub_xhttp_up": s.sub_xhttp_up,
        "sub_xhttp_packet": s.sub_xhttp_packet,
        "subscription_url": users.first().map(|u| &u["subscription_url"]),
        "users": users
    })
}

fn subscription_entries(s: &PersistedSettings, host: &str, u: &VlessUser) -> Vec<Value> {
    let (decoy_host, _) = parse_and_validate_reality_decoy(&s.reality_decoy)
        .unwrap_or_else(|_| ("www.microsoft.com".to_string(), 443));

    let mut entries = Vec::new();
    if s.vless_enabled && !host.is_empty() {
        let fp = &s.vless_fingerprint;
        let modes = [
            (s.sub_xhttp_one, "vless_xhttp_one", "stream-one", "One"),
            (s.sub_xhttp_up, "vless_xhttp_up", "stream-up", "Up"),
            (
                s.sub_xhttp_packet,
                "vless_xhttp_packet",
                "packet-up",
                "Packet",
            ),
        ];
        for (enabled, key, mode, tag) in modes {
            if enabled {
                let uri = build_vless_xhttp_uri(
                    &u.id,
                    host,
                    s.port,
                    &decoy_host,
                    "/xhttp-pensive",
                    mode,
                    fp,
                    &format!("Pensive-XHTTP-{tag}-{}", u.label),
                    &s.reality_public_key,
                    &s.reality_short_id,
                );
                entries.push(json!({
                    "key": key,
                    "name": format!("VLESS XHTTP ({mode}) - {}", u.label),
                    "uri": uri
                }));
            }
        }
    }
    entries
}

pub fn build_subscription_json(state: &AppState, browser_host_hdr: Option<&str>) -> Value {
    let host = resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    let Some(user) = s.vless_users.first() else {
        return json!({"subscription_url":"", "entries":[]});
    };
    json!({
        "subscription_url": subscription_link(&s, &host, user),
        "entries": subscription_entries(&s, &host, user)
    })
}

pub(crate) fn scoped_export(
    state: &AppState,
    host_header: Option<&str>,
    token: &str,
    profile: bool,
) -> Option<String> {
    if token.len() != 32 {
        return None;
    }
    let host = resolve_display_host(state, host_header);
    let s = state.settings.read();
    if !s.vless_enabled || host.is_empty() {
        return None;
    }
    let user = s.vless_users.iter().find(|u| {
        crate::crypto::constant_time_eq(token.as_bytes(), u.subscription_token.as_bytes())
    })?;
    if profile {
        return Some(tun_profile(&s, &host, &user.id));
    }
    let entries = subscription_entries(&s, &host, user);
    let lines: Vec<_> = entries
        .iter()
        .filter_map(|item| item.get("uri")?.as_str())
        .collect();
    Some(base64::engine::general_purpose::STANDARD.encode(lines.join("\n")))
}

pub fn build_vless_xray_client_json(state: &AppState, browser_host_hdr: Option<&str>) -> String {
    let host = resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    let uuid = s
        .vless_users
        .first()
        .map(|u| u.id.as_str())
        .unwrap_or("00000000-0000-4000-8000-000000000000");
    let (decoy_host, _) = parse_and_validate_reality_decoy(&s.reality_decoy)
        .unwrap_or_else(|_| ("www.microsoft.com".to_string(), 443));

    serde_json::to_string_pretty(&json!({
        "inbounds": [{
            "port": 10808,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": { "udp": true }
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": s.port,
                    "users": [{ "id": uuid, "encryption": "none" }]
                }]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "reality",
                "realitySettings": {
                    "serverName": decoy_host,
                    "fingerprint": s.vless_fingerprint,
                    "show": false,
                    "publicKey": s.reality_public_key,
                    "shortId": s.reality_short_id,
                    "spiderX": "/"
                },
                "xhttpSettings": {
                    "path": "/xhttp-pensive",
                    "mode": "stream-one"
                }
            }
        }]
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

pub fn build_xray_tun_profile_json(state: &AppState, browser_host_hdr: Option<&str>) -> String {
    let host = resolve_display_host(state, browser_host_hdr);
    let s = state.settings.read();
    s.vless_users
        .first()
        .map(|u| tun_profile(&s, &host, &u.id))
        .unwrap_or_default()
}

fn tun_profile(s: &PersistedSettings, host: &str, uuid: &str) -> String {
    let port = s.port;
    let (decoy_host, _) = parse_and_validate_reality_decoy(&s.reality_decoy)
        .unwrap_or_else(|_| ("www.microsoft.com".to_string(), 443));

    let val = json!({
        "log": { "loglevel": "debug" },
        "dns": {
            "hosts": { "dns.google": ["8.8.8.8"] },
            "servers": [
                { "address": "1.1.1.1", "skipFallback": true, "domains": ["geosite:google"] },
                "8.8.8.8"
            ]
        },
        "inbounds": [
            {
                "tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "mixed",
                "settings": { "udp": true }
            },
            {
                "tag": "tun", "protocol": "tun",
                "settings": {
                    "name": "xray_tun", "MTU": 9000,
                    "gateway": ["172.18.0.1/30", "fc00::172:18:0:1/126"],
                    "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                    "autoOutboundsInterface": "auto"
                }
            }
        ],
        "outbounds": [
            {
                "tag": "proxy", "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{"id": uuid, "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "xhttpSettings": { "path": "/xhttp-pensive", "mode": "stream-one" },
                    "realitySettings": {
                        "serverName": decoy_host,
                        "fingerprint": s.vless_fingerprint,
                        "show": false,
                        "publicKey": s.reality_public_key,
                        "shortId": s.reality_short_id,
                        "spiderX": "/"
                    }
                }
            },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
            { "tag": "dns", "protocol": "dns" }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                { "port": "135,137-139,5353", "network": "udp", "outboundTag": "block" },
                { "port": "53", "outboundTag": "dns" },
                { "outboundTag": "direct", "process": ["xray/", "sing-box.exe"] },
                { "type": "field", "port": "443", "network": "udp", "outboundTag": "block" },
                { "type": "field", "port": "0-65535", "outboundTag": "proxy" }
            ]
        }
    });

    serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string())
}

pub fn build_connections_payload(state: &AppState) -> String {
    let list: Vec<Value> = state
        .active_conns
        .iter()
        .map(|item| {
            let c = item.value();
            json!({
                "id": c.id,
                "ip": c.ip.to_string(),
                "peer_port": c.peer_port,
                "protocol": c.protocol,
                "username": c.username,
                "connected_at": c.connected_at,
                "bytes": c.bytes.load(Ordering::Relaxed)
            })
        })
        .collect();
    json!({ "connections": list }).to_string()
}

pub use crate::panel_http::{html_escape, parse_urlencoded};
