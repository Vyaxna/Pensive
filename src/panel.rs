use crate::http_proxy::ParsedHttp1Request;
use crate::panel_api::dispatch_api_post_or_delete;
use crate::panel_http::{
    PanelResponse, check_same_origin_headers, extract_basic_auth_from_headers,
    extract_cookie_values_from_headers, header_ci, read_h2_body_bounded, read_http1_body_bounded,
    write_h2_panel_response, write_http1_panel_response,
};
use crate::panel_metrics::build_prometheus_metrics;
use crate::panel_payloads::{
    build_activity_payload, build_connections_payload, build_init_payload,
    build_vless_xray_client_json, html_escape, parse_urlencoded, scoped_export,
};
use crate::state::{AppState, AuthError, peer_socket_ip};
use crate::trusttunnel::generate_trusttunnel_toml;
use bytes::Bytes;
use http::Request;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

const EMBEDDED_DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");
const EMBEDDED_LOGIN_HTML: &str = include_str!("../assets/login.html");
const EMBEDDED_STYLE_CSS: &str = include_str!("../assets/style.css");
const EMBEDDED_APP_JS: &str = include_str!("../assets/app.js");
const EMBEDDED_QR_JS: &str = include_str!("../assets/qr.js");
const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");
const TOTP_FIELD_HTML: &str = r#"<div class="field">
      <label for="totp">Authenticator Code (2FA)</label>
      <input id="totp" name="totp" type="text" inputmode="numeric"
        maxlength="6" placeholder="6-digit TOTP code" autocomplete="one-time-code" required>
    </div>"#;

fn render_login_html(state: &AppState, error_html: &str) -> String {
    let totp_slot = if state.admin_totp_enabled() {
        TOTP_FIELD_HTML
    } else {
        ""
    };
    EMBEDDED_LOGIN_HTML
        .replace("<!--TOTP_FIELD-->", totp_slot)
        .replace("<!--LOGIN_ERROR-->", error_html)
}

pub async fn handle_panel_request<S>(
    mut stream: S,
    peer: SocketAddr,
    req: ParsedHttp1Request,
    leftover: Vec<u8>,
    is_tls: bool,
    state: Arc<AppState>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut is_tls = is_tls
        || trusted_panel_https(
            peer_socket_ip(peer),
            &req.headers,
            state.panel_proxy.as_ref(),
        );
    let bad_framing = PanelResponse::new("400 Bad Request", "text/plain", Vec::new());
    let mut encodings = req.headers_named("transfer-encoding");
    let is_chunked = match encodings.next() {
        None => false,
        Some(value)
            if value.trim().eq_ignore_ascii_case("chunked") && encodings.next().is_none() =>
        {
            true
        }
        _ => return write_http1_panel_response(&mut stream, &bad_framing, is_tls).await,
    };
    let mut content_len = None;
    for value in req
        .headers_named("content-length")
        .flat_map(|v| v.split(','))
    {
        let v = value.trim();
        let Some(n) = v
            .parse::<usize>()
            .ok()
            .filter(|_| v.bytes().all(|b| b.is_ascii_digit()))
        else {
            return write_http1_panel_response(&mut stream, &bad_framing, is_tls).await;
        };
        if content_len.replace(n).is_some_and(|prev| prev != n) {
            return write_http1_panel_response(&mut stream, &bad_framing, is_tls).await;
        }
    }

    let body = match read_http1_body_bounded(&mut stream, leftover, content_len, is_chunked).await {
        Ok(b) => b,
        Err(status) => {
            let resp = PanelResponse::new(status, "text/plain; charset=utf-8", status.into());
            return write_http1_panel_response(&mut stream, &resp, is_tls).await;
        }
    };

    if !is_tls && let Some(edge) = &state.panel_discovery {
        let peer_ip = peer_socket_ip(peer);
        if body.is_empty()
            && req.method == "GET"
            && req.target == "/login"
            && let Some(reply) = edge.answer(peer_ip, &req.headers)
        {
            let response = PanelResponse::with_headers(
                "200 OK",
                "text/plain",
                Vec::new(),
                vec![("X-Panel-Reply", reply)],
            );
            return write_http1_panel_response(&mut stream, &response, true).await;
        }
        is_tls = edge.allows(peer_ip, &req.headers);
    }
    let mut resp = process_panel_request(
        &req.method,
        &req.target,
        &req.headers,
        &body,
        peer_socket_ip(peer),
        is_tls,
        &state,
    )
    .await;
    if req.method.eq_ignore_ascii_case("HEAD") {
        if !resp.status.starts_with("304 ") {
            resp.extra_headers
                .push(("Content-Length", resp.body.len().to_string()));
        }
        resp.body.clear();
    }
    write_http1_panel_response(&mut stream, &resp, is_tls).await
}

pub async fn handle_panel_h2_request(
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<(), String> {
    let method = req.method().as_str().to_string();
    let target = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut headers: Vec<(String, String)> = Vec::with_capacity(req.headers().len() + 1);
    if let Some(auth) = req.uri().authority() {
        headers.push(("host".to_string(), auth.as_str().to_string()));
    }
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            headers.push((k.as_str().to_string(), val.to_string()));
        }
    }
    let mut recv_body = req.into_body();
    let body = match read_h2_body_bounded(&mut recv_body).await {
        Ok(b) => b,
        Err(status) => {
            let resp = PanelResponse::new(status, "text/plain; charset=utf-8", status.into());
            return write_h2_panel_response(respond, resp, true).await;
        }
    };

    let mut resp = process_panel_request(
        &method,
        &target,
        &headers,
        &body,
        peer_socket_ip(peer),
        true,
        &state,
    )
    .await;
    if method.eq_ignore_ascii_case("HEAD") {
        if !resp.status.starts_with("304 ") {
            resp.extra_headers
                .push(("content-length", resp.body.len().to_string()));
        }
        resp.body.clear();
    }
    write_h2_panel_response(respond, resp, true).await
}

fn trusted_panel_https(
    peer: IpAddr,
    headers: &[(String, String)],
    proxy: Option<&(IpAddr, String)>,
) -> bool {
    let Some((ip, host)) = proxy else {
        return false;
    };
    if peer != *ip {
        return false;
    }
    forwarded_https(headers, host)
}

pub(crate) fn forwarded_https(headers: &[(String, String)], host: &str) -> bool {
    let unique = |name: &str| {
        let mut values = headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name));
        let value = values.next()?.1.trim();
        values.next().is_none().then_some(value)
    };
    unique("x-forwarded-proto").is_some_and(|v| v.eq_ignore_ascii_case("https"))
        && unique("host").is_some_and(|v| {
            v.strip_suffix(":443")
                .unwrap_or(v)
                .eq_ignore_ascii_case(host)
        })
}

fn panel_transport_allowed(require_secure: bool, is_tls: bool, peer: IpAddr) -> bool {
    !require_secure || is_tls || peer.is_loopback()
}

fn secure_context(is_tls: bool, peer: IpAddr, headers: &[(String, String)]) -> bool {
    if is_tls || !peer.is_loopback() {
        return is_tls;
    }
    header_ci(headers, "x-forwarded-proto").is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        || header_ci(headers, "cf-visitor").is_some_and(|v| {
            serde_json::from_str::<serde_json::Value>(v)
                .is_ok_and(|parsed| parsed["scheme"] == "https")
        })
}

fn cookie_secure_flag(is_tls: bool, peer: IpAddr, headers: &[(String, String)]) -> &'static str {
    if secure_context(is_tls, peer, headers) {
        "; Secure"
    } else {
        ""
    }
}

async fn process_panel_request(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
    peer_ip: IpAddr,
    is_tls: bool,
    state: &Arc<AppState>,
) -> PanelResponse {
    if !panel_transport_allowed(state.cookie_secure, is_tls, peer_ip) {
        return PanelResponse::new(
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"HTTPS is required for remote panel access. If your host terminates HTTPS, set PARSA_PANEL_HTTPS_HOST to your public panel hostname in .env and restart. Only use a trusted reverse proxy.".to_vec(),
        );
    }
    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let trimmed = raw_path.trim_end_matches('/');
    let path = if trimmed.is_empty() { "/" } else { trimmed };
    let read_only = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
    if !read_only {
        if !(method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("DELETE")) {
            return PanelResponse::new("405 Method Not Allowed", "text/plain", Vec::new());
        }
        if !check_same_origin_headers(headers)
            || header_ci(headers, "origin").is_some_and(|origin| {
                origin.trim().starts_with("https://") != secure_context(is_tls, peer_ip, headers)
            })
        {
            return PanelResponse::new(
                "403 Forbidden",
                "application/json",
                br#"{"error":"Origin rejected"}"#.to_vec(),
            );
        }
    }
    let inm = header_ci(headers, "if-none-match");

    match path {
        "/assets/logo.png" => {
            return PanelResponse::static_asset("image/png", EMBEDDED_LOGO_PNG, inm);
        }
        "/assets/style.css" => {
            return PanelResponse::static_asset(
                "text/css; charset=utf-8",
                EMBEDDED_STYLE_CSS.as_bytes(),
                inm,
            );
        }
        _ => {}
    }

    let export_path = path
        .strip_prefix("/api/")
        .or_else(|| path.strip_prefix('/'))
        .unwrap_or(path);
    if let Some((kind @ ("sub" | "profile"), token)) = export_path.split_once('/') {
        let profile = kind == "profile";
        if is_tls
            && read_only
            && let Some(data) = scoped_export(state, header_ci(headers, "host"), token, profile)
        {
            let (content_type, header) = if profile {
                (
                    "application/json; charset=utf-8",
                    (
                        "Content-Disposition",
                        "attachment; filename=\"parsa_tun_profile.json\"".to_string(),
                    ),
                )
            } else {
                (
                    "text/plain; charset=utf-8",
                    ("Profile-Update-Interval", "12".to_string()),
                )
            };
            return PanelResponse::with_headers(
                "200 OK",
                content_type,
                data.into_bytes(),
                vec![header],
            );
        }
        return PanelResponse::new(
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not Found".to_vec(),
        );
    }

    if path == "/login" {
        if method.eq_ignore_ascii_case("POST") {
            return build_login_post_response(peer_ip, body, is_tls, headers, state).await;
        }
        if !read_only {
            return PanelResponse::new("405 Method Not Allowed", "text/plain", Vec::new());
        }
        let html = render_login_html(state, "");
        return PanelResponse::new("200 OK", "text/html; charset=utf-8", html.into_bytes());
    }

    let session_candidates = extract_cookie_values_from_headers(headers, "parsa_session");
    let matched_sid = session_candidates
        .iter()
        .find(|sid| !sid.is_empty() && state.sessions.validate_session(sid).is_some());
    let authed = if matched_sid.is_some() {
        true
    } else if !state.admin_totp_enabled()
        && let Some((u, p)) = extract_basic_auth_from_headers(headers)
    {
        match state.verify_admin_credentials_async(peer_ip, &u, &p).await {
            Ok(valid) => valid,
            Err(AuthError::RateLimited(m)) => {
                return PanelResponse::with_headers(
                    "429 Too Many Requests",
                    "application/json",
                    serde_json::json!({"error": m}).to_string().into_bytes(),
                    vec![("Retry-After", "60".to_string())],
                );
            }
            Err(AuthError::Overloaded(m)) => {
                return PanelResponse::with_headers(
                    "503 Service Unavailable",
                    "application/json",
                    serde_json::json!({"error": m}).to_string().into_bytes(),
                    vec![("Retry-After", "2".to_string())],
                );
            }
            Err(AuthError::Internal(_)) => {
                return PanelResponse::new(
                    "500 Internal Server Error",
                    "application/json",
                    br#"{"error":"Authentication unavailable"}"#.to_vec(),
                );
            }
        }
    } else {
        false
    };

    if !authed {
        if path.starts_with("/api/") {
            return PanelResponse::new(
                "401 Unauthorized",
                "application/json",
                br#"{"error":"Unauthorized"}"#.to_vec(),
            );
        }
        return PanelResponse::with_headers(
            "302 Found",
            "text/plain",
            Vec::new(),
            vec![("Location", "/login".to_string())],
        );
    }

    if let Some(sid) = matched_sid
        && !read_only
    {
        let csrf_hdr = header_ci(headers, "x-csrf-token").unwrap_or("");
        if !state.sessions.verify_csrf(sid, csrf_hdr) {
            return PanelResponse::new(
                "403 Forbidden",
                "application/json",
                br#"{"error":"CSRF token or origin validation failed"}"#.to_vec(),
            );
        }
    }

    if path == "/logout" && method.eq_ignore_ascii_case("POST") {
        if let Some(sid) = matched_sid {
            state.sessions.remove_session(sid);
        }
        let sec_flag = cookie_secure_flag(is_tls, peer_ip, headers);
        let clear_sid =
            format!("parsa_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{sec_flag}");
        let clear_csrf = format!("parsa_csrf=; Path=/; SameSite=Lax; Max-Age=0{sec_flag}");
        return PanelResponse::with_headers(
            "200 OK",
            "application/json",
            br#"{"ok":true}"#.to_vec(),
            vec![("Set-Cookie", clear_sid), ("Set-Cookie", clear_csrf)],
        );
    }

    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        return build_authenticated_get_response(peer_ip, path, query, headers, state).await;
    }

    let (status, json_resp) = dispatch_api_post_or_delete(method, path, body, peer_ip, state).await;
    PanelResponse::new(
        status,
        "application/json; charset=utf-8",
        json_resp.into_bytes(),
    )
}

async fn build_login_post_response(
    peer_ip: IpAddr,
    body: &[u8],
    is_tls: bool,
    headers: &[(String, String)],
    state: &AppState,
) -> PanelResponse {
    let form = parse_urlencoded(body);
    let username = form.get("username").map(String::as_str).unwrap_or("");
    let password = form.get("password").map(String::as_str).unwrap_or("");
    let totp_code = form.get("totp").map(String::as_str);

    match state
        .create_admin_session(peer_ip, username, password, totp_code)
        .await
    {
        Ok(Some((sid, csrf))) => {
            state.retire_initial_password(username, password);
            let sec_flag = cookie_secure_flag(is_tls, peer_ip, headers);
            let c1 = format!(
                "parsa_session={sid}; Path=/; HttpOnly; SameSite=Lax; \
                     Max-Age=86400{sec_flag}"
            );
            let c2 = format!(
                "parsa_csrf={csrf}; Path=/; SameSite=Lax; \
                     Max-Age=86400{sec_flag}"
            );
            PanelResponse::with_headers(
                "302 Found",
                "text/plain",
                Vec::new(),
                vec![
                    ("Location", "/".to_string()),
                    ("Set-Cookie", c1),
                    ("Set-Cookie", c2),
                ],
            )
        }
        Ok(None) => {
            let html =
                render_login_html(state, r#"<div class="error">Invalid login details.</div>"#);
            PanelResponse::new(
                "401 Unauthorized",
                "text/html; charset=utf-8",
                html.into_bytes(),
            )
        }
        Err(AuthError::RateLimited(msg)) => {
            let safe = html_escape(&msg);
            let err_div = format!(r#"<div class="error">{safe}</div>"#);
            let html = render_login_html(state, &err_div);
            PanelResponse::with_headers(
                "429 Too Many Requests",
                "text/html; charset=utf-8",
                html.into_bytes(),
                vec![("Retry-After", "60".to_string())],
            )
        }
        Err(AuthError::Overloaded(msg)) => {
            let safe = html_escape(&msg);
            let err_div = format!(r#"<div class="error">{safe}</div>"#);
            let html = render_login_html(state, &err_div);
            PanelResponse::with_headers(
                "503 Service Unavailable",
                "text/html; charset=utf-8",
                html.into_bytes(),
                vec![("Retry-After", "2".to_string())],
            )
        }
        Err(AuthError::Internal(_)) => {
            let html = render_login_html(
                state,
                r#"<div class="error">Authentication service error.</div>"#,
            );
            PanelResponse::new(
                "500 Internal Server Error",
                "text/html; charset=utf-8",
                html.into_bytes(),
            )
        }
    }
}

fn resolve_client_ip(peer_ip: IpAddr, headers: &[(String, String)]) -> IpAddr {
    if !peer_ip.is_loopback() {
        return peer_ip;
    }
    for hdr_name in ["cf-connecting-ip", "x-real-ip"] {
        if let Some(val) = header_ci(headers, hdr_name)
            && let Ok(ip) = val.trim().parse::<IpAddr>()
            && !crate::dns::is_bogon_or_private_ip(ip)
        {
            return ip;
        }
    }
    if let Some(xff) = header_ci(headers, "x-forwarded-for") {
        for part in xff.split(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>()
                && !crate::dns::is_bogon_or_private_ip(ip)
            {
                return ip;
            }
        }
    }
    peer_ip
}

async fn build_authenticated_get_response(
    peer_ip: IpAddr,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    state: &Arc<AppState>,
) -> PanelResponse {
    let inm = header_ci(headers, "if-none-match");
    let host_hdr = header_ci(headers, "host");
    match path {
        "/" | "/assets/dashboard.html" => PanelResponse::new(
            "200 OK",
            "text/html; charset=utf-8",
            EMBEDDED_DASHBOARD_HTML.as_bytes().to_vec(),
        ),
        "/assets/app.js" => PanelResponse::static_asset(
            "application/javascript; charset=utf-8",
            EMBEDDED_APP_JS.as_bytes(),
            inm,
        ),
        "/assets/qr.js" => PanelResponse::static_asset(
            "application/javascript; charset=utf-8",
            EMBEDDED_QR_JS.as_bytes(),
            inm,
        ),
        "/api/activity" => {
            let client_ip = resolve_client_ip(peer_ip, headers);
            let Ok(slot) = Arc::clone(&state.poll_slots).try_acquire_owned() else {
                return PanelResponse::new(
                    "200 OK",
                    "application/json; charset=utf-8",
                    br#"{"busy":true}"#.to_vec(),
                );
            };
            let guard = state.enter_task();
            let shared = Arc::clone(state);
            let job = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                let _slot = slot;
                build_activity_payload(&shared, client_ip)
            });
            match job.await {
                Ok(data) => PanelResponse::new(
                    "200 OK",
                    "application/json; charset=utf-8",
                    data.into_bytes(),
                ),
                Err(_) => PanelResponse::new(
                    "503 Service Unavailable",
                    "application/json; charset=utf-8",
                    br#"{"error":"Activity unavailable"}"#.to_vec(),
                ),
            }
        }
        "/api/init" => {
            state.ensure_public_ip_for_host(host_hdr).await;
            let display_ip = resolve_client_ip(peer_ip, headers);
            let payload = build_init_payload(state, display_ip, host_hdr);
            PanelResponse::new(
                "200 OK",
                "application/json; charset=utf-8",
                payload.into_bytes(),
            )
        }
        "/api/ips" => {
            let ips: Vec<serde_json::Value> = state
                .settings
                .read()
                .authorized_ips
                .iter()
                .map(|e| {
                    let canonical = e.rule.canonical_string();
                    serde_json::json!({
                        "ip": canonical,
                        "label": e.label,
                        "used_bytes": state.used_bytes_for_rule(&canonical)
                    })
                })
                .collect();
            let display_ip = resolve_client_ip(peer_ip, headers);
            let body = serde_json::json!({
                "ip": display_ip.to_string(),
                "authorized_ips": ips
            })
            .to_string();
            PanelResponse::new(
                "200 OK",
                "application/json; charset=utf-8",
                body.into_bytes(),
            )
        }
        "/metrics" => PanelResponse::new(
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            build_prometheus_metrics(state).into_bytes(),
        ),
        "/api/connections" => PanelResponse::new(
            "200 OK",
            "application/json; charset=utf-8",
            build_connections_payload(state).into_bytes(),
        ),
        "/api/tls-cert" => {
            let pem = state.pki.read().ca_cert_pem.clone();
            PanelResponse::with_headers(
                "200 OK",
                "application/x-pem-file",
                pem.into_bytes(),
                vec![(
                    "Content-Disposition",
                    "attachment; filename=\"parsa_root_ca.crt\"".to_string(),
                )],
            )
        }
        "/api/trusttunnel/cert.pem" => {
            let pem = state.pki.read().server_cert_pem.clone();
            PanelResponse::with_headers(
                "200 OK",
                "application/x-pem-file",
                pem.into_bytes(),
                vec![(
                    "Content-Disposition",
                    "attachment; filename=\"parsa_server_cert.pem\"".to_string(),
                )],
            )
        }
        "/api/trusttunnel/client-config" => {
            state.ensure_public_ip_for_host(host_hdr).await;
            let q = parse_urlencoded(query.as_bytes());
            let mode = q.get("mode").map(String::as_str).unwrap_or("tun");
            let toml = generate_trusttunnel_toml(state, mode, host_hdr);
            PanelResponse::new(
                "200 OK",
                "application/toml; charset=utf-8",
                toml.into_bytes(),
            )
        }
        "/api/vless/client-config" => {
            state.ensure_public_ip_for_host(host_hdr).await;
            let json = build_vless_xray_client_json(state, host_hdr);
            PanelResponse::new(
                "200 OK",
                "application/json; charset=utf-8",
                json.into_bytes(),
            )
        }
        _ => PanelResponse::new(
            "404 Not Found",
            "application/json",
            br#"{"error":"Not Found"}"#.to_vec(),
        ),
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn panel_proxy_requires_exact_peer_host_and_unambiguous_https() {
        let ip = "192.0.2.10".parse().unwrap();
        let proxy = (ip, "panel.example".to_owned());
        let mut h = vec![
            ("Host".into(), "Panel.example:443".into()),
            ("X-Forwarded-Proto".into(), "https".into()),
        ];
        let ok = |headers: &[(String, String)]| trusted_panel_https(ip, headers, Some(&proxy));
        assert!(ok(&h));
        assert!(!trusted_panel_https(ip, &h, None));
        assert!(!trusted_panel_https(
            "192.0.2.11".parse().unwrap(),
            &h,
            Some(&proxy)
        ));
        assert!(!ok(&h[..1]));
        assert!(!ok(&h[1..]));
        for i in 0..2 {
            h.push(h[i].clone());
            assert!(!ok(&h));
            h.pop();
        }
        for scheme in ["http", "https,http", "http, https", ""] {
            h[1].1 = scheme.into();
            assert!(!ok(&h));
        }
        h[1].1 = "HTTPS".into();
        h[0].1 = "panel.example".into();
        assert!(ok(&h));
        h[0].1 = "panel.example.invalid".into();
        assert!(!ok(&h));
    }

    #[test]
    fn secure_panel_accepts_direct_tls_and_local_http_only() {
        let remote = "192.0.2.1".parse().unwrap();
        let local = "127.0.0.1".parse().unwrap();
        let headers = vec![
            ("X-Forwarded-Proto".to_owned(), "https".to_owned()),
            ("X-Real-IP".to_owned(), "1.1.1.1".to_owned()),
        ];
        assert!(!panel_transport_allowed(true, false, remote));
        assert!(panel_transport_allowed(true, true, remote));
        assert!(panel_transport_allowed(true, false, local));
        assert!(!secure_context(false, remote, &headers));
        assert!(secure_context(false, local, &headers));
        assert_eq!(resolve_client_ip(remote, &headers), remote);
        assert_eq!(cookie_secure_flag(true, remote, &[]), "; Secure");
    }
}
