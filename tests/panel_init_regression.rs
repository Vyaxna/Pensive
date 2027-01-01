use parsa::config::{AppConfig, Argon2Config, AuthMode, LogFormat};
use parsa::dns::DnsResolutionMode;
use parsa::serve_listener;
use parsa::state::AppState;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

fn make_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "parsa_panel_it_{}_{}_{}",
        tag,
        std::process::id(),
        parsa::crypto::random_hex(4).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_panel_server(
    cookie_secure: bool,
    totp: Option<&str>,
) -> (u16, Arc<AppState>, oneshot::Sender<()>, PathBuf) {
    start_panel_fixture(cookie_secure, totp, TestCredentials::Pinned).await
}

enum TestCredentials {
    Pinned,
    Saved,
    Generated,
}

async fn start_panel_fixture(
    cookie_secure: bool,
    totp: Option<&str>,
    credentials: TestCredentials,
) -> (u16, Arc<AppState>, oneshot::Sender<()>, PathBuf) {
    let dir = make_test_dir("panel");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg = AppConfig {
        port,
        data_dir: dir.clone(),
        auth_mode_override: Some(AuthMode::CredentialsOnly),
        allow_open_access: false,
        allow_private_targets: false,
        tls_strict_256bit: false,
        admin_username_override: Some("admin".to_string()),
        admin_password_override: Some(Zeroizing::new("AdminSecret123!".to_string())),
        proxy_username_override: Some("proxy".to_string()),
        proxy_password_override: Some(Zeroizing::new("ProxySecret456!".to_string())),
        password_file_used: false,
        panel_https_host: None,
        panel_proxy: Some(("192.0.2.10".parse().unwrap(), "panel.example".into())),
        public_host_override: Some("127.0.0.1".to_string()),
        cookie_secure,
        master_key: None,
        admin_totp_secret: totp.map(|s| Zeroizing::new(s.to_owned())),
        dns_mode: DnsResolutionMode::DotWithFallback,
        log_format: LogFormat::Compact,
        low_resource: false,
        download_kib_per_sec: 0,
        worker_threads: 2,
        argon2: Argon2Config {
            memory_kib: 4096,
            time_cost: 1,
            parallelism: 1,
            auth_concurrency: 2,
        },
    };
    if matches!(credentials, TestCredentials::Saved) {
        AppState::initialize(cfg.clone()).await.unwrap();
    }
    if !matches!(credentials, TestCredentials::Pinned) {
        cfg.admin_password_override = None;
        cfg.proxy_password_override = None;
    }
    let state = Arc::new(AppState::initialize(cfg).await.unwrap());
    let (tx, rx) = oneshot::channel::<()>();
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, st, async move {
            let _ = rx.await;
        })
        .await;
    });
    (port, state, tx, dir)
}

async fn send_raw_http1(port: u16, req_text: &str) -> (String, String) {
    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    cli.write_all(req_text.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), cli.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let full = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = full.split_once("\r\n\r\n").unwrap_or((&full, ""));
    (head.to_string(), body.to_string())
}

fn extract_set_cookie_sid(headers: &str) -> Option<String> {
    for line in headers.lines() {
        let low = line.to_ascii_lowercase();
        if low.starts_with("set-cookie:") && low.contains("parsa_session=") {
            let (_, rhs) = line.split_once("parsa_session=")?;
            return rhs.split(';').next().map(str::trim).map(str::to_string);
        }
    }
    None
}

#[tokio::test]
async fn test_panel_http_login_cookie_context_and_api_init_payload() {
    let (port, _state, shutdown, dir) = start_panel_server(true, None).await;

    // 1. Unauthenticated GET /api/init must return 401 JSON (never 302 /login HTML).
    let (h_unauth, b_unauth) = send_raw_http1(
        port,
        &format!("GET /api/init HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )
    .await;
    assert!(h_unauth.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(b_unauth.contains("Unauthorized"));

    // 2. Plain HTTP login with cookie_secure=true must omit '; Secure' so HTTP panels work.
    let login_body = "username=admin&password=AdminSecret123!";
    let (h_plain, _) = send_raw_http1(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n\
             {login_body}",
            login_body.len()
        ),
    )
    .await;
    assert!(h_plain.starts_with("HTTP/1.1 302 Found"));
    assert!(
        !h_plain.to_ascii_lowercase().contains("; secure"),
        "Plain HTTP login must not mark cookies Secure: {h_plain}"
    );
    assert!(
        h_plain.to_ascii_lowercase().contains("samesite=lax"),
        "Login cookies must use SameSite=Lax: {h_plain}"
    );
    let sid = extract_set_cookie_sid(&h_plain).expect("parsa_session cookie must be present");

    // 3. Reverse-proxied HTTPS header must preserve '; Secure'.
    let (h_xfp, _) = send_raw_http1(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Forwarded-Proto: https\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n\
             {login_body}",
            login_body.len()
        ),
    )
    .await;
    assert!(h_xfp.starts_with("HTTP/1.1 302 Found"));
    assert!(
        h_xfp.to_ascii_lowercase().contains("; secure"),
        "HTTPS proxy header login must keep Secure flag: {h_xfp}"
    );

    // 4. Authenticated GET /, concurrent /assets/qr.js + /assets/app.js + /api/init, and
    // duplicate stale cookie handling must keep session intact without redirecting to /login.
    let (h_dash, b_dash) = send_raw_http1(
        port,
        &format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Cookie: parsa_session={sid}\r\n\r\n"
        ),
    )
    .await;
    assert!(h_dash.starts_with("HTTP/1.1 200 OK"), "{h_dash}");
    assert!(b_dash.contains("/assets/app.js?v=12"));

    let req_qr = format!(
        "GET /assets/qr.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Cookie: parsa_session={sid}\r\n\r\n"
    );
    let req_js = format!(
        "GET /assets/app.js?v=12 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Cookie: parsa_session={sid}\r\n\r\n"
    );
    let req_init_dup = format!(
        "GET /api/init HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Cookie: parsa_session=stale_old_sid; parsa_session={sid}\r\n\r\n"
    );
    let (r_qr, r_js, r_init_dup) = tokio::join!(
        send_raw_http1(port, &req_qr),
        send_raw_http1(port, &req_js),
        send_raw_http1(port, &req_init_dup),
    );
    assert!(r_qr.0.starts_with("HTTP/1.1 200 OK"), "qr.js: {}", r_qr.0);
    assert!(r_js.0.starts_with("HTTP/1.1 200 OK"), "app.js: {}", r_js.0);
    assert!(
        r_init_dup.0.starts_with("HTTP/1.1 200 OK"),
        "{}",
        r_init_dup.0
    );

    for path in ["/api/init", "/api/init/"] {
        let (h_init, b_init) = send_raw_http1(
            port,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Cookie: parsa_session={sid}\r\n\r\n"
            ),
        )
        .await;
        assert!(h_init.starts_with("HTTP/1.1 200 OK"), "{path}: {h_init}");
        let parsed: serde_json::Value = serde_json::from_str(&b_init).unwrap();
        assert_eq!(parsed["proxy"]["tls_version"], "TLS 1.3");
        let endpoint = parsed["proxy"]["endpoint"].as_str().unwrap_or("");
        assert_eq!(endpoint, format!("127.0.0.1:{port}"));
    }

    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_frontend_app_js_guards_non_json_and_missing_proxy() {
    let js = include_str!("../assets/app.js");
    let dash = include_str!("../assets/dashboard.html");
    assert!(js.contains("resp.redirected"));
    assert!(js.contains("Server returned invalid JSON"));
    assert!(js.contains("if (!d || !d.proxy) return;"));
    assert!(js.contains("Invalid initialization payload from /api/init"));
    assert!(!js.contains("fetchDashboardInfo"));
    assert!(dash.contains("/assets/app.js?v=12"));
    assert!(!dash.contains("TLS 1.3 / 1.2"));
    assert!(js.contains("Configured TLS version"));
}

#[tokio::test]
async fn password_alone_cannot_create_a_two_factor_session() {
    use base64::Engine;
    use parsa::state_rate_limit::PER_IP_MAX_ATTEMPTS_PER_MIN;
    let (port, state, shutdown, dir) =
        start_panel_server(true, Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")).await;
    let basic = base64::engine::general_purpose::STANDARD.encode("admin:AdminSecret123!");
    let (head, _) = send_raw_http1(
        port,
        &format!(
            "GET /api/init HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\r\n"
        ),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 401"));
    let ip = "127.0.0.1".parse().unwrap();
    for _ in 1..PER_IP_MAX_ATTEMPTS_PER_MIN {
        state.admin_rate_limiter.record_login_failure(ip);
    }
    assert!(state.admin_rate_limiter.check_login_allowed(ip));
    let form = "username=admin&password=AdminSecret123!";
    let (head, _) = send_raw_http1(
        port,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{form}",
            form.len()
        ),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 401"));
    assert!(extract_set_cookie_sid(&head).is_none());
    assert!(!state.admin_rate_limiter.check_login_allowed(ip));
    assert!(state.sessions.is_empty());
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn login_origin_head_and_verb_contracts() {
    let (port, state, shutdown, dir) = start_panel_server(true, None).await;
    let (h, b) = send_raw_http1(port, "HEAD /login HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200"));
    assert!(b.is_empty());
    assert_eq!(h.to_ascii_lowercase().matches("content-length:").count(), 1);
    let (g, body) = send_raw_http1(port, "GET /login HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(h.contains(&format!("Content-Length: {}", body.len())));
    assert!(!g.contains("googleapis.com") && !body.contains("gstatic.com"));
    let (bad,_)=send_raw_http1(port,"POST /login HTTP/1.1\r\nHost: localhost\r\nOrigin: https://other.example\r\nContent-Length: 0\r\n\r\n").await;
    assert!(bad.starts_with("HTTP/1.1 403"));
    let (bad, _) = send_raw_http1(
        port,
        "PUT /api/settings HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(bad.starts_with("HTTP/1.1 405"));
    assert!(state.sessions.is_empty());
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn reject_incomplete_panel_messages() {
    use parsa::panel_http::{MAX_PANEL_BODY_BYTES, read_http1_body_bounded};
    let mut empty = tokio::io::empty();
    let result = read_http1_body_bounded(&mut empty, b"short".to_vec(), Some(8), false).await;
    assert_eq!(result.unwrap_err(), "400 Bad Request");
    assert_eq!(
        read_http1_body_bounded(&mut empty, vec![], Some(MAX_PANEL_BODY_BYTES + 1), false)
            .await
            .unwrap_err(),
        "413 Payload Too Large"
    );
    assert!(
        read_http1_body_bounded(&mut empty, vec![], Some(0), true)
            .await
            .is_err()
    );
    for bytes in ["3\r\nabc\r\n0\r\n", "2\r\nab..", "0\r\nx"] {
        assert_eq!(
            read_http1_body_bounded(&mut empty, bytes.as_bytes().to_vec(), None, true)
                .await
                .unwrap_err(),
            "400 Bad Request"
        );
    }
    let mut tail = &b"c\r\n0\r\n\r\n"[..];
    let b = read_http1_body_bounded(&mut tail, b"3\r\nab".to_vec(), None, true)
        .await
        .unwrap();
    assert_eq!(b, b"abc");
}

#[test]
fn ambiguous_origin_is_not_accepted() {
    use parsa::panel_http::check_same_origin_headers as allowed;
    let origin = ("Origin".to_string(), "https://site.test".to_string());
    let host = ("Host".to_string(), "site.test".to_string());
    assert!(!allowed(std::slice::from_ref(&origin)));
    assert!(allowed(&[origin.clone(), host.clone()]));
    assert!(!allowed(&[host, origin.clone(), origin]));
}

#[tokio::test]
async fn rejected_password_changes_leave_current_session_intact() {
    use parsa::panel_api::dispatch_api_post_or_delete as request;
    let (_, state, shutdown, dir) = start_panel_fixture(true, None, TestCredentials::Saved).await;
    let peer = "127.0.0.1".parse().unwrap();
    let (session, _) = state.sessions.create_session("admin").unwrap();
    let (status, _) = request(
        "POST",
        "/api/change-password",
        br#"{"new_password":"short","current_password":"AdminSecret123!"}"#,
        peer,
        &state,
    )
    .await;
    assert!(status.starts_with("400"));
    let (status, _) = request(
        "POST",
        "/api/proxy-credentials",
        br#"{"proxy_password":""}"#,
        peer,
        &state,
    )
    .await;
    assert!(status.starts_with("400"));
    assert!(state.sessions.validate_session(&session).is_some());
    assert!(
        state
            .verify_admin_credentials_async(peer, "admin", "AdminSecret123!")
            .await
            .unwrap()
    );
    let (status, _) = request(
        "POST",
        "/api/change-password",
        br#"{"new_password":"ReplacementSecret!","current_password":"AdminSecret123!"}"#,
        peer,
        &state,
    )
    .await;
    assert!(status.starts_with("200"));
    assert!(state.sessions.validate_session(&session).is_none());
    assert!(
        state
            .verify_admin_credentials_async(peer, "admin", "ReplacementSecret!")
            .await
            .unwrap()
    );
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

async fn submit_login(port: u16, password: &str, totp: &str) -> String {
    let form = format!("username=admin&password={password}&totp={totp}");
    send_raw_http1(port, &format!(
        "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    )).await.0
}

#[tokio::test]
async fn first_login_requires_both_factors_and_retires_only_the_initial_password() {
    let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let (port, state, shutdown, dir) =
        start_panel_fixture(true, Some(seed), TestCredentials::Generated).await;
    let path = dir.join("initial_admin_password.txt");
    let file = std::fs::read_to_string(&path).unwrap();
    let password = file
        .lines()
        .find_map(|s| s.strip_prefix("Admin Password: "))
        .unwrap();
    assert!(
        submit_login(port, password, "")
            .await
            .starts_with("HTTP/1.1 401")
    );
    assert!(path.exists());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let code = parsa::crypto_vault::TotpSecret::from_base32(seed)
        .unwrap()
        .code_for_step((now.as_secs() / 30) as i64);
    let response = submit_login(port, password, &code).await;
    assert!(response.starts_with("HTTP/1.1 302"));
    let sid = extract_set_cookie_sid(&response).unwrap();
    assert!(state.sessions.validate_session(&sid).is_some());
    assert!(!path.exists());
    assert!(
        submit_login(port, password, &code)
            .await
            .starts_with("HTTP/1.1 401")
    );
    assert_eq!(state.sessions.len(), 1);
    let _ = shutdown.send(());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn successful_login_preserves_a_replaced_initial_file() {
    let (port, _, shutdown, dir) =
        start_panel_fixture(true, None, TestCredentials::Generated).await;
    let path = dir.join("initial_admin_password.txt");
    let file = std::fs::read_to_string(&path).unwrap();
    let password = file
        .lines()
        .find_map(|s| s.strip_prefix("Admin Password: "))
        .unwrap();
    let replacement = "x".repeat(file.len());
    std::fs::write(&path, &replacement).unwrap();
    assert!(
        submit_login(port, password, "")
            .await
            .starts_with("HTTP/1.1 302")
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), replacement);
    let _ = shutdown.send(());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn credentials_managed_at_startup_cannot_be_overwritten_by_the_panel() {
    let (_, state, shutdown, dir) = start_panel_server(true, None).await;
    let peer = "127.0.0.1".parse().unwrap();
    let before = std::fs::read(dir.join("parsa_state.json")).unwrap();
    for (endpoint, payload) in [
        (
            "/api/change-password",
            r#"{"current_password":"AdminSecret123!","new_password":"ReplacementSecret!"}"#,
        ),
        (
            "/api/proxy-credentials",
            r#"{"proxy_password":"ReplacementSecret!"}"#,
        ),
    ] {
        let (status, detail) = parsa::panel_api::dispatch_api_post_or_delete(
            "POST",
            endpoint,
            payload.as_bytes(),
            peer,
            &state,
        )
        .await;
        assert!(status.starts_with("409"));
        assert!(detail.contains("startup configuration"));
    }
    assert!(std::fs::read(dir.join("parsa_state.json")).unwrap() == before);
    let _ = shutdown.send(());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn logout_requires_one_csrf_token_and_revokes_only_the_matched_session() {
    let (port, state, shutdown, dir) = start_panel_server(true, None).await;
    let (first, csrf) = state.sessions.create_session("admin").unwrap();
    let (second, _) = state.sessions.create_session("admin").unwrap();
    let request = |headers: &str| {
        format!(
            "POST /logout HTTP/1.1\r\nHost: localhost\r\nCookie: parsa_session={first}; parsa_session={second}\r\n{headers}Content-Length: 0\r\n\r\n"
        )
    };
    for headers in [
        String::new(),
        format!("X-CSRF-Token: {csrf}\r\nX-CSRF-Token: {csrf}\r\n"),
        format!("Origin: https://unrelated.example\r\nX-CSRF-Token: {csrf}\r\n"),
    ] {
        let (head, _) = send_raw_http1(port, &request(&headers)).await;
        assert!(head.starts_with("HTTP/1.1 403"));
        assert_eq!(state.sessions.len(), 2);
    }
    let (head, _) = send_raw_http1(
        port,
        &request(&format!(
            "Origin: http://localhost\r\nX-CSRF-Token: {csrf}\r\n"
        )),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(state.sessions.validate_session(&first).is_none());
    assert!(state.sessions.validate_session(&second).is_some());
    let _ = shutdown.send(());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn overlapping_login_and_rotation_leave_no_old_password_session() {
    let (port, state, shutdown, dir) =
        start_panel_fixture(true, None, TestCredentials::Saved).await;
    let peer = "127.0.0.1".parse().unwrap();
    let rotation = parsa::panel_api::dispatch_api_post_or_delete(
        "POST",
        "/api/change-password",
        br#"{"current_password":"AdminSecret123!","new_password":"NewAdminCredential!"}"#,
        peer,
        &state,
    );
    let (login, (status, _)) = tokio::join!(submit_login(port, "AdminSecret123!", ""), rotation);
    assert!(status.starts_with("200"));
    assert!(login.starts_with("HTTP/1.1 302") || login.starts_with("HTTP/1.1 401"));
    assert!(state.sessions.is_empty());
    assert!(
        submit_login(port, "AdminSecret123!", "")
            .await
            .starts_with("HTTP/1.1 401")
    );
    let fresh = submit_login(port, "NewAdminCredential!", "").await;
    assert!(
        state
            .sessions
            .validate_session(&extract_set_cookie_sid(&fresh).unwrap())
            .is_some()
    );
    let _ = shutdown.send(());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn poll_requires_a_session_and_preserves_overlapping_rule_counts() {
    use parsa::config::CidrRule;
    use parsa::state::AuthorizedIpEntry;
    let (port, state, shutdown, dir) = start_panel_server(false, None).await;
    let path = format!("GET /api/activity HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    let (status, _) = send_raw_http1(port, &format!("{path}\r\n")).await;
    assert!(status.starts_with("HTTP/1.1 401"));
    let login = submit_login(port, "AdminSecret123!", "").await;
    let sid = extract_set_cookie_sid(&login).unwrap();
    let req = format!("{path}Cookie: parsa_session={sid}\r\n\r\n");
    let peers = [
        "192.0.2.1:1111",
        "192.0.2.1:1112",
        "[2001:db8::1]:1113",
        "[::ffff:192.0.2.3]:1114",
        "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:1115",
        "255.255.255.255:1116",
    ];
    let guards: Vec<_> = peers
        .iter()
        .map(|p| state.track_connection(p.parse().unwrap(), "fixture", Some("not-exported")))
        .collect();
    state.settings.write().authorized_ips = [
        "0.0.0.0/0",
        "192.0.2.1",
        "192.0.2.0/24",
        "::/0",
        "2001:db8::/32",
        "2001:db8::1",
        "192.0.2.8",
        "255.255.255.255",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ]
    .into_iter()
    .map(|raw| AuthorizedIpEntry {
        rule: CidrRule::parse(raw).unwrap(),
        label: "private-label".into(),
        initial_used_bytes: 0,
    })
    .collect();
    state.refresh_hot_config();
    let (status, body) = send_raw_http1(port, &req).await;
    assert!(status.starts_with("HTTP/1.1 200"));
    assert!(status.to_ascii_lowercase().contains("no-store"));
    let poll: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(poll.as_object().unwrap().len(), 6);
    for key in [
        "revision",
        "total_bytes",
        "uptime",
        "active_connections_count",
        "my_ip_authorized",
        "activity",
    ] {
        assert!(poll.get(key).is_some());
    }
    assert_eq!(poll["active_connections_count"], 6);
    let initial: serde_json::Value = serde_json::from_str(
        &parsa::panel_payloads::build_init_payload(&state, "127.0.0.1".parse().unwrap(), None),
    )
    .unwrap();
    assert_eq!(poll["revision"], initial["revision"]);
    for (i, n) in [4, 2, 3, 2, 1, 1, 0, 1, 1].into_iter().enumerate() {
        assert_eq!(poll["activity"][i], serde_json::json!([n, 0]));
        assert_eq!(initial["authorized_ips"][i]["active_streams"], n);
    }
    let busy = {
        let _hold = state.settings.write();
        parsa::panel_payloads::build_activity_payload(&state, "127.0.0.1".parse().unwrap())
    };
    assert_eq!(busy, r#"{"busy":true}"#);
    drop(guards);
    state.refresh_hot_config();
    let (_, body) = send_raw_http1(port, &req).await;
    let next: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_ne!(next["revision"], poll["revision"]);
    assert_eq!(next["active_connections_count"], 0);
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn dashboard_routes_require_authentication_and_session_writes_require_csrf() {
    let (port, state, shutdown, dir) = start_panel_server(true, None).await;
    let (sid, _) = state.sessions.create_session("admin").unwrap();
    for (method, paths) in [
        (
            "GET",
            &[
                "/api/activity",
                "/api/connections",
                "/api/init",
                "/api/ips",
                "/api/tls-cert",
                "/api/trusttunnel/cert.pem",
                "/api/trusttunnel/client-config",
                "/api/vless/client-config",
            ][..],
        ),
        (
            "POST",
            &[
                "/api/change-password",
                "/api/dns/test",
                "/api/http_proxy/service",
                "/api/ips",
                "/api/ips/remove",
                "/api/mtproto/config",
                "/api/mtproto/regenerate",
                "/api/mtproto/service",
                "/api/mtproto/test",
                "/api/pki/regenerate",
                "/api/proxies",
                "/api/proxies/check",
                "/api/proxy-credentials",
                "/api/settings",
                "/api/socks/service",
                "/api/subscription/rotate",
                "/api/traffic/reset",
                "/api/trusttunnel/config",
                "/api/trusttunnel/service",
                "/api/trusttunnel/test",
                "/api/vless/config",
                "/api/vless/service",
                "/api/vless/test",
                "/api/vless/users",
            ][..],
        ),
        ("DELETE", &["/api/ips/fixture", "/api/proxies/fixture"][..]),
    ] {
        for path in paths {
            let request =
                format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n");
            let (response, _) = send_raw_http1(port, &format!("{request}\r\n")).await;
            assert!(response.starts_with("HTTP/1.1 401"), "{method} {path}");
            if method != "GET" {
                let (response, _) = send_raw_http1(
                    port,
                    &format!("{request}Cookie: parsa_session={sid}\r\n\r\n"),
                )
                .await;
                assert!(response.starts_with("HTTP/1.1 403"), "{method} {path}");
            }
        }
    }
    for (path, status) in [
        ("/login", 200),
        ("/assets/style.css", 200),
        ("/assets/logo.png", 200),
        ("/", 302),
        ("/assets/app.js", 302),
        ("/assets/qr.js", 302),
        ("/api/profile/fixture", 404),
        ("/api/sub/fixture", 404),
    ] {
        let (response, _) = send_raw_http1(
            port,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{path}"
        );
    }
    assert_eq!(state.sessions.len(), 1);
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn trusted_panel_proxy_login_requires_https_and_sets_secure_cookie() {
    let (_, state, shutdown, dir) = start_panel_server(true, None).await;
    for (peer, scheme, host, origin, allowed) in [
        (
            "192.0.2.11:4011",
            "https",
            "panel.example",
            "https://panel.example",
            false,
        ),
        (
            "192.0.2.10:4012",
            "http",
            "panel.example",
            "https://panel.example",
            false,
        ),
        (
            "192.0.2.10:4013",
            "https",
            "panel.example",
            "http://panel.example",
            false,
        ),
        (
            "192.0.2.10:4014",
            "https",
            "panel.example",
            "https://panel.example",
            true,
        ),
        (
            "192.0.2.10:4015",
            "https",
            "panel.example:443",
            "https://panel.example",
            true,
        ),
        (
            "192.0.2.10:4016",
            "https",
            "panel.example",
            "https://panel.example:443",
            true,
        ),
        (
            "192.0.2.10:4017",
            "https",
            "panel.example",
            "https://panel.example:8443",
            false,
        ),
        (
            "192.0.2.10:4018",
            "https",
            "panel.example",
            "https://other.example",
            false,
        ),
    ] {
        let (mut client, server) = tokio::io::duplex(65536);
        let body = b"username=admin&password=AdminSecret123!";
        let request = parsa::http_proxy::ParsedHttp1Request {
            method: "POST".into(),
            target: "/login".into(),
            version: "HTTP/1.1".into(),
            headers: vec![
                ("host".into(), host.into()),
                ("origin".into(), origin.into()),
                ("x-forwarded-proto".into(), scheme.into()),
                ("content-length".into(), body.len().to_string()),
                (
                    "content-type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
            ],
            body_offset: 0,
        };
        parsa::panel::handle_panel_request(
            server,
            peer.parse().unwrap(),
            request,
            body.to_vec(),
            false,
            state.clone(),
        )
        .await
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        if allowed {
            assert!(extract_set_cookie_sid(&response).is_some());
            assert!(response.to_ascii_lowercase().contains("; secure"));
        } else {
            assert!(response.starts_with("HTTP/1.1 403"));
            assert!(extract_set_cookie_sid(&response).is_none());
        }
    }
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn same_origin_checks_both_authorities_and_scheme_defaults() {
    use parsa::panel_http::check_same_origin_headers;
    let accepts = |host: &str, origin: &str| {
        check_same_origin_headers(&[
            ("Host".into(), host.into()),
            ("Origin".into(), origin.into()),
        ])
    };
    assert!(accepts("SITE.test:80", "http://site.test"));
    assert!(accepts("[::1]:443", "https://[::1]"));
    assert!(accepts("site.test:8443", "https://site.test:8443"));
    assert!(!accepts("site.test:80", "https://site.test"));
    for invalid in [
        "site.test:443:443",
        "site.test:",
        "site.test:99999",
        "site.test:443/foo",
        "u@site.test",
        "site.test?x",
        "site.test#x",
        "site.test:abc",
        "site.test\\",
    ] {
        assert!(!accepts(invalid, "https://site.test"), "{invalid}");
        assert!(
            !accepts("site.test", &format!("https://{invalid}")),
            "{invalid}"
        );
    }
}
