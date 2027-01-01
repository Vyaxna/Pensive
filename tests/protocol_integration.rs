use parsa::config::{AppConfig, Argon2Config, AuthMode, LogFormat};
use parsa::dns::DnsResolutionMode;
use parsa::serve_listener;
use parsa::state::AppState;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

fn make_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "parsa_itest_{}_{}_{}",
        tag,
        std::process::id(),
        parsa::crypto::random_hex(4).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_test_server(
    allow_private: bool,
    auth_mode: AuthMode,
) -> (u16, Arc<AppState>, oneshot::Sender<()>, PathBuf) {
    let (port, state, shutdown, dir, _server) = tracked_test_server(allow_private, auth_mode).await;
    (port, state, shutdown, dir)
}

async fn tracked_test_server(
    allow_private: bool,
    auth_mode: AuthMode,
) -> (
    u16,
    Arc<AppState>,
    oneshot::Sender<()>,
    PathBuf,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    tracked_profile(allow_private, auth_mode, false).await
}

async fn tracked_profile(
    allow_private: bool,
    auth_mode: AuthMode,
    low_resource: bool,
) -> (
    u16,
    Arc<AppState>,
    oneshot::Sender<()>,
    PathBuf,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let dir = make_test_dir("srv");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = AppConfig {
        port,
        data_dir: dir.clone(),
        auth_mode_override: Some(auth_mode),
        allow_open_access: auth_mode == AuthMode::None,
        allow_private_targets: allow_private,
        tls_strict_256bit: false,
        admin_username_override: Some("admin".to_string()),
        admin_password_override: Some(Zeroizing::new("AdminSecret123!".to_string())),
        proxy_username_override: Some("proxy".to_string()),
        proxy_password_override: Some(Zeroizing::new("ProxySecret456!".to_string())),
        password_file_used: false,
        panel_https_host: None,
        panel_proxy: None,
        public_host_override: Some("127.0.0.1".to_string()),
        cookie_secure: false,
        master_key: None,
        admin_totp_secret: None,
        dns_mode: DnsResolutionMode::DotWithFallback,
        log_format: LogFormat::Compact,
        low_resource,
        download_kib_per_sec: if low_resource { 2048 } else { 0 },
        worker_threads: if low_resource { 1 } else { 2 },
        argon2: Argon2Config {
            memory_kib: 4096,
            time_cost: 1,
            parallelism: 1,
            auth_concurrency: if low_resource { 1 } else { 2 },
        },
    };
    let state = Arc::new(AppState::initialize(cfg).await.unwrap());
    let (tx, rx) = oneshot::channel::<()>();
    let st = Arc::clone(&state);
    let server = tokio::spawn(async move {
        serve_listener(listener, st, async move {
            let _ = rx.await;
        })
        .await
    });
    (port, state, tx, dir, server)
}

#[tokio::test]
async fn test_http_connect_and_ssrf_block_e2e() {
    let (port, _state, shutdown, dir) = start_test_server(false, AuthMode::IpOnly).await;
    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    cli.write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")
        .await
        .unwrap();
    let mut resp = [0u8; 256];
    let n = cli.read(&mut resp).await.unwrap();
    let head = String::from_utf8_lossy(&resp[..n]);
    assert!(
        head.starts_with("HTTP/1.1 403 Forbidden"),
        "Expected 403 Forbidden on SSRF attempt, got: {head}"
    );
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = s.read(&mut b).await {
                let _ = s.write_all(&b[..n]).await;
            }
        }
    });

    let (port2, state2, shutdown2, dir2) = start_test_server(true, AuthMode::IpOnly).await;
    let mut cli2 = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
    let req =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    cli2.write_all(req.as_bytes()).await.unwrap();
    let mut rbuf = [0u8; 128];
    let rn = cli2.read(&mut rbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&rbuf[..rn]).starts_with("HTTP/1.1 200"));

    cli2.write_all(b"ping-parsa").await.unwrap();
    let mut ebuf = [0u8; 32];
    let en = cli2.read(&mut ebuf).await.unwrap();
    assert_eq!(&ebuf[..en], b"ping-parsa");
    drop(cli2);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        state2.active_conns.is_empty(),
        "ConnectionGuard must clean up active_conns on disconnect"
    );
    let _ = shutdown2.send(());
    let _ = std::fs::remove_dir_all(dir2);
}

#[tokio::test]
async fn test_socks5_credentials_and_udp_associate_e2e() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = s.read(&mut b).await {
                let _ = s.write_all(&b[..n]).await;
            }
        }
    });

    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;

    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    cli.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
    let mut m = [0u8; 2];
    cli.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [0x05, 0x02]);

    let mut auth = vec![0x01, 5];
    auth.extend_from_slice(b"proxy");
    auth.push(15);
    auth.extend_from_slice(b"ProxySecret456!");
    cli.write_all(&auth).await.unwrap();
    let mut a_rep = [0u8; 2];
    cli.read_exact(&mut a_rep).await.unwrap();
    assert_eq!(a_rep, [0x01, 0x00]);

    let mut cmd = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    cmd.extend_from_slice(&echo_port.to_be_bytes());
    cli.write_all(&cmd).await.unwrap();
    let mut rep = [0u8; 10];
    cli.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    cli.write_all(b"socks5-ok").await.unwrap();
    let mut out = [0u8; 9];
    cli.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"socks5-ok");

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 256];
        if let Ok((n, src)) = udp_echo.recv_from(&mut b).await {
            let _ = udp_echo.send_to(&b[..n], src).await;
        }
    });

    let mut ctrl = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    ctrl.read_exact(&mut m).await.unwrap();
    ctrl.write_all(&auth).await.unwrap();
    ctrl.read_exact(&mut a_rep).await.unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);

    let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pkt = parsa::socks5::encode_socks5_udp_packet(udp_echo_addr, b"udp-hello");
    cli_udp
        .send_to(&pkt, ("127.0.0.1", relay_port))
        .await
        .unwrap();
    let mut ubuf = [0u8; 256];
    let (un, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    let (_, _, payload) = parsa::socks5::parse_socks5_udp_packet(&ubuf[..un]).unwrap();
    assert_eq!(payload, b"udp-hello");

    let observed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    state.settings.write().outbound_proxy_id = "required".into();
    state.refresh_hot_config();
    assert!(state.strict_chaining_enabled());
    let blocked =
        parsa::socks5::encode_socks5_udp_packet(observed.local_addr().unwrap(), b"private");
    cli_udp
        .send_to(&blocked, ("127.0.0.1", relay_port))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), ctrl.read(&mut ubuf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), observed.recv_from(&mut ubuf))
            .await
            .is_err()
    );
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_socks4a_and_admin_proxy_credential_separation() {
    let (port, state, shutdown, dir) = start_test_server(false, AuthMode::CredentialsOnly).await;
    let cross = state
        .verify_proxy_credentials_async("127.0.0.1".parse().unwrap(), "admin", "AdminSecret123!")
        .await
        .unwrap();
    assert!(
        !cross,
        "Admin credentials must not be accepted as proxy credentials"
    );

    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut req = vec![0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1];
    req.extend_from_slice(b"wrong:pass\0example.com\0");
    cli.write_all(&req).await.unwrap();
    let mut rep = [0u8; 8];
    cli.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x5B);

    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_nat_per_connection_tracking_and_graceful_shutdown_drain() {
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::IpOnly).await;

    let peer_a: std::net::SocketAddr = "198.51.100.10:50001".parse().unwrap();
    let peer_b: std::net::SocketAddr = "198.51.100.10:50002".parse().unwrap();
    let g1 = state.track_connection(peer_a, "SOCKS5", Some("alice"));
    let g2 = state.track_connection(peer_b, "VLESS", Some("Primary Client"));
    g1.record_bytes(1024);
    g2.record_bytes(2048);
    let total_active: u64 = state
        .active_conns
        .iter()
        .map(|e| e.value().bytes.load(Ordering::Relaxed))
        .sum();
    assert_eq!(total_active, 3072);

    assert_eq!(
        state.active_conns.len(),
        2,
        "Distinct streams behind one NAT IP must remain separate records"
    );
    drop(g1);
    assert_eq!(state.active_conns.len(), 1);
    drop(g2);
    assert!(state.active_conns.is_empty());

    let hold_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_port = hold_target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = hold_target.accept().await {
            let mut b = [0u8; 32];
            let _ = s.read(&mut b).await;
        }
    });

    let mut cli = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req =
        format!("CONNECT 127.0.0.1:{hold_port} HTTP/1.1\r\nHost: 127.0.0.1:{hold_port}\r\n\r\n");
    cli.write_all(req.as_bytes()).await.unwrap();
    let mut rbuf = [0u8; 128];
    let n = cli.read(&mut rbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&rbuf[..n]).starts_with("HTTP/1.1 200"));

    let _ = shutdown.send(());
    let remaining = state.wait_for_drain(Duration::from_secs(3)).await;
    assert_eq!(remaining, 0, "Active relay must drain cleanly on shutdown");

    target_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_https_h2_panel_and_subscription_routing_e2e() {
    use parsa::craftls;
    use parsa::tls_io::CraftTlsConnector;
    use rustls_pki_types::{CertificateDer, ServerName};
    use std::io::BufReader;

    let (port, state, shutdown, dir) = start_test_server(false, AuthMode::IpOnly).await;
    let sub_tok = state.settings.read().vless_users[0]
        .subscription_token
        .clone();
    let ca_pem = state.pki.read().ca_cert_pem.clone();

    let mut reader = BufReader::new(ca_pem.as_bytes());
    let ca_der = parsa::crypto::parse_first_pem_section(&mut reader, "CERTIFICATE").unwrap();
    let mut roots = craftls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let provider = parsa::crypto::build_tls_crypto_provider(false);
    let mut tls_cfg = craftls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
        .with_fingerprint(craftls::craft::CHROME_112.builder().do_not_override_alpn());
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = CraftTlsConnector::from(Arc::new(tls_cfg))
        .connect(sni, tcp)
        .await
        .unwrap();
    let (mut client, conn) = h2::client::handshake(tls).await.unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let sub_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://localhost:{port}/sub/{sub_tok}"))
        .body(())
        .unwrap();
    let (resp_fut, _) = client.send_request(sub_req, true).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(4), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert!(resp.headers().contains_key("strict-transport-security"));

    let login_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://localhost:{port}/login"))
        .body(())
        .unwrap();
    let (login_fut, _) = client.send_request(login_req, true).unwrap();
    let login_resp = tokio::time::timeout(Duration::from_secs(4), login_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(login_resp.status(), http::StatusCode::OK);

    conn_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

fn build_test_tls_connector(
    state: &AppState,
    alpn: Vec<Vec<u8>>,
) -> parsa::tls_io::CraftTlsConnector {
    use parsa::craftls;
    use rustls_pki_types::CertificateDer;
    use std::io::BufReader;

    let ca_pem = state.pki.read().ca_cert_pem.clone();
    let mut reader = BufReader::new(ca_pem.as_bytes());
    let ca_der = parsa::crypto::parse_first_pem_section(&mut reader, "CERTIFICATE").unwrap();
    let mut roots = craftls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let provider = parsa::crypto::build_tls_crypto_provider(false);
    let mut tls_cfg = craftls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
        .with_fingerprint(craftls::craft::CHROME_112.builder().do_not_override_alpn());
    tls_cfg.alpn_protocols = alpn;
    parsa::tls_io::CraftTlsConnector::from(Arc::new(tls_cfg))
}

fn build_vless_tcp_request(uuid: [u8; 16], target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(26 + payload.len());
    buf.push(0x00);
    buf.extend_from_slice(&uuid);
    buf.push(0x00);
    buf.push(0x01);
    buf.extend_from_slice(&target_port.to_be_bytes());
    buf.push(0x01);
    buf.extend_from_slice(&[127, 0, 0, 1]);
    buf.extend_from_slice(payload);
    buf
}

#[tokio::test]
async fn test_vless_tls_xhttp_and_trusttunnel_and_metrics_e2e() {
    use base64::Engine;

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 128];
                if let Ok(n) = s.read(&mut b).await
                    && n > 0
                {
                    let _ = s.write_all(&b[..n]).await;
                }
            });
        }
    });

    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let xhttp_path = "/xhttp-parsa".to_string();

    let tls_http1 = build_test_tls_connector(&state, vec![b"http/1.1".to_vec()]);
    let tcp1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni1 = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut vless_s = tls_http1.connect(sni1, tcp1).await.unwrap();
    vless_s
        .write_all(&build_vless_tcp_request(uuid, echo_port, b"vless-tcp"))
        .await
        .unwrap();
    let mut vresp = [0u8; 11];
    vless_s.read_exact(&mut vresp).await.unwrap();
    assert_eq!(&vresp[..2], &[0x00, 0x00]);
    assert_eq!(&vresp[2..], b"vless-tcp");
    drop(vless_s);

    let tls_h2 = build_test_tls_connector(&state, vec![b"h2".to_vec()]);
    let tcp2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni2 = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let h2_tls = tls_h2.connect(sni2, tcp2).await.unwrap();
    let (mut client, conn) = h2::client::handshake(h2_tls).await.unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let xreq = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://localhost:{port}{xhttp_path}"))
        .body(())
        .unwrap();
    let (xresp_fut, mut xsend) = client.send_request(xreq, false).unwrap();
    xsend
        .send_data(
            bytes::Bytes::from(build_vless_tcp_request(uuid, echo_port, b"xhttp-ok")),
            true,
        )
        .unwrap();
    let xresp = tokio::time::timeout(Duration::from_secs(4), xresp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(xresp.status(), http::StatusCode::OK);
    let mut xbody = xresp.into_body();
    let mut collected = Vec::new();
    while let Some(Ok(chunk)) = xbody.data().await {
        let _ = xbody.flow_control().release_capacity(chunk.len());
        collected.extend_from_slice(&chunk);
        if collected.len() >= 10 {
            break;
        }
    }
    assert_eq!(&collected[..2], &[0x00, 0x00]);
    assert_eq!(&collected[2..10], b"xhttp-ok");

    let proxy_auth = base64::engine::general_purpose::STANDARD.encode("proxy:ProxySecret456!");
    let tt_req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://127.0.0.1:{echo_port}/"))
        .header("proxy-authorization", format!("Basic {proxy_auth}"))
        .body(())
        .unwrap();
    let (tt_fut, mut tt_send) = client.send_request(tt_req, false).unwrap();
    let tt_resp = tokio::time::timeout(Duration::from_secs(4), tt_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tt_resp.status(), http::StatusCode::OK);
    tt_send
        .send_data(bytes::Bytes::from_static(b"tt-echo"), true)
        .unwrap();
    let mut tt_body = tt_resp.into_body();
    let tt_chunk = tokio::time::timeout(Duration::from_secs(4), tt_body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&tt_chunk[..], b"tt-echo");

    let admin_auth = base64::engine::general_purpose::STANDARD.encode("admin:AdminSecret123!");
    let m_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://localhost:{port}/metrics"))
        .header("authorization", format!("Basic {admin_auth}"))
        .body(())
        .unwrap();
    let (m_fut, _) = client.send_request(m_req, true).unwrap();
    let m_resp = tokio::time::timeout(Duration::from_secs(4), m_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m_resp.status(), http::StatusCode::OK);
    let mut m_body = m_resp.into_body();
    let mut m_bytes = Vec::new();
    while let Some(Ok(c)) = m_body.data().await {
        m_bytes.extend_from_slice(&c);
    }
    let m_text = String::from_utf8(m_bytes).unwrap();
    assert!(m_text.contains("parsa_traffic_bytes_total"));
    assert!(m_text.contains("parsa_dns_cache_hits_total"));

    conn_task.abort();
    echo_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_vault_encrypted_state_reload_and_wrong_key_fail_closed() {
    let dir = make_test_dir("vault");
    let make_cfg = |key: Option<&str>| AppConfig {
        port: 25662,
        data_dir: dir.clone(),
        auth_mode_override: None,
        allow_open_access: false,
        allow_private_targets: false,
        tls_strict_256bit: false,
        admin_username_override: Some("admin".to_string()),
        admin_password_override: Some(Zeroizing::new("VaultAdmin123!".to_string())),
        proxy_username_override: Some("proxy".to_string()),
        proxy_password_override: Some(Zeroizing::new("VaultProxy123!".to_string())),
        password_file_used: false,
        panel_https_host: None,
        panel_proxy: None,
        public_host_override: Some("parsa.local".to_string()),
        cookie_secure: false,
        master_key: key.map(|k| Zeroizing::new(k.to_string())),
        admin_totp_secret: Some(Zeroizing::new(
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
        )),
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

    let st1 = AppState::initialize(make_cfg(Some("super-secret-master-key-01")))
        .await
        .unwrap();
    assert!(st1.vault_encryption_enabled());
    assert!(st1.admin_totp_enabled());
    let raw_state = std::fs::read_to_string(dir.join("parsa_state.json")).unwrap();
    assert!(raw_state.starts_with(parsa::crypto_vault::ENCRYPTED_BLOB_PREFIX));
    let raw_ca_key = std::fs::read_to_string(dir.join("parsa_ca_key.pem")).unwrap();
    assert!(raw_ca_key.starts_with(parsa::crypto_vault::ENCRYPTED_BLOB_PREFIX));
    drop(st1);

    let st2 = AppState::initialize(make_cfg(Some("super-secret-master-key-01")))
        .await
        .unwrap();
    assert_eq!(st2.admin_username(), "admin");
    drop(st2);

    assert!(
        AppState::initialize(make_cfg(Some("wrong-master-key-value-99")))
            .await
            .is_err()
    );
    assert!(AppState::initialize(make_cfg(None)).await.is_err());

    let _ = std::fs::remove_dir_all(dir);
}

async fn wait_for_no_relays(state: &AppState) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !state.active_conns.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closed stream retained its connection guard");
}

#[tokio::test]
async fn h2_downloads_resume_after_flow_control_and_release_on_reset() {
    let (port, state, shutdown, dir, _server) = tracked_profile(true, AuthMode::IpOnly, true).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = origin.local_addr().unwrap().port();
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let connector = build_test_tls_connector(&state, vec![b"h2".to_vec()]);
    let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, socket).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
    let drive = tokio::spawn(connection);
    tokio::time::timeout(Duration::from_secs(35), async {
        for (stream_one, reset) in [(false, false), (true, false), (false, true), (true, true)] {
            let (request, data) = if stream_one {
                (
                    http::Request::post(format!("https://localhost:{port}/xhttp-pensive")),
                    build_vless_tcp_request(uuid, dest, b"sent"),
                )
            } else {
                (
                    http::Request::connect(format!("127.0.0.1:{dest}")),
                    b"sent".to_vec(),
                )
            };
            let (response, mut send) = client
                .send_request(request.body(()).unwrap(), false)
                .unwrap();
            send.send_data(data.into(), false).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let (mut silent, _) = origin.accept().await.unwrap();
            let mut input = [0; 4];
            silent.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"sent");
            let mut body = response.into_body();
            let producer = tokio::spawn(async move {
                for i in 0u8..64 {
                    if silent.write_all(&[i; 16384]).await.is_err() {
                        return false;
                    }
                }
                silent.shutdown().await.is_ok()
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
            if reset {
                send.send_reset(h2::Reason::CANCEL);
                wait_for_no_relays(&state).await;
                drop(body);
                let _ = producer.await.unwrap();
                continue;
            }
            let mut received = Vec::with_capacity(1_048_578);
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                received.extend_from_slice(&data);
                body.flow_control().release_capacity(data.len()).unwrap();
            }
            assert!(producer.await.unwrap());
            let payload = if stream_one {
                assert_eq!(&received[..2], &[0, 0]);
                &received[2..]
            } else {
                &received[..]
            };
            assert_eq!(payload.len(), 1_048_576);
            for (i, block) in payload.as_chunks::<16384>().0.iter().enumerate() {
                assert!(block.iter().all(|&byte| byte == i as u8));
            }
            wait_for_no_relays(&state).await;
        }
    })
    .await
    .expect("HTTP/2 download did not settle");
    drop(client);
    drive.abort();
    let _ = drive.await;
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn h2_reset_releases_silent_origins() {
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::IpOnly).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = origin.local_addr().unwrap().port();
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let connector = build_test_tls_connector(&state, vec![b"h2".to_vec()]);
    let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, socket).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
    let drive = tokio::spawn(connection);
    tokio::time::timeout(Duration::from_secs(10), async {
        for stream_one in [false, true] {
            let (request, data) = if stream_one {
                (
                    http::Request::post(format!("https://localhost:{port}/xhttp-pensive")),
                    build_vless_tcp_request(uuid, dest, b"sent"),
                )
            } else {
                (
                    http::Request::connect(format!("127.0.0.1:{dest}")),
                    b"sent".to_vec(),
                )
            };
            let (response, mut send) = client
                .send_request(request.body(()).unwrap(), false)
                .unwrap();
            send.send_data(data.into(), false).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let (mut silent, _) = origin.accept().await.unwrap();
            let mut input = [0; 4];
            silent.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"sent");
            assert_eq!(state.active_conns.len(), 1);
            send.send_reset(h2::Reason::CANCEL);
            assert_eq!(silent.read(&mut input).await.unwrap(), 0);
            wait_for_no_relays(&state).await;
            drop(response);
        }
    })
    .await
    .expect("HTTP/2 reset did not complete");
    drop(client);
    drive.abort();
    let _ = drive.await;
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn websocket_client_close_finishes_once_without_origin_eof() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = origin.local_addr().unwrap().port();
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    tokio::time::timeout(Duration::from_secs(6), async {
        let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut ws = BufReader::new(socket);
        ws.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
        let mut line = String::new();
        ws.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 101 "));
        while line != "\r\n" {
            line.clear();
            assert_ne!(ws.read_line(&mut line).await.unwrap(), 0);
        }
        let mut payload = build_vless_tcp_request(uuid, dest, b"sent");
        let mask = [4, 3, 2, 1];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        ws.write_all(&[0x82, 0x80 | payload.len() as u8]).await.unwrap();
        ws.write_all(&mask).await.unwrap();
        ws.write_all(&payload).await.unwrap();
        let (mut silent, _) = origin.accept().await.unwrap();
        let mut input = [0; 4];
        silent.read_exact(&mut input).await.unwrap();
        assert_eq!(&input, b"sent");
        ws.read_exact(&mut input).await.unwrap();
        assert_eq!(input, [0x82, 2, 0, 0]);
        ws.write_all(&[0x88, 0x80, 4, 3, 2, 1]).await.unwrap();
        let mut remaining = Vec::new();
        ws.read_to_end(&mut remaining).await.unwrap();
        assert_eq!(remaining, [0x88, 0]);
        assert_eq!(silent.read(&mut input).await.unwrap(), 0);
        wait_for_no_relays(&state).await;
    }).await.expect("WebSocket did not close");
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn strict_route_requires_the_selected_hop() {
    use parsa::outbound::OutboundError;
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = origin.local_addr().unwrap().port();
    assert_ne!(port, dest);
    {
        let mut settings = state.settings.write();
        settings.outbound_proxy_id = "missing-test-hop".into();
        settings.outbound_fallback_mode = "strict".into();
    }
    state.refresh_hot_config();
    assert!(matches!(
        state.connect_outbound("127.0.0.1", dest).await,
        Err(OutboundError::UpstreamRejected(_))
    ));
    assert!(matches!(
        state.connect_outbound_tls("127.0.0.1", dest).await,
        Err(OutboundError::UpstreamRejected(_))
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), origin.accept())
            .await
            .is_err()
    );
    state.settings.write().outbound_fallback_mode = "fallback_direct".into();
    state.refresh_hot_config();
    let mut client = state.connect_outbound("127.0.0.1", dest).await.unwrap();
    client.write_all(b"allowed").await.unwrap();
    let (mut peer, _) = tokio::time::timeout(Duration::from_secs(2), origin.accept())
        .await
        .unwrap()
        .unwrap();
    let mut payload = [0; 7];
    peer.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"allowed");
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn connect_preserves_prefetched_data_exactly_once() {
    let (_, state, stop, dir) = start_test_server(true, AuthMode::IpOnly).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = origin.local_addr().unwrap();
    let prefix = format!("CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\nfirst");
    let (mut client, server) = tokio::io::duplex(8192);
    let st = state.clone();
    let task = tokio::spawn(async move {
        parsa::http_proxy::handle_tls_http_with_prefix(
            server,
            "127.0.0.1:38000".parse().unwrap(),
            st,
            prefix.as_bytes(),
        )
        .await
    });
    let outcome = tokio::time::timeout(Duration::from_secs(3), async {
        let (mut peer, _) = origin.accept().await.unwrap();
        let reply = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut response = vec![0; reply.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, reply);
        client.write_all(b"second").await.unwrap();
        client.shutdown().await.unwrap();
        let mut seen = Vec::new();
        peer.read_to_end(&mut seen).await.unwrap();
        peer.write_all(b"ok").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(&answer, b"ok");
        seen
    })
    .await;
    if outcome.is_err() {
        task.abort();
    }
    let result = task.await;
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(dir);
    assert_eq!(outcome.unwrap(), b"firstsecond");
    result.unwrap().unwrap();
    assert_eq!(state.total_bytes.load(Ordering::Relaxed), 13);
}

#[tokio::test]
async fn stalled_readers_allow_reverse_progress_and_prompt_exit() {
    use parsa::outbound::relay_bidirectional_idle;
    use tokio::sync::{Notify, watch};
    for stop in 0..3 {
        let (mut client, mut a) = tokio::io::duplex(16_384);
        let (mut b, mut peer) = tokio::io::duplex(8);
        let (tx, rx) = watch::channel(false);
        let signal = Arc::new(Notify::new());
        let cancel = signal.clone();
        let limit = Duration::from_secs(2);
        let idle = if stop == 2 {
            Duration::from_millis(300)
        } else {
            Duration::from_secs(60)
        };
        let task = tokio::spawn(async move {
            let count = std::sync::atomic::AtomicU64::new(0);
            let transferred = relay_bidirectional_idle(&mut a, &mut b, idle, rx, cancel, |n| {
                count.fetch_add(n, Ordering::Relaxed);
            })
            .await;
            assert_eq!(count.load(Ordering::Relaxed), transferred);
            transferred
        });
        client.write_all(&[7; 16_384]).await.unwrap();
        let mut start = [0; 8];
        tokio::time::timeout(limit, peer.read_exact(&mut start))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(start, [7; 8]);
        peer.write_all(b"reverse").await.unwrap();
        let mut reply = [0; 7];
        tokio::time::timeout(limit, client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"reverse");
        match stop {
            0 => signal.notify_one(),
            1 => tx.send(true).unwrap(),
            _ => {}
        }
        let sent = tokio::time::timeout(limit, task).await.unwrap().unwrap();
        assert!((15..=23).contains(&sent));
    }
}

async fn wait_for_tasks(state: &AppState, target: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while state.active_tasks_count() != target {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("task accounting did not settle");
}

#[tokio::test]
async fn shutdown_reclaims_pending_handshakes_and_listener() {
    let (port, state, stop, dir, server) = tracked_test_server(true, AuthMode::IpOnly).await;
    let mut peers = Vec::new();
    for prefix in [
        b"".as_slice(),
        b"GET / HTTP/1.1\r\n",
        b"\x05",
        b"\x16\x03\x03\x00\x02",
    ] {
        let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        peer.write_all(prefix).await.unwrap();
        peers.push(peer);
    }
    wait_for_tasks(&state, peers.len()).await;
    stop.send(()).unwrap();
    tokio::time::timeout(parsa::SHUTDOWN_DRAIN_GRACE + Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(state.active_tasks_count(), 0);
    assert!(state.active_conns.is_empty());
    assert!(state.xhttp_sessions.is_empty());
    for mut peer in peers {
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut response))
            .await
            .unwrap();
    }
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    assert_eq!(Arc::strong_count(&state), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn disconnect_and_idle_peek_reclaim_slots() {
    let (port, state, stop, dir, server) = tracked_test_server(true, AuthMode::IpOnly).await;
    let addr = ("127.0.0.1", port);
    let mut idle = TcpStream::connect(addr).await.unwrap();
    wait_for_tasks(&state, 1).await;
    for _ in 0..3 {
        let mut peers = Vec::new();
        for _ in 0..8 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /").await.unwrap();
            peers.push(s);
        }
        wait_for_tasks(&state, 9).await;
        drop(peers);
        wait_for_tasks(&state, 1).await;
    }
    let mut bad = TcpStream::connect(addr).await.unwrap();
    bad.write_all(b"\x05\x01\xff").await.unwrap();
    let mut rejected = [0; 2];
    tokio::time::timeout(Duration::from_secs(2), bad.read_exact(&mut rejected))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rejected, [5, 255]);
    drop(bad);
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(
            parsa::INITIAL_PEEK_TIMEOUT + Duration::from_secs(2),
            idle.read(&mut byte)
        )
        .await
        .unwrap()
        .unwrap(),
        0
    );
    wait_for_tasks(&state, 0).await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert!(state.active_conns.is_empty() && state.xhttp_sessions.is_empty());
    assert_eq!(Arc::strong_count(&state), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn per_ip_reservations_release_and_recover() {
    let limiter = parsa::state_rate_limit::PerIpConnLimiter::new(2);
    let ip = "127.0.0.1".parse().unwrap();
    let a = limiter.try_acquire(ip).unwrap();
    let b = limiter.try_acquire(ip).unwrap();
    limiter.prune_idle();
    assert!(limiter.try_acquire(ip).is_none());
    drop(a);
    let c = limiter.try_acquire(ip).unwrap();
    assert!(limiter.try_acquire(ip).is_none());
    drop((b, c));
    limiter.prune_idle();
    assert!(limiter.try_acquire(ip).is_some());
}

#[test]
fn client_tls_checks_identity_expiry_trust_and_negotiated_version() {
    use parsa::craftls::{
        CertificateError, ClientConnection, Error, ProtocolVersion, RootCertStore, ServerConfig,
        ServerConnection, version,
    };
    use parsa::crypto::build_tls_crypto_provider;
    use parsa::tls_io::build_craft_client_config;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls_pki_types::{PrivatePkcs8KeyDer, ServerName};
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let signer = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&signer).unwrap();
    for (version, expected) in [
        (&version::TLS13, ProtocolVersion::TLSv1_3),
        (&version::TLS12, ProtocolVersion::TLSv1_2),
    ] {
        for strict in [false, true] {
            for (name, trusted, expired, problem) in [
                ("service.test", true, false, None),
                (
                    "other.test",
                    true,
                    false,
                    Some(CertificateError::NotValidForName),
                ),
                ("service.test", true, true, Some(CertificateError::Expired)),
                (
                    "service.test",
                    false,
                    false,
                    Some(CertificateError::UnknownIssuer),
                ),
            ] {
                let key = KeyPair::generate().unwrap();
                let mut leaf = CertificateParams::new(vec!["service.test".into()]).unwrap();
                if expired {
                    leaf.not_after = rcgen::date_time_ymd(2001, 1, 1);
                }
                let cert = leaf.signed_by(&key, &ca, &signer).unwrap();
                let mut roots = RootCertStore::empty();
                if trusted {
                    roots.add(ca.der().clone()).unwrap();
                }
                let cfg = build_craft_client_config(
                    build_tls_crypto_provider(strict),
                    roots,
                    vec![],
                    strict,
                )
                .unwrap();
                let mut client =
                    ClientConnection::new(Arc::new(cfg), ServerName::try_from(name).unwrap())
                        .unwrap();
                let server =
                    ServerConfig::builder_with_provider(Arc::new(build_tls_crypto_provider(false)))
                        .with_protocol_versions(&[version])
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![cert.der().clone()],
                            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                        )
                        .unwrap();
                let mut server = ServerConnection::new(Arc::new(server)).unwrap();
                let result = (|| -> Result<(), Error> {
                    for _ in 0..8 {
                        let mut up = Vec::new();
                        client.write_tls(&mut up).unwrap();
                        server.read_tls(&mut &up[..]).unwrap();
                        server.process_new_packets()?;
                        let mut down = Vec::new();
                        server.write_tls(&mut down).unwrap();
                        if !down.is_empty() {
                            client.read_tls(&mut &down[..]).unwrap();
                            client.process_new_packets()?;
                        }
                        if !client.is_handshaking() && !server.is_handshaking() {
                            return Ok(());
                        }
                    }
                    panic!("local TLS handshake did not finish")
                })();
                if let Some(reason) = problem {
                    assert_eq!(result, Err(Error::InvalidCertificate(reason)));
                } else {
                    result.unwrap();
                    assert_eq!(client.protocol_version(), Some(expected));
                    assert_eq!(server.protocol_version(), Some(expected));
                }
            }
        }
    }
}

#[tokio::test]
async fn stricter_policy_during_a_pending_connection_prevents_direct_retry() {
    use parsa::panel_api::dispatch_api_post_or_delete;
    let (_, state, stop, dir, server) = tracked_test_server(true, AuthMode::CredentialsOnly).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = origin.local_addr().unwrap().port();
    let hop = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let config = serde_json::json!({"scheme":"http","host":"127.0.0.1","port":hop.local_addr().unwrap().port(),"activate":true});
    assert_eq!(
        dispatch_api_post_or_delete(
            "POST",
            "/api/proxies",
            config.to_string().as_bytes(),
            peer,
            &state
        )
        .await
        .0,
        "200 OK"
    );
    for tls in [false, true] {
        assert_eq!(
            dispatch_api_post_or_delete(
                "POST",
                "/api/settings",
                br#"{"outbound_fallback_mode":"fallback_direct"}"#,
                peer,
                &state
            )
            .await
            .0,
            "200 OK"
        );
        let s = state.clone();
        let pending = tokio::spawn(async move {
            if tls {
                s.connect_outbound_tls("127.0.0.1", dest).await
            } else {
                s.connect_outbound("127.0.0.1", dest).await
            }
        });
        let (mut client, _) = tokio::time::timeout(Duration::from_secs(3), hop.accept())
            .await
            .unwrap()
            .unwrap();
        let mut prefix = [0; 8];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&prefix, b"CONNECT ");
        assert_eq!(
            dispatch_api_post_or_delete(
                "POST",
                "/api/settings",
                br#"{"outbound_fallback_mode":"strict"}"#,
                peer,
                &state
            )
            .await
            .0,
            "200 OK"
        );
        drop(client);
        assert!(
            tokio::time::timeout(Duration::from_secs(3), pending)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), origin.accept())
                .await
                .is_err()
        );
    }
    let _ = stop.send(());
    server.await.unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn either_mode_checks_real_http_and_socks_connections() {
    tokio::time::timeout(Duration::from_secs(30), check_either_connections())
        .await
        .unwrap();
}

async fn check_either_connections() {
    use base64::Engine;
    use parsa::state::AuthorizedIpEntry;
    let (port, state, stop, dir, server) = tracked_test_server(true, AuthMode::Either).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = target.local_addr().unwrap().port();

    for listed in [false, true] {
        if listed {
            state
                .settings
                .write()
                .authorized_ips
                .push(AuthorizedIpEntry {
                    rule: parsa::config::CidrRule::parse("127.0.0.1/32").unwrap(),
                    label: "fixture".into(),
                    initial_used_bytes: 0,
                });
        }
        for scheme in ["http", "socks4", "socks5"] {
            for (password, valid) in [
                (None, false),
                (Some("ProxySecret456!"), true),
                (Some("wrong"), false),
            ] {
                let allowed = listed || valid;
                let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                match scheme {
                    "http" => {
                        let auth = password
                            .map(|p| {
                                format!(
                                    "Proxy-Authorization: Basic {}\r\n",
                                    base64::engine::general_purpose::STANDARD
                                        .encode(format!("proxy:{p}"))
                                )
                            })
                            .unwrap_or_default();
                        client.write_all(format!("CONNECT 127.0.0.1:{dest} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 127.0.0.1\r\n{auth}\r\n").as_bytes()).await.unwrap();
                        let mut head = [0; 12];
                        client.read_exact(&mut head).await.unwrap();
                        if allowed {
                            let mut tail = Vec::new();
                            while !tail.ends_with(b"\r\n\r\n") {
                                assert!(tail.len() < 4096);
                                tail.push(client.read_u8().await.unwrap());
                            }
                        }
                        assert_eq!(
                            &head,
                            if allowed {
                                b"HTTP/1.1 200"
                            } else {
                                b"HTTP/1.1 407"
                            }
                        );
                    }
                    "socks4" => {
                        let mut req = vec![4, 1];
                        req.extend(dest.to_be_bytes());
                        req.extend([127, 0, 0, 1]);
                        if let Some(p) = password {
                            req.extend(format!("proxy:{p}").bytes());
                        }
                        req.push(0);
                        client.write_all(&req).await.unwrap();
                        let mut reply = [0; 8];
                        client.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply[1], if allowed { 90 } else { 91 });
                    }
                    _ => {
                        client
                            .write_all(if password.is_some() {
                                &[5, 2, 0, 2][..]
                            } else {
                                &[5, 1, 0][..]
                            })
                            .await
                            .unwrap();
                        let mut method = [0; 2];
                        client.read_exact(&mut method).await.unwrap();
                        assert_eq!(
                            method,
                            [
                                5,
                                if listed {
                                    0
                                } else if password.is_some() {
                                    2
                                } else {
                                    255
                                }
                            ]
                        );
                        if let Some(p) = password.filter(|_| !listed) {
                            let mut req = b"\x01\x05proxy".to_vec();
                            req.push(u8::try_from(p.len()).unwrap());
                            req.extend(p.bytes());
                            client.write_all(&req).await.unwrap();
                            client.read_exact(&mut method).await.unwrap();
                            assert_eq!(method, [1, u8::from(!valid)]);
                        }
                        if allowed {
                            let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
                            req.extend(dest.to_be_bytes());
                            client.write_all(&req).await.unwrap();
                            let mut reply = [0; 10];
                            client.read_exact(&mut reply).await.unwrap();
                            assert_eq!(reply[1], 0);
                        }
                    }
                }
                if allowed {
                    let (mut peer, _) = target.accept().await.unwrap();
                    client.write_all(b"x").await.unwrap();
                    assert_eq!(peer.read_u8().await.unwrap(), b'x');
                    peer.write_all(b"y").await.unwrap();
                    assert_eq!(client.read_u8().await.unwrap(), b'y');
                    let local_port = client.local_addr().unwrap().port();
                    assert!(state.active_conns.iter().any(|c| c.peer_port == local_port
                        && c.username == if listed { "allowlist" } else { "proxy" }));
                } else {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(50), target.accept())
                            .await
                            .is_err()
                    );
                }
            }
        }
    }

    let _ = stop.send(());
    server.await.unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn small_profile_serves_panel_during_parallel_downloads() {
    let (port, state, stop, dir, server) = tracked_profile(true, AuthMode::IpOnly, true).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut tasks = tokio::task::JoinSet::new();
    for id in 0..4u8 {
        let ready = barrier.clone();
        tasks.spawn(async move {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = origin.local_addr().unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client
                .write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let (mut peer, _) = origin.accept().await.unwrap();
            let reply = b"HTTP/1.1 200 Connection Established\r\n\r\n";
            let mut header = vec![0; reply.len()];
            client.read_exact(&mut header).await.unwrap();
            assert_eq!(header, reply);
            ready.wait().await;
            let send = async {
                let mut chunk = vec![0; 32768];
                for index in 0..=255u8 {
                    chunk.fill(index ^ id);
                    peer.write_all(&chunk).await.unwrap();
                }
                peer.shutdown().await.unwrap();
            };
            let receive = async {
                let mut chunk = vec![0; 32768];
                for index in 0..=255u8 {
                    client.read_exact(&mut chunk).await.unwrap();
                    assert!(chunk.iter().all(|&b| b == index ^ id));
                }
                assert_eq!(client.read(&mut chunk).await.unwrap(), 0);
                client.shutdown().await.unwrap();
            };
            tokio::join!(send, receive);
        });
    }
    tokio::time::timeout(Duration::from_secs(35), async {
        barrier.wait().await;
        let started = tokio::time::Instant::now();
        assert_eq!(state.active_conns.len(), 4);
        let mut panel = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        panel
            .write_all(b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        panel.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("password"));
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        wait_for_no_relays(&state).await;
        assert!(started.elapsed() >= Duration::from_secs(15));
        assert_eq!(state.total_bytes.load(Ordering::Relaxed), 32 * 1024 * 1024);
    })
    .await
    .expect("parallel download or login stalled");
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
