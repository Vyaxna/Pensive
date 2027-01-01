use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use parsa::config::{AppConfig, Argon2Config, AuthMode, LogFormat};
use parsa::dns::DnsResolutionMode;
use parsa::serve_listener;
use parsa::state::AppState;
use parsa::xhttp_parse::{XhttpEndpointKind, is_xhttp_path_str, parse_xhttp_request};
use parsa::xhttp_session::MAX_BUFFERED_PACKETS;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

fn make_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "parsa_xhttp_it_{}_{}_{}",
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

fn build_vless_req(uuid: [u8; 16], cmd: u8, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(26 + payload.len());
    buf.push(0x00);
    buf.extend_from_slice(&uuid);
    buf.push(0x00);
    buf.push(cmd);
    buf.extend_from_slice(&target_port.to_be_bytes());
    buf.push(0x01);
    buf.extend_from_slice(&[127, 0, 0, 1]);
    buf.extend_from_slice(payload);
    buf
}

async fn connect_h2_client(
    port: u16,
    state: &AppState,
) -> (h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>) {
    let tls_h2 = build_test_tls_connector(state, vec![b"h2".to_vec()]);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let tls = tls_h2.connect(sni, tcp).await.unwrap();
    let (client, conn) = h2::client::handshake(tls).await.unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (client, conn_task)
}

async fn spawn_tcp_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, task)
}

async fn open_h2_get(
    client: &mut h2::client::SendRequest<Bytes>,
    port: u16,
    path: &str,
) -> http::Response<h2::RecvStream> {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost:{port}{path}"))
        .body(())
        .unwrap();
    let (fut, _) = client.send_request(req, true).unwrap();
    tokio::time::timeout(Duration::from_secs(4), fut)
        .await
        .unwrap()
        .unwrap()
}

async fn send_h2_post(
    client: &mut h2::client::SendRequest<Bytes>,
    port: u16,
    path: &str,
    body: Vec<u8>,
) -> StatusCode {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://localhost:{port}{path}"))
        .body(())
        .unwrap();
    let (fut, mut send) = client.send_request(req, false).unwrap();
    send.send_data(Bytes::from(body), true).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(4), fut)
        .await
        .unwrap()
        .unwrap();
    resp.status()
}

async fn read_h2_exact(body: &mut h2::RecvStream, expected_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(expected_len);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while out.len() < expected_len {
        let item = tokio::time::timeout_at(deadline, body.data())
            .await
            .unwrap();
        let Some(chunk_res) = item else {
            panic!(
                "H2 stream ended early at {} / {} bytes",
                out.len(),
                expected_len
            );
        };
        let chunk = chunk_res.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    out
}

async fn assert_h2_stream_closes(body: &mut h2::RecvStream) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match tokio::time::timeout_at(deadline, body.data())
            .await
            .unwrap()
        {
            Some(Ok(chunk)) => {
                assert!(chunk.is_empty(), "Unexpected data after close: {chunk:?}");
            }
            None | Some(Err(_)) => return,
        }
    }
}

async fn wait_for_empty_sessions(state: &AppState) {
    for _ in 0..40 {
        if state.xhttp_sessions.is_empty() && state.active_conns.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(state.xhttp_sessions.is_empty(), "Leaked XHTTP sessions");
    assert!(state.active_conns.is_empty(), "Leaked active connections");
}

#[test]
fn test_xhttp_request_parser_modes_and_validation() {
    let empty_hdrs = HeaderMap::new();
    assert!(is_xhttp_path_str("/xhttp-parsa"));
    assert!(is_xhttp_path_str("/xhttp-pensive/abc/0?x_padding=zzz"));
    assert!(!is_xhttp_path_str("/xhttp-parsa-fake"));
    assert!(!is_xhttp_path_str("/login"));

    assert_eq!(
        parse_xhttp_request(&Method::POST, "/xhttp-parsa", &empty_hdrs),
        XhttpEndpointKind::StreamOne
    );
    assert_eq!(
        parse_xhttp_request(
            &Method::GET,
            "/xhttp-parsa/sess-1_A?x_padding=12",
            &empty_hdrs
        ),
        XhttpEndpointKind::SplitDownlink {
            session_id: "sess-1_A".to_string()
        }
    );
    assert_eq!(
        parse_xhttp_request(&Method::POST, "/xhttp-pensive/sess-2", &empty_hdrs),
        XhttpEndpointKind::StreamUpUplink {
            session_id: "sess-2".to_string()
        }
    );
    assert_eq!(
        parse_xhttp_request(&Method::POST, "/xhttp-parsa/sess-2/7", &empty_hdrs),
        XhttpEndpointKind::PacketUpUplink {
            session_id: "sess-2".to_string(),
            seq: 7
        }
    );

    let hdrs = vec![
        ("X-Session-ID".to_string(), "hdr_sess".to_string()),
        ("X-Seq".to_string(), "3".to_string()),
    ];
    assert_eq!(
        parse_xhttp_request(&Method::PUT, "/xhttp-parsa", hdrs.as_slice()),
        XhttpEndpointKind::PacketUpUplink {
            session_id: "hdr_sess".to_string(),
            seq: 3
        }
    );

    assert!(matches!(
        parse_xhttp_request(&Method::GET, "/xhttp-parsa", &empty_hdrs),
        XhttpEndpointKind::Invalid(_)
    ));
    assert!(matches!(
        parse_xhttp_request(&Method::GET, "/xhttp-parsa/bad!id", &empty_hdrs),
        XhttpEndpointKind::Invalid(_)
    ));
    assert!(matches!(
        parse_xhttp_request(&Method::POST, "/xhttp-parsa//0", &empty_hdrs),
        XhttpEndpointKind::Invalid(_)
    ));
    assert!(matches!(
        parse_xhttp_request(&Method::POST, "/xhttp-parsa/sid/notnum", &empty_hdrs),
        XhttpEndpointKind::Invalid(_)
    ));
    assert!(matches!(
        parse_xhttp_request(&Method::DELETE, "/xhttp-parsa/sid", &empty_hdrs),
        XhttpEndpointKind::MethodNotAllowed { .. }
    ));
}

#[tokio::test]
async fn test_xhttp_packet_up_get_then_post_seq_and_regression_no_400() {
    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let (mut client, conn_task) = connect_h2_client(port, &state).await;

    let sid = "sess_get_first_001";
    let dl_resp = open_h2_get(
        &mut client,
        port,
        &format!("/xhttp-parsa/{sid}?x_padding=ab"),
    )
    .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    assert_eq!(dl_resp.headers()["x-accel-buffering"], "no");
    let mut dl_body = dl_resp.into_body();

    let s0 = send_h2_post(
        &mut client,
        port,
        &format!("/xhttp-parsa/{sid}/0"),
        build_vless_req(uuid, 0x01, echo_port, b"hello-"),
    )
    .await;
    assert_eq!(s0, StatusCode::OK);

    let s1 = send_h2_post(
        &mut client,
        port,
        &format!("/xhttp-parsa/{sid}/1"),
        b"world".to_vec(),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);

    let out = read_h2_exact(&mut dl_body, 13).await;
    assert_eq!(&out[..2], &[0x00, 0x00]);
    assert_eq!(&out[2..], b"hello-world");

    drop(dl_body);
    wait_for_empty_sessions(&state).await;
    conn_task.abort();
    echo_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_xhttp_packet_up_post_before_get_and_out_of_order_seq() {
    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let (mut client, conn_task) = connect_h2_client(port, &state).await;

    // 1) POST seq=0 before GET must not deadlock and must complete after GET connects.
    let sid_a = "sess_post_first_a";
    let st_p0 = send_h2_post(
        &mut client,
        port,
        &format!("/xhttp-parsa/{sid_a}/0"),
        build_vless_req(uuid, 0x01, echo_port, b"alpha-"),
    )
    .await;
    assert_eq!(st_p0, StatusCode::OK);
    let mut dl_a = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_a}"))
        .await
        .into_body();
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_a}/1"),
            b"beta".to_vec()
        )
        .await,
        StatusCode::OK
    );
    let out_a = read_h2_exact(&mut dl_a, 12).await;
    assert_eq!(out_a, b"\x00\x00alpha-beta");
    drop(dl_a);

    // 2) Out-of-order seq=2 and seq=1 arriving before seq=0 must reassemble in order.
    let sid_b = "sess_ooo_seq_b";
    let mut dl_b = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_b}"))
        .await
        .into_body();
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_b}/2"),
            b"three".to_vec(),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_b}/1"),
            b"two-".to_vec()
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_b}/0"),
            build_vless_req(uuid, 0x01, echo_port, b"one-"),
        )
        .await,
        StatusCode::OK
    );
    let out_b = read_h2_exact(&mut dl_b, 15).await;
    assert_eq!(out_b, b"\x00\x00one-two-three");
    drop(dl_b);

    wait_for_empty_sessions(&state).await;
    conn_task.abort();
    echo_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_xhttp_stream_up_split_header_and_concurrent_udp_tcp_e2e() {
    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], from).await;
        }
    });

    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let (mut client, conn_task) = connect_h2_client(port, &state).await;

    // Split VLESS header across seq=0 (10B) and seq=1 (rest + payload)
    let sid_split = "sess_split_hdr";
    let mut dl_split = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_split}"))
        .await
        .into_body();
    let full_hdr = build_vless_req(uuid, 0x01, echo_port, b"split-hdr");
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_split}/0"),
            full_hdr[..10].to_vec(),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_split}/1"),
            full_hdr[10..].to_vec(),
        )
        .await,
        StatusCode::OK
    );
    let out_split = read_h2_exact(&mut dl_split, 11).await;
    assert_eq!(out_split, b"\x00\x00split-hdr");
    drop(dl_split);

    // Concurrent: stream-up TCP + packet-up TCP #1 + packet-up TCP #2 + packet-up UDP
    let sid_su = "sess_stream_up";
    let mut dl_su = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_su}"))
        .await
        .into_body();
    let su_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://localhost:{port}/xhttp-parsa/{sid_su}"))
        .body(())
        .unwrap();
    let (su_fut, mut su_send) = client.send_request(su_req, false).unwrap();
    su_send
        .send_data(
            Bytes::from(build_vless_req(uuid, 0x01, echo_port, b"stream-")),
            false,
        )
        .unwrap();
    let su_resp = tokio::time::timeout(Duration::from_secs(4), su_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(su_resp.status(), StatusCode::OK);
    su_send
        .send_data(Bytes::from_static(b"up-ok"), true)
        .unwrap();

    let sid_u = "sess_pkt_udp";
    let mut dl_u = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_u}"))
        .await
        .into_body();
    let mut udp_pkt0 = build_vless_req(uuid, 0x02, udp_port, &[]);
    udp_pkt0.extend_from_slice(&4u16.to_be_bytes());
    udp_pkt0.extend_from_slice(b"ping");
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_u}/0"),
            udp_pkt0
        )
        .await,
        StatusCode::OK
    );

    let (sid_c1, sid_c2) = ("sess_conc_1", "sess_conc_2");
    let mut dl_c1 = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_c1}"))
        .await
        .into_body();
    let mut dl_c2 = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_c2}"))
        .await
        .into_body();
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_c1}/0"),
            build_vless_req(uuid, 0x01, echo_port, b"C1-ONLY"),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_c2}/0"),
            build_vless_req(uuid, 0x01, echo_port, b"C2-ONLY"),
        )
        .await,
        StatusCode::OK
    );

    assert_eq!(read_h2_exact(&mut dl_su, 14).await, b"\x00\x00stream-up-ok");
    assert_eq!(read_h2_exact(&mut dl_u, 8).await, b"\x00\x00\x00\x04ping");
    assert_eq!(read_h2_exact(&mut dl_c1, 9).await, b"\x00\x00C1-ONLY");
    assert_eq!(read_h2_exact(&mut dl_c2, 9).await, b"\x00\x00C2-ONLY");

    drop(dl_su);
    drop(dl_u);
    drop(dl_c1);
    drop(dl_c2);
    wait_for_empty_sessions(&state).await;
    conn_task.abort();
    udp_task.abort();
    echo_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_xhttp_http1_packet_up_e2e() {
    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let (port, state, shutdown, dir) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let tls_h1 = build_test_tls_connector(&state, vec![b"http/1.1".to_vec()]);
    let sid = "sess_h1_pkt";

    let sni = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut dl_tls = tls_h1
        .connect(
            sni.clone(),
            TcpStream::connect(("127.0.0.1", port)).await.unwrap(),
        )
        .await
        .unwrap();
    let get_hdr =
        format!("GET /xhttp-parsa/{sid} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    dl_tls.write_all(get_hdr.as_bytes()).await.unwrap();

    let mut head_buf = Vec::new();
    loop {
        let mut b = [0u8; 256];
        let n = dl_tls.read(&mut b).await.unwrap();
        assert!(n > 0);
        head_buf.extend_from_slice(&b[..n]);
        if head_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let split_pos = head_buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head_str = std::str::from_utf8(&head_buf[..split_pos]).unwrap();
    assert!(head_str.starts_with("HTTP/1.1 200 OK"), "Got: {head_str}");

    let p0 = build_vless_req(uuid, 0x01, echo_port, b"h1-ok");
    let mut post_tls = tls_h1
        .connect(sni, TcpStream::connect(("127.0.0.1", port)).await.unwrap())
        .await
        .unwrap();
    let p_req = format!(
        "POST /xhttp-parsa/{sid}/0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        p0.len()
    );
    post_tls.write_all(p_req.as_bytes()).await.unwrap();
    post_tls.write_all(&p0).await.unwrap();
    let mut p_resp = String::new();
    post_tls.read_to_string(&mut p_resp).await.unwrap();
    assert!(p_resp.starts_with("HTTP/1.1 200 OK"), "POST resp: {p_resp}");

    let mut raw_body = head_buf[split_pos..].to_vec();
    let mut decoded = Vec::new();
    while decoded.len() < 7 {
        if let Some(cr) = raw_body.windows(2).position(|w| w == b"\r\n") {
            let len_str = std::str::from_utf8(&raw_body[..cr]).unwrap().trim();
            let clen = usize::from_str_radix(len_str, 16).unwrap();
            let start = cr + 2;
            if raw_body.len() >= start + clen + 2 {
                decoded.extend_from_slice(&raw_body[start..start + clen]);
                raw_body.drain(..start + clen + 2);
                continue;
            }
        }
        let mut tmp = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(4), dl_tls.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        raw_body.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&decoded[..7], b"\x00\x00h1-ok");

    drop(dl_tls);
    wait_for_empty_sessions(&state).await;
    echo_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_xhttp_errors_conflicts_cancel_and_timeout_cleanup() {
    let (echo_port, echo_task) = spawn_tcp_echo().await;
    let (port, state, shutdown, dir) = start_test_server(false, AuthMode::CredentialsOnly).await;
    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let (mut client, conn_task) = connect_h2_client(port, &state).await;

    // Malformed & conflicting endpoints
    assert_eq!(
        open_h2_get(&mut client, port, "/xhttp-parsa")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        open_h2_get(&mut client, port, "/xhttp-parsa/bad!id")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_h2_post(&mut client, port, "/xhttp-parsa/bad!id/0", vec![1]).await,
        StatusCode::BAD_REQUEST
    );

    // Duplicate GET -> 409, duplicate seq -> 409, large seq gap -> 409
    let sid_dup = "sess_conflicts";
    let dl_dup = open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_dup}")).await;
    assert_eq!(
        open_h2_get(&mut client, port, &format!("/xhttp-parsa/{sid_dup}"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let far_seq = (MAX_BUFFERED_PACKETS as u64) + 5;
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_dup}/{far_seq}"),
            vec![1],
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_dup}/1"),
            vec![1]
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_dup}/1"),
            vec![1]
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            &format!("/xhttp-parsa/{sid_dup}"),
            vec![1]
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    drop(dl_dup);
    wait_for_empty_sessions(&state).await;

    // Unauthorized UUID -> 403, SSRF private target (allow_private=false) -> 403
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            "/xhttp-parsa/sess_bad_uuid/0",
            build_vless_req([0xAA; 16], 0x01, echo_port, b"x"),
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            "/xhttp-parsa/sess_ssrf/0",
            build_vless_req(uuid, 0x01, echo_port, b"x"),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // Early GET drop/cancel immediately cleans up and subsequent POST returns 410 Gone
    let dl_rst = open_h2_get(&mut client, port, "/xhttp-parsa/sess_rst_early").await;
    drop(dl_rst);
    wait_for_empty_sessions(&state).await;
    let gone_st = send_h2_post(&mut client, port, "/xhttp-parsa/sess_rst_early/0", vec![1]).await;
    assert_eq!(gone_st, StatusCode::GONE);

    // Switch to fast 180ms pairing timeout for missing-counterpart cleanup tests
    state.xhttp_sessions.configure_limits(
        64,
        16,
        Duration::from_millis(180),
        Duration::from_secs(10),
        Duration::from_secs(5),
    );
    let mut dl_unpaired = open_h2_get(&mut client, port, "/xhttp-parsa/sess_unpaired_get")
        .await
        .into_body();
    assert_h2_stream_closes(&mut dl_unpaired).await;
    wait_for_empty_sessions(&state).await;

    // Unpaired partial POST /0 without GET also expires cleanly without leaking
    let partial_hdr = build_vless_req(uuid, 0x01, echo_port, b"");
    assert_eq!(
        send_h2_post(
            &mut client,
            port,
            "/xhttp-parsa/sess_unpaired_post/0",
            partial_hdr[..10].to_vec(),
        )
        .await,
        StatusCode::OK
    );
    wait_for_empty_sessions(&state).await;

    conn_task.abort();
    echo_task.abort();
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(dir);

    // Shutdown cancellation propagates to active split session immediately
    let (p2, st2, sd2, d2) = start_test_server(true, AuthMode::CredentialsOnly).await;
    let u2 = parsa::vless::uuid_str_to_bytes(&st2.settings.read().vless_users[0].id).unwrap();
    let (echo2_port, echo2_task) = spawn_tcp_echo().await;
    let (mut c2, ct2) = connect_h2_client(p2, &st2).await;
    let mut dl_active = open_h2_get(&mut c2, p2, "/xhttp-parsa/sess_shutdown")
        .await
        .into_body();
    assert_eq!(
        send_h2_post(
            &mut c2,
            p2,
            "/xhttp-parsa/sess_shutdown/0",
            build_vless_req(u2, 0x01, echo2_port, b"hi"),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(read_h2_exact(&mut dl_active, 4).await, b"\x00\x00hi");
    let _ = sd2.send(());
    assert_h2_stream_closes(&mut dl_active).await;
    wait_for_empty_sessions(&st2).await;
    ct2.abort();
    echo2_task.abort();
    let _ = std::fs::remove_dir_all(d2);
}

#[tokio::test]
async fn test_xhttp_header_parsed_wakes_packet_up_before_deadline() {
    let reg = parsa::xhttp_registry::XhttpSessionRegistry::new();
    let cfg = AppConfig {
        port: 25662,
        data_dir: make_test_dir("hdr_wake"),
        auth_mode_override: Some(AuthMode::CredentialsOnly),
        allow_open_access: false,
        allow_private_targets: true,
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
        low_resource: false,
        download_kib_per_sec: 0,
        worker_threads: 1,
        argon2: Argon2Config {
            memory_kib: 4096,
            time_cost: 1,
            parallelism: 1,
            auth_concurrency: 1,
        },
    };
    let dir = cfg.data_dir.clone();
    let state = Arc::new(AppState::initialize(cfg).await.unwrap());
    let peer: std::net::SocketAddr = "127.0.0.1:45000".parse().unwrap();
    let (session, _) = reg.get_or_create("hdr_wake_sess", peer, &state).unwrap();
    let mut rx = session.subscribe_header_parsed();
    assert!(!*rx.borrow());
    session.mark_header_parsed();
    tokio::time::timeout(Duration::from_millis(50), rx.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(*rx.borrow());
    reg.close_all();
    let _ = std::fs::remove_dir_all(dir);
}
