use bytes::Bytes;
use http::{Method, Request, StatusCode};
use parking_lot::Mutex;
use parsa::config::{AppConfig, Argon2Config, AuthMode, LogFormat};
use parsa::craftls;
use parsa::craftls::client::WebPkiServerVerifier;
use parsa::craftls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use parsa::craftls::crypto::{ActiveKeyExchange, GetRandomFailed, SecureRandom, SharedSecret};
use parsa::craftls::{DigitallySignedStruct, Error as TlsError, NamedGroup, SignatureScheme};
use parsa::crypto::{
    build_rustls_server_config, build_tls_crypto_provider, constant_time_eq,
    decode_reality_private_key, fill_random, generate_pki_bundle, hmac_sha256,
    parse_first_pem_section,
};
use parsa::dns::DnsResolutionMode;
use parsa::reality::{
    ParsedClientHello, build_reality_session_id_aead, build_reality_session_id_hmac,
    derive_reality_auth_key, verify_reality_client_hello,
};
use parsa::serve_listener;
use parsa::state::AppState;
use parsa::state_rate_limit::ReplayCache;
use parsa::tls_io::{CraftTlsConnector, RealityTlsAcceptor};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

fn make_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "parsa_reality_it_{}_{}_{}",
        tag,
        std::process::id(),
        parsa::crypto::random_hex(4).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_reality_server(
    allow_private: bool,
) -> (u16, Arc<AppState>, oneshot::Sender<()>, PathBuf) {
    let dir = make_test_dir("srv");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = AppConfig {
        port,
        data_dir: dir.clone(),
        auth_mode_override: Some(AuthMode::CredentialsOnly),
        allow_open_access: false,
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
        dns_mode: DnsResolutionMode::SystemOnly,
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

async fn spawn_mock_decoy_server(
    decoy_host: &str,
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    let pki = generate_pki_bundle(&[decoy_host.to_string()]).unwrap();
    let cfg = build_rustls_server_config(
        &pki.server_cert_pem,
        &pki.ca_cert_pem,
        &pki.server_key_pem,
        false,
    )
    .unwrap();
    let acceptor = RealityTlsAcceptor::from(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ca_pem = pki.ca_cert_pem;
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut req = [0u8; 1024];
                let _ = tls.read(&mut req).await;
                let resp =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ndecoy-ok";
                let _ = tls.write_all(resp).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, ca_pem, task)
}

struct FragmentedWriteStream {
    inner: TcpStream,
    max_chunk: usize,
}

impl AsyncRead for FragmentedWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentedWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let take = buf.len().min(self.max_chunk);
        Pin::new(&mut self.inner).poll_write(cx, &buf[..take])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ServerHelloObserver<IO> {
    inner: IO,
    rx_buf: Vec<u8>,
    captured_server_random: Arc<Mutex<Option<[u8; 32]>>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for ServerHelloObserver<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = &buf.filled()[before..];
            if self.captured_server_random.lock().is_none() && self.rx_buf.len() < 4096 {
                self.rx_buf.extend_from_slice(filled);
                if self.rx_buf.len() >= 43 && self.rx_buf[0] == 0x16 && self.rx_buf[5] == 0x02 {
                    let mut sr = [0u8; 32];
                    sr.copy_from_slice(&self.rx_buf[11..43]);
                    *self.captured_server_random.lock() = Some(sr);
                }
            }
        }
        res
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ServerHelloObserver<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct FixedX25519KxGroup {
    secret: [u8; 32],
    public: [u8; 32],
}

struct FixedX25519Active {
    secret: [u8; 32],
    public: [u8; 32],
}

impl ActiveKeyExchange for FixedX25519Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        let peer_arr: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| TlsError::General("Invalid peer X25519 key length".into()))?;
        let sec = X25519StaticSecret::from(self.secret);
        let shared = sec.diffie_hellman(&X25519PublicKey::from(peer_arr));
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl craftls::crypto::SupportedKxGroup for FixedX25519KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        Ok(Box::new(FixedX25519Active {
            secret: self.secret,
            public: self.public,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[derive(Debug)]
struct RealityTestRandom {
    session_id: [u8; 32],
    client_random: [u8; 32],
    calls_32: AtomicUsize,
}

impl SecureRandom for RealityTestRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if buf.len() == 32 {
            let idx = self.calls_32.fetch_add(1, Ordering::AcqRel);
            if idx == 0 {
                buf.copy_from_slice(&self.session_id);
                return Ok(());
            } else if idx == 1 {
                buf.copy_from_slice(&self.client_random);
                return Ok(());
            }
        }
        fill_random(buf).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct RecordingRealityCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    seen_end_entity_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for RecordingRealityCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        *self.seen_end_entity_der.lock() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn build_decoy_ca_connector(ca_pem: &str, alpn: Vec<Vec<u8>>) -> CraftTlsConnector {
    let mut reader = BufReader::new(ca_pem.as_bytes());
    let ca_der = parse_first_pem_section(&mut reader, "CERTIFICATE").unwrap();
    let mut roots = craftls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let provider = build_tls_crypto_provider(false);
    let mut cfg = craftls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
        .with_fingerprint(craftls::craft::CHROME_112.builder().do_not_override_alpn());
    cfg.alpn_protocols = alpn;
    CraftTlsConnector::from(Arc::new(cfg))
}

#[allow(clippy::type_complexity)]
fn build_reality_client_connector(
    state: &AppState,
    short_id: [u8; 8],
    alpn: Vec<Vec<u8>>,
) -> (
    CraftTlsConnector,
    [u8; 32],
    [u8; 32],
    Arc<Mutex<Option<Vec<u8>>>>,
) {
    let server_priv_b64 = state.settings.read().reality_private_key.clone();
    let server_priv = decode_reality_private_key(&server_priv_b64).unwrap();
    let server_pub = X25519PublicKey::from(&X25519StaticSecret::from(*server_priv)).to_bytes();

    let mut client_priv = [0u8; 32];
    let mut client_random = [0u8; 32];
    fill_random(&mut client_priv).unwrap();
    fill_random(&mut client_random).unwrap();
    let client_sec = X25519StaticSecret::from(client_priv);
    let client_pub = X25519PublicKey::from(&client_sec).to_bytes();

    let auth_key = derive_reality_auth_key(&client_priv, &server_pub, &client_random).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let session_id =
        build_reality_session_id_hmac(&auth_key, &client_random, [1, 8, 24], now, short_id)
            .unwrap();

    let mut provider = build_tls_crypto_provider(false);
    let kx = Box::leak(Box::new(FixedX25519KxGroup {
        secret: client_priv,
        public: client_pub,
    }));
    let rng = Box::leak(Box::new(RealityTestRandom {
        session_id,
        client_random,
        calls_32: AtomicUsize::new(0),
    }));
    provider.kx_groups = vec![kx];
    provider.secure_random = rng;
    let provider_arc = Arc::new(provider);

    let ca_pem = state.pki.read().ca_cert_pem.clone();
    let mut reader = BufReader::new(ca_pem.as_bytes());
    let ca_der = parse_first_pem_section(&mut reader, "CERTIFICATE").unwrap();
    let mut roots = craftls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let webpki =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider_arc))
            .build()
            .unwrap();
    let seen_cert = Arc::new(Mutex::new(None));
    let verifier = Arc::new(RecordingRealityCertVerifier {
        inner: webpki,
        seen_end_entity_der: Arc::clone(&seen_cert),
    });

    let mut cfg = craftls::ClientConfig::builder_with_provider(provider_arc)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
        .with_fingerprint(craftls::craft::CHROME_112.builder().do_not_override_alpn());
    cfg.alpn_protocols = alpn;
    (
        CraftTlsConnector::from(Arc::new(cfg)),
        *auth_key,
        client_random,
        seen_cert,
    )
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

#[tokio::test]
async fn test_reality_probe_wrong_sid_fragmented_client_hello_and_ssrf_block() {
    let (decoy_addr, decoy_ca_pem, decoy_task) = spawn_mock_decoy_server("decoy.parsa.test").await;
    let (port, state, shutdown, dir) = start_reality_server(true).await;
    state.set_reality_decoy_dest_override(Some(decoy_addr));

    // 1) Unauthenticated active prober receives genuine decoy certificate & HTTP response.
    let decoy_conn = build_decoy_ca_connector(&decoy_ca_pem, vec![b"http/1.1".to_vec()]);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni = ServerName::try_from("decoy.parsa.test".to_string()).unwrap();
    let mut tls = decoy_conn.connect(sni, tcp).await.unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: decoy.parsa.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = Vec::new();
    tls.read_to_end(&mut body).await.unwrap();
    assert!(String::from_utf8_lossy(&body).ends_with("decoy-ok"));

    // 2) Wrong Short ID falls back silently to decoy.
    let (wrong_conn, _, _, _) =
        build_reality_client_connector(&state, [0xAA; 8], vec![b"http/1.1".to_vec()]);
    let tcp2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni2 = ServerName::try_from("decoy.parsa.test".to_string()).unwrap();
    let mut tls2 = wrong_conn.connect(sni2, tcp2).await.unwrap();
    tls2.write_all(b"GET / HTTP/1.1\r\nHost: decoy.parsa.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body2 = Vec::new();
    tls2.read_to_end(&mut body2).await.unwrap();
    assert!(String::from_utf8_lossy(&body2).ends_with("decoy-ok"));

    // 3) 7-byte fragmented ClientHello still routes cleanly to decoy.
    let tcp3 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let frag = FragmentedWriteStream {
        inner: tcp3,
        max_chunk: 7,
    };
    let sni3 = ServerName::try_from("decoy.parsa.test".to_string()).unwrap();
    let mut tls3 = decoy_conn.connect(sni3, frag).await.unwrap();
    tls3.write_all(b"GET / HTTP/1.1\r\nHost: decoy.parsa.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body3 = Vec::new();
    tls3.read_to_end(&mut body3).await.unwrap();
    assert!(String::from_utf8_lossy(&body3).ends_with("decoy-ok"));

    // 4) Strict SSRF mode blocks private decoy override.
    let (_p2, strict_state, strict_shut, strict_dir) = start_reality_server(false).await;
    strict_state.set_reality_decoy_dest_override(Some(decoy_addr));
    assert!(strict_state.reality_decoy_dest_override().is_none());

    let _ = strict_shut.send(());
    let _ = shutdown.send(());
    decoy_task.abort();
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(strict_dir);
}

#[tokio::test]
async fn test_reality_authorized_hijack_xhttp_h2_h1_and_full_cone_udp() {
    let (decoy_addr, _, decoy_task) = spawn_mock_decoy_server("decoy.parsa.test").await;
    let (port, state, shutdown, dir) = start_reality_server(true).await;
    state.set_reality_decoy_dest_override(Some(decoy_addr));

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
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

    // Full-Cone NAT UDP test peer: receives on sock_a, replies from a DIFFERENT socket sock_b!
    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target_port = udp_a.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, src)) = udp_a.recv_from(&mut buf).await {
            let mut reply = b"fc:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_b.send_to(&reply, src).await;
        }
    });

    let uuid = parsa::vless::uuid_str_to_bytes(&state.settings.read().vless_users[0].id).unwrap();
    let short_id = state.hot_config().reality_short_id;
    let expected_server_der = {
        let pem = state.pki.read().server_cert_pem.clone();
        parse_first_pem_section(&mut BufReader::new(pem.as_bytes()), "CERTIFICATE").unwrap()
    };

    // 1) Authorized REALITY H2 session: verify ServerHello HMAC + hijacked cert + stream-one & packet-up.
    let (h2_conn, auth_key, client_random, seen_cert) =
        build_reality_client_connector(&state, short_id, vec![b"h2".to_vec()]);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let captured_sr = Arc::new(Mutex::new(None));
    let observer = ServerHelloObserver {
        inner: tcp,
        rx_buf: Vec::new(),
        captured_server_random: Arc::clone(&captured_sr),
    };
    let sni = ServerName::try_from("decoy.parsa.test".to_string()).unwrap();
    let tls = h2_conn.connect(sni, observer).await.unwrap();

    let sr = captured_sr
        .lock()
        .expect("ServerHello random must be captured");
    let mut msg = Vec::with_capacity(52);
    msg.extend_from_slice(&sr[0..20]);
    msg.extend_from_slice(&client_random);
    let expected_hmac = hmac_sha256(&auth_key, &msg);
    assert!(constant_time_eq(&sr[20..32], &expected_hmac[0..12]));
    assert_eq!(
        seen_cert.lock().as_deref(),
        Some(expected_server_der.as_slice())
    );

    let (mut client, conn) = h2::client::handshake(tls).await.unwrap();
    let h2_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // H2 stream-one TCP over /xhttp-pensive
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://decoy.parsa.test:{port}/xhttp-pensive"))
        .body(())
        .unwrap();
    let (resp_fut, mut send_stream) = client.send_request(req, false).unwrap();
    send_stream
        .send_data(
            Bytes::from(build_vless_req(uuid, 0x01, echo_port, b"reality-h2")),
            true,
        )
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(4), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut recv = resp.into_body();
    let mut out = Vec::new();
    while out.len() < 12 {
        let chunk = recv.data().await.unwrap().unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    assert_eq!(&out, b"\x00\x00reality-h2");

    // H2 packet-up Full-Cone NAT UDP over /xhttp-pensive/{sid}
    let sid = "reality_udp_fc_1";
    let dl_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "https://decoy.parsa.test:{port}/xhttp-pensive/{sid}"
        ))
        .body(())
        .unwrap();
    let (dl_fut, _) = client.send_request(dl_req, true).unwrap();
    let dl_resp = tokio::time::timeout(Duration::from_secs(4), dl_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let mut dl_body = dl_resp.into_body();

    let mut udp_payload = Vec::new();
    udp_payload.extend_from_slice(&(4u16).to_be_bytes());
    udp_payload.extend_from_slice(b"ping");
    let up_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://decoy.parsa.test:{port}/xhttp-pensive/{sid}/0"
        ))
        .body(())
        .unwrap();
    let (up_fut, mut up_send) = client.send_request(up_req, false).unwrap();
    up_send
        .send_data(
            Bytes::from(build_vless_req(uuid, 0x02, udp_target_port, &udp_payload)),
            true,
        )
        .unwrap();
    let up_resp = tokio::time::timeout(Duration::from_secs(4), up_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);

    let mut udp_out = Vec::new();
    while udp_out.len() < 11 {
        let chunk = tokio::time::timeout(Duration::from_secs(4), dl_body.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = dl_body.flow_control().release_capacity(chunk.len());
        udp_out.extend_from_slice(&chunk);
    }
    assert_eq!(&udp_out[..2], &[0x00, 0x00]);
    assert_eq!(u16::from_be_bytes([udp_out[2], udp_out[3]]), 7);
    assert_eq!(&udp_out[4..11], b"fc:ping");

    drop(dl_body);
    drop(recv);
    drop(client);
    h2_task.abort();

    // 2) Authorized REALITY HTTP/1.1 stream-one over /xhttp-pensive
    let (h1_conn, _, _, _) =
        build_reality_client_connector(&state, short_id, vec![b"http/1.1".to_vec()]);
    let tcp_h1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni_h1 = ServerName::try_from("decoy.parsa.test".to_string()).unwrap();
    let mut tls_h1 = h1_conn.connect(sni_h1, tcp_h1).await.unwrap();
    let body_h1 = build_vless_req(uuid, 0x01, echo_port, b"h1-ok");
    let req_h1 = format!(
        "POST /xhttp-pensive HTTP/1.1\r\nHost: decoy.parsa.test\r\nContent-Length: {}\r\n\r\n",
        body_h1.len()
    );
    tls_h1.write_all(req_h1.as_bytes()).await.unwrap();
    tls_h1.write_all(&body_h1).await.unwrap();
    tls_h1.flush().await.unwrap();

    let mut resp_h1 = Vec::new();
    let mut buf = [0u8; 4096];
    let mut success = false;
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(2), tls_h1.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                resp_h1.extend_from_slice(&buf[..n]);
                let s = String::from_utf8_lossy(&resp_h1);
                if s.contains("200 OK") && s.contains("h1-ok") {
                    success = true;
                    break;
                }
            }
            Ok(Ok(_)) => break,
            _ => break,
        }
    }
    assert!(
        success,
        "Response missing data: {:?}",
        String::from_utf8_lossy(&resp_h1)
    );
    drop(tls_h1);

    for _ in 0..40 {
        if state.xhttp_sessions.is_empty() && state.active_conns.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(state.xhttp_sessions.is_empty());
    assert!(state.active_conns.is_empty());

    let _ = shutdown.send(());
    decoy_task.abort();
    echo_task.abort();
    udp_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_reality_format_a_aead_replay_and_tamper_rejection() {
    let mut server_priv = [0u8; 32];
    let mut client_priv = [0u8; 32];
    let mut client_random = [0u8; 32];
    fill_random(&mut server_priv).unwrap();
    fill_random(&mut client_priv).unwrap();
    fill_random(&mut client_random).unwrap();

    let server_pub = X25519PublicKey::from(&X25519StaticSecret::from(server_priv)).to_bytes();
    let client_pub = X25519PublicKey::from(&X25519StaticSecret::from(client_priv)).to_bytes();
    let ak = derive_reality_auth_key(&client_priv, &server_pub, &client_random).unwrap();
    let short_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let now = 1_750_000_000u64;

    let mut hs = vec![0x01, 0x00, 0x00, 0x43, 0x03, 0x03];
    hs.extend_from_slice(&client_random);
    hs.push(32);
    let sid_off = hs.len();
    hs.extend_from_slice(&[0u8; 32]);
    let sid =
        build_reality_session_id_aead(&ak, &client_random, &hs, [1, 8, 24], now as u32, short_id)
            .unwrap();
    hs[sid_off..sid_off + 32].copy_from_slice(&sid);

    let replay = ReplayCache::new();
    let ch = ParsedClientHello {
        raw_records: Vec::new(),
        handshake_msg: hs.clone(),
        client_random,
        session_id: sid.to_vec(),
        session_id_offset_in_hs: sid_off,
        sni: Some("decoy.parsa.test".to_string()),
        x25519_pub: Some(client_pub),
    };
    assert!(verify_reality_client_hello(&ch, &server_priv, &short_id, now, &replay).is_some());
    assert!(verify_reality_client_hello(&ch, &server_priv, &short_id, now, &replay).is_none());

    let mut tampered = ch;
    tampered.session_id[31] ^= 0x01;
    assert!(
        verify_reality_client_hello(&tampered, &server_priv, &short_id, now, &ReplayCache::new())
            .is_none()
    );
}
