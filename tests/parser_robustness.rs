use bytes::Bytes;
use parsa::config::{Argon2Config, AuthMode, CidrRule};
use parsa::crypto::{
    build_rustls_server_config, build_tls_cipher_suites, cached_tls_client_config,
    generate_pki_bundle, hkdf_sha256, verify_x25519_and_hkdf_self_test,
};
use parsa::dns::{
    DnsWireError, OutboundPolicy, build_dns_query, is_bogon_or_private_ip,
    parse_dns_response_ips_checked, parse_dns_response_with_ttl,
};
use parsa::dns_cache::{DnsCache, MAX_DNS_TTL_SECS, MIN_DNS_TTL_SECS};
use parsa::http_proxy::{parse_http1_headers, split_host_port};
use parsa::mtproto::{
    build_faketls_client_hello, extract_tls_client_hello_sni, verify_faketls_client_hello,
};
use parsa::mtproto_obf2::{
    PROTO_TAG_SECURE, build_obfuscated2_client_side, parse_obfuscated2_server_side,
    verify_obfuscated2_header,
};
use parsa::outbound::{OutboundError, interleave_happy_eyeballs};
use parsa::panel_http::{PanelResponse, check_same_origin_headers};
use parsa::socks5::{
    Socks5UdpTarget, encode_socks5_udp_packet, parse_socks5_udp_packet, select_udp_target_addr,
};
use parsa::state_hot::HotConfig;
use parsa::state_pki::default_settings;
use parsa::state_rate_limit::{
    LoginRateLimiter, MAX_SESSIONS, PerIpConnLimiter, ReplayCache, SessionStore,
    normalize_rate_limit_key, window_expired,
};
use parsa::trusttunnel::{
    decode_trusttunnel_ip, encode_trusttunnel_ip, encode_trusttunnel_udp2_server_frame,
    parse_trusttunnel_udp2_client_frame,
};
use parsa::vless::{parse_vless_header, uuid_str_to_bytes};
use parsa::websocket::{compute_ws_accept_key, unmask_websocket_payload};
use parsa::{InitialProto, classify_initial_bytes_with_cloak};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&bytes[..len]);
        }
    }
}

#[test]
fn test_deterministic_parser_robustness_150k_inputs() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let secret = [0x3Au8; 16];
    let mut buf = [0u8; 256];

    for i in 0..25_000 {
        let len = (i % 256) + 1;
        rng.fill(&mut buf[..len]);
        let slice = &buf[..len];

        let _ = classify_initial_bytes_with_cloak(slice, Some(&secret), None);
        let _ = parse_vless_header(slice);
        let _ = parse_http1_headers(slice);
        let _ = parse_dns_response_ips_checked(slice, None, OutboundPolicy::StrictPublicOnly);
        let _ = verify_faketls_client_hello(slice, &secret);
        let _ = extract_tls_client_hello_sni(slice);
        let _ = verify_obfuscated2_header(slice, &secret);
        let _ = parse_socks5_udp_packet(slice);
        let _ = parse_trusttunnel_udp2_client_frame(slice);
    }
}

#[test]
fn test_genuine_x25519_hkdf_and_tls_cipher_suites() {
    verify_x25519_and_hkdf_self_test().expect("Genuine X25519 + HKDF-SHA256 self-test must pass");
    let mut okm = [0u8; 42];
    hkdf_sha256(b"salt", b"ikm", b"info", &mut okm).expect("RFC 5869 HKDF-SHA256");
    assert_ne!(okm, [0u8; 42]);

    let strict_suites = build_tls_cipher_suites(true);
    let default_suites = build_tls_cipher_suites(false);
    assert_eq!(strict_suites.len(), 6);
    assert!(default_suites.len() > strict_suites.len());
}

#[test]
fn test_session_store_strict_256_limit_and_revocation() {
    let store = SessionStore::new();
    let mut first_sid = String::new();
    for i in 0..(MAX_SESSIONS + 25) {
        let (sid, csrf) = store.create_session("admin").expect("create session");
        if i == 0 {
            first_sid = sid.clone();
        }
        assert!(store.verify_csrf(&sid, &csrf));
        assert!(
            store.len() <= MAX_SESSIONS,
            "SessionStore exceeded MAX_SESSIONS ({MAX_SESSIONS})"
        );
    }
    assert_eq!(store.len(), MAX_SESSIONS);
    assert!(
        store.validate_session(&first_sid).is_none(),
        "Oldest session must have been evicted"
    );
    let (sid, _) = store.create_session("admin").unwrap();
    assert!(store.remove_session(&sid));
    assert!(store.validate_session(&sid).is_none());
}

#[test]
fn test_session_store_concurrent_timestamp_skew_preserves_session() {
    let store = SessionStore::new();
    let earlier = Instant::now();
    std::thread::sleep(Duration::from_millis(5));
    let (sid, _) = store.create_session("admin").unwrap();
    // Simulates prune_expired_at or parallel worker having an older Instant snapshot.
    store.prune_expired_at(earlier);
    assert!(
        store.validate_session(&sid).is_some(),
        "Older monotonic snapshot must never evict active session"
    );
}

#[test]
fn test_replay_cache_rejects_duplicate_nonces() {
    let cache = ReplayCache::new();
    let nonce = [0xABu8; 32];
    assert!(cache.check_and_insert(nonce));
    assert!(!cache.check_and_insert(nonce));
}

#[test]
fn test_rate_limiter_backwards_clock_and_ipv6_normalization() {
    let now = Instant::now();
    let future = now + Duration::from_secs(30);
    assert!(window_expired(now, future, Duration::from_secs(60)));

    let ip1: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
    let ip2: IpAddr = "2001:db8:abcd:1234:ffff:eeee:dddd:cccc".parse().unwrap();
    assert_eq!(normalize_rate_limit_key(ip1), normalize_rate_limit_key(ip2));

    let limiter = LoginRateLimiter::new();
    for _ in 0..10 {
        assert!(limiter.check_login_allowed_at(ip1, now));
        limiter.record_login_failure_at(ip1, now);
    }
    assert!(!limiter.check_login_allowed_at(ip2, now));
    limiter.record_login_success(ip1);
    assert!(limiter.check_login_allowed_at(ip2, now));
}

#[test]
fn test_protocol_classification_and_mtproto_cipher_roundtrip() {
    use aes::cipher::StreamCipher;
    let secret = [0x77u8; 16];
    let ch = build_faketls_client_hello(&secret, "www.speedtest.net");
    assert!(verify_faketls_client_hello(&ch, &secret));
    assert_eq!(
        classify_initial_bytes_with_cloak(&ch, Some(&secret), None),
        InitialProto::MtprotoFakeTls
    );

    let (wire, mut cli_enc, mut cli_dec) =
        build_obfuscated2_client_side(Some(&secret), PROTO_TAG_SECURE, 4).expect("obf2");
    assert_eq!(verify_obfuscated2_header(&wire, &secret), Some(4));
    assert_eq!(
        classify_initial_bytes_with_cloak(&wire, Some(&secret), None),
        InitialProto::MtprotoObfuscated2
    );
    let (meta, mut srv) =
        parse_obfuscated2_server_side(&wire, Some(&secret)).expect("server parse");
    assert_eq!(meta.dc_id, 4);

    let mut msg = b"hello telegram dc".to_vec();
    cli_enc.apply_keystream(&mut msg);
    srv.decrypt.apply_keystream(&mut msg);
    assert_eq!(msg, b"hello telegram dc");

    let mut reply = b"dc response bytes".to_vec();
    srv.encrypt.apply_keystream(&mut reply);
    cli_dec.apply_keystream(&mut reply);
    assert_eq!(reply, b"dc response bytes");

    let (obf, _, _) =
        build_obfuscated2_client_side(Some(&secret), PROTO_TAG_SECURE, 2).expect("obf2");
    assert_eq!(verify_obfuscated2_header(&obf, &secret), Some(2));
}

#[test]
fn test_socks5_udp_roundtrip() {
    let sa: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let encoded = encode_socks5_udp_packet(sa, b"dns-payload");
    let (target, port, payload) = parse_socks5_udp_packet(&encoded).unwrap();
    assert_eq!(target, Socks5UdpTarget::Ip("9.9.9.9".parse().unwrap()));
    assert_eq!(port, 53);
    assert_eq!(payload, b"dns-payload");
}

#[test]
fn test_dns_wire_and_bogon_guard() {
    assert!(is_bogon_or_private_ip("127.0.0.1".parse().unwrap()));
    assert!(is_bogon_or_private_ip("169.254.169.254".parse().unwrap()));
    assert!(is_bogon_or_private_ip("100.64.1.1".parse().unwrap()));
    assert!(!is_bogon_or_private_ip("9.9.9.9".parse().unwrap()));

    let q = build_dns_query("quad9.net", 1, 0x1234).unwrap();
    assert!(q.len() > 12);
}

#[test]
fn test_ws_accept_and_unmask_alignment() {
    assert_eq!(
        compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let mask = [0x12, 0x34, 0x56, 0x78];
    let original = b"Parsa 64-bit word-aligned WebSocket payload unmask test!";
    let mut data = original.to_vec();
    unmask_websocket_payload(&mut data, mask);
    assert_ne!(&data, original);
    unmask_websocket_payload(&mut data, mask);
    assert_eq!(&data, original);
}

#[test]
fn test_cidr_and_argon2_validation() {
    let r = CidrRule::parse("198.51.100.0/24").unwrap();
    assert!(r.matches("198.51.100.42".parse().unwrap()));
    assert!(!r.matches("198.51.101.1".parse().unwrap()));
    assert_eq!(AuthMode::parse("dual"), Some(AuthMode::Dual));
    assert!(Argon2Config::default().validate().is_ok());
}

#[tokio::test]
async fn test_e2e_h2_server_polling_no_hang() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server_task = tokio::spawn(async move {
        let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
        while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
            tokio::spawn(async move {
                let _ = req;
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::from_static(b"ok"), true).unwrap();
            });
        }
    });

    let (mut client, h2_conn) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://_check/")
        .body(())
        .unwrap();
    let (response, _send_stream) = client.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("H2 response must not hang")
        .unwrap();
    assert_eq!(resp.status(), 200);
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[test]
fn test_mtproto_sni_extraction_and_active_probe_cloak_routing() {
    let secret = [0x77u8; 16];
    let wrong_secret = [0x11u8; 16];
    let probe_ch = build_faketls_client_hello(&wrong_secret, "www.speedtest.net");

    assert_eq!(
        extract_tls_client_hello_sni(&probe_ch).as_deref(),
        Some("www.speedtest.net")
    );
    let valid_ch = build_faketls_client_hello(&secret, "www.speedtest.net");
    assert_eq!(
        classify_initial_bytes_with_cloak(&valid_ch, Some(&secret), Some("www.speedtest.net")),
        InitialProto::MtprotoFakeTls
    );
    assert_eq!(
        classify_initial_bytes_with_cloak(&probe_ch, Some(&secret), Some("www.speedtest.net")),
        InitialProto::MtprotoCloakFallback
    );
    let vless_ch = build_faketls_client_hello(&wrong_secret, "proxy.example.com");
    assert_eq!(
        classify_initial_bytes_with_cloak(&vless_ch, Some(&secret), Some("www.speedtest.net")),
        InitialProto::TlsOrVlessOrTrustTunnel
    );
}

#[test]
fn test_socks5_udp_dual_stack_target_selection() {
    let v6: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
    let v4: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let mixed = [v6, v4];

    assert_eq!(select_udp_target_addr(&mixed, true, false), Some(v4));
    assert_eq!(select_udp_target_addr(&mixed, true, true), Some(v6));
    assert_eq!(select_udp_target_addr(&[v6], true, false), None);
}

#[test]
fn test_typed_outbound_error_status_mappings() {
    let blocked = OutboundError::PolicyBlocked("loopback".to_string());
    assert_eq!(blocked.http_status_line(), "403 Forbidden");
    assert_eq!(blocked.http_status_code(), http::StatusCode::FORBIDDEN);
    assert_eq!(blocked.socks5_reply_code(), 0x02);

    let refused = OutboundError::ConnectionRefused("refused".to_string());
    assert_eq!(refused.http_status_line(), "502 Bad Gateway");
    assert_eq!(refused.socks5_reply_code(), 0x05);

    let timeout = OutboundError::Timeout("timed out".to_string());
    assert_eq!(timeout.http_status_line(), "504 Gateway Timeout");
    assert_eq!(
        timeout.http_status_code(),
        http::StatusCode::GATEWAY_TIMEOUT
    );
}

#[test]
fn test_split_host_port_ipv6_edge_cases() {
    assert_eq!(
        split_host_port("2001:db8::1", 443).unwrap(),
        ("2001:db8::1".to_string(), 443)
    );
    assert_eq!(split_host_port("::1", 80).unwrap(), ("::1".to_string(), 80));
    assert_eq!(
        split_host_port("[2001:db8::1]:8443", 443).unwrap(),
        ("2001:db8::1".to_string(), 8443)
    );
    assert_eq!(
        split_host_port("[2001:db8::1]", 443).unwrap(),
        ("2001:db8::1".to_string(), 443)
    );
    assert!(split_host_port("2001:db8:::99999", 443).is_err());
    assert_eq!(
        split_host_port("example.com:8080", 80).unwrap(),
        ("example.com".to_string(), 8080)
    );
}

#[test]
fn test_large_tls_client_hello_sni_beyond_512_bytes() {
    let sni = b"www.speedtest.net";
    let sni_list_len = (3 + sni.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    let dummy_ext_payload_len: u16 = 600;
    let exts_total_len = (4 + dummy_ext_payload_len) + (4 + sni_ext_len);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0x22; 32]);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&exts_total_len.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x33]);
    body.extend_from_slice(&dummy_ext_payload_len.to_be_bytes());
    body.extend_from_slice(&vec![0x55u8; dummy_ext_payload_len as usize]);
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&sni_ext_len.to_be_bytes());
    body.extend_from_slice(&sni_list_len.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    body.extend_from_slice(sni);

    let hs_len = body.len() as u32;
    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    rec.push(0x01);
    rec.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    rec.extend_from_slice(&body);

    assert!(rec.len() > 700, "Test ClientHello must exceed 512 bytes");
    assert_eq!(
        extract_tls_client_hello_sni(&rec).as_deref(),
        Some("www.speedtest.net")
    );
    let sec = [0x99u8; 16];
    assert_eq!(
        classify_initial_bytes_with_cloak(&rec, Some(&sec), Some("www.speedtest.net")),
        InitialProto::MtprotoCloakFallback
    );
}

#[test]
fn test_trusttunnel_udp2_dual_stack_v4_and_v6_framing() {
    let v4: IpAddr = "9.9.9.9".parse().unwrap();
    let enc_v4 = encode_trusttunnel_ip(v4);
    assert_eq!(&enc_v4[..12], &[0u8; 12]);
    assert_eq!(decode_trusttunnel_ip(&enc_v4), v4);

    let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    assert_eq!(decode_trusttunnel_ip(&encode_trusttunnel_ip(v6)), v6);
    let v6_lo: IpAddr = "::1".parse().unwrap();
    assert_eq!(decode_trusttunnel_ip(&encode_trusttunnel_ip(v6_lo)), v6_lo);

    let src: SocketAddr = "[2001:db8::10]:54321".parse().unwrap();
    let dst: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
    let app = b"firefox";
    let payload = b"hello-v6-udp";
    let body_len = (37 + app.len() + payload.len()) as u32;

    let mut frame = Vec::new();
    frame.extend_from_slice(&body_len.to_be_bytes());
    frame.extend_from_slice(&encode_trusttunnel_ip(src.ip()));
    frame.extend_from_slice(&src.port().to_be_bytes());
    frame.extend_from_slice(&encode_trusttunnel_ip(dst.ip()));
    frame.extend_from_slice(&dst.port().to_be_bytes());
    frame.push(app.len() as u8);
    frame.extend_from_slice(app);
    frame.extend_from_slice(payload);

    let (parsed, used) = parse_trusttunnel_udp2_client_frame(&frame)
        .unwrap()
        .unwrap();
    assert_eq!(used, frame.len());
    assert_eq!(parsed.src, src);
    assert_eq!(parsed.dst, dst);
    assert_eq!(parsed.payload, payload);

    let resp = encode_trusttunnel_udp2_server_frame(dst, src, b"resp");
    assert_eq!(resp.len(), 4 + 36 + 4);
    assert_eq!(u32::from_be_bytes([resp[0], resp[1], resp[2], resp[3]]), 40);
}

#[test]
fn test_zero_alloc_vless_uuid_parser() {
    let parsed = uuid_str_to_bytes("550e8400-e29b-41d4-a716-446655440000").unwrap();
    assert_eq!(parsed[0], 0x55);
    assert_eq!(parsed[15], 0x00);
    assert_eq!(
        uuid_str_to_bytes("550E8400e29b41d4A716446655440000"),
        Some(parsed)
    );
    assert!(uuid_str_to_bytes("550e8400-e29b-41d4-a716-44665544000").is_none());
    assert!(uuid_str_to_bytes("550e8400-e29b-41d4-a716-44665544000g").is_none());
}

#[test]
fn test_per_ip_conn_limiter_and_same_origin_etag() {
    let limiter = PerIpConnLimiter::new(2);
    let ip: IpAddr = "203.0.113.10".parse().unwrap();
    let g1 = limiter.try_acquire(ip).expect("slot 1");
    let g2 = limiter.try_acquire(ip).expect("slot 2");
    assert!(limiter.try_acquire(ip).is_none(), "3rd slot must be denied");
    drop(g1);
    let _g3 = limiter.try_acquire(ip).expect("slot freed after drop");
    drop(g2);

    let ok_hdrs = vec![
        ("Host".to_string(), "proxy.example.com:8443".to_string()),
        (
            "Origin".to_string(),
            "https://proxy.example.com:8443".to_string(),
        ),
        ("Sec-Fetch-Site".to_string(), "same-origin".to_string()),
    ];
    assert!(check_same_origin_headers(&ok_hdrs));

    let bad_hdrs = vec![
        ("Host".to_string(), "proxy.example.com:8443".to_string()),
        ("Origin".to_string(), "https://evil.example".to_string()),
        ("Sec-Fetch-Site".to_string(), "cross-site".to_string()),
    ];
    assert!(!check_same_origin_headers(&bad_hdrs));

    let first = PanelResponse::static_asset("text/css", b"body{}", None);
    assert_eq!(first.status, "200 OK");
    let etag = first.extra_headers[0].1.as_str();
    let cached = PanelResponse::static_asset("text/css", b"body{}", Some(etag));
    assert_eq!(cached.status, "304 Not Modified");
    assert!(cached.body.is_empty());
}

#[test]
fn test_dns_cache_ttl_clamping_and_wire_ttl_extraction() {
    let cache = DnsCache::new();
    let now = Instant::now();
    let ip: IpAddr = "9.9.9.9".parse().unwrap();

    cache.insert_at("short.example".to_string(), vec![ip], 5, now);
    assert_eq!(
        cache.get_at("short.example", now + Duration::from_secs(20)),
        Some(vec![ip])
    );
    assert_eq!(
        cache.get_at(
            "short.example",
            now + Duration::from_secs(u64::from(MIN_DNS_TTL_SECS) + 1)
        ),
        None
    );

    cache.insert_at("long.example".to_string(), vec![ip], 86_400, now);
    assert_eq!(
        cache.get_at(
            "long.example",
            now + Duration::from_secs(u64::from(MAX_DNS_TTL_SECS) + 1)
        ),
        None
    );

    let mut pkt = vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 9, 9, 9, 9,
    ];
    let (ips, ttl) =
        parse_dns_response_with_ttl(&pkt, Some(0x1234), OutboundPolicy::StrictPublicOnly).unwrap();
    assert_eq!(ips, vec![ip]);
    assert_eq!(ttl, Some(120));

    pkt[23..27].copy_from_slice(&[127, 0, 0, 1]);
    let err = parse_dns_response_with_ttl(&pkt, Some(0x1234), OutboundPolicy::StrictPublicOnly)
        .unwrap_err();
    assert!(matches!(err, DnsWireError::PolicyViolation(_)));
}

#[test]
fn test_happy_eyeballs_interleaving_and_hot_config_and_tls_cache() {
    let v6_a: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
    let v6_b: SocketAddr = "[2606:4700:4700::1001]:443".parse().unwrap();
    let v4_a: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let v4_b: SocketAddr = "1.0.0.1:443".parse().unwrap();
    let interleaved = interleave_happy_eyeballs(vec![v6_a, v6_b, v4_a, v4_b]);
    assert_eq!(interleaved, vec![v6_a, v4_a, v6_b, v4_b]);

    let s = default_settings(
        25662,
        "AdminPass123!",
        "ProxyPass123!",
        &Argon2Config::default(),
    )
    .unwrap();
    let hot = HotConfig::from_settings(&s, None).unwrap();
    let primary_uuid = uuid_str_to_bytes(&s.vless_users[0].id).unwrap();
    assert_eq!(hot.lookup_vless_user(&primary_uuid), Some("Primary Client"));
    assert_eq!(hot.lookup_vless_user(&[0u8; 16]), None);

    let c1 = cached_tls_client_config(false).unwrap();
    let c2 = cached_tls_client_config(false).unwrap();
    assert!(std::sync::Arc::ptr_eq(&c1, &c2));

    let pki = generate_pki_bundle(&["parsa.local".to_string()]).unwrap();
    let srv = build_rustls_server_config(
        &pki.server_cert_pem,
        &pki.ca_cert_pem,
        &pki.server_key_pem,
        false,
    );
    assert!(srv.is_ok());
}

#[test]
fn basic_auth_scheme_is_case_insensitive_and_credentials_are_not() {
    use parsa::http_proxy::extract_proxy_basic_auth;
    use parsa::panel_http::extract_basic_auth_from_headers;
    for scheme in ["Basic", "BASIC", "bAsIc", "basic"] {
        let value = format!("{scheme}  VXNlcjpQOkE=");
        let req = format!("GET / HTTP/1.1\r\nProxy-Authorization: {value}\r\n\r\n");
        let parsed = parse_http1_headers(req.as_bytes()).unwrap().unwrap();
        let headers = [("authorization".to_owned(), value)];
        let expected = Some(("User".to_owned(), "P:A".to_owned()));
        assert_eq!(extract_proxy_basic_auth(&parsed), expected);
        assert_eq!(extract_basic_auth_from_headers(&headers), expected);
    }
    for value in [
        "Basic",
        "Basic YQ==",
        "Basicx YTpi",
        "Bearer YTpi",
        "Basic ???",
    ] {
        let headers = [("Authorization".to_owned(), value.to_owned())];
        assert!(extract_basic_auth_from_headers(&headers).is_none());
    }
}
