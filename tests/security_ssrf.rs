use parsa::dns::{
    OutboundPolicy, is_bogon_or_private_ip, is_forbidden_hostname_for_policy,
    is_ip_allowed_by_policy, parse_dns_response_ips_checked, sanitize_and_validate_host,
    validate_resolved_addrs,
};
use parsa::http_proxy::{collect_connection_nominated_headers, parse_http1_headers};
use std::net::{IpAddr, SocketAddr};

fn host_blocked_strict(host: &str, port: u16) -> bool {
    let Ok(cleaned) = sanitize_and_validate_host(host, port) else {
        return true;
    };
    if is_forbidden_hostname_for_policy(&cleaned, OutboundPolicy::StrictPublicOnly) {
        return true;
    }
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return !is_ip_allowed_by_policy(ip, OutboundPolicy::StrictPublicOnly);
    }
    false
}

#[test]
fn test_ssrf_ipv4_and_ipv6_edge_cases() {
    let blocked = [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b::10.0.0.1",
        "2002:7f00:0001::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str
            .parse()
            .unwrap_or_else(|_| panic!("bad IP: {ip_str}"));
        assert!(
            is_bogon_or_private_ip(ip),
            "Expected {ip_str} to be blocked as bogon/private"
        );
    }

    let allowed = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"];
    for ip_str in allowed {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            !is_bogon_or_private_ip(ip),
            "Expected legitimate public IP {ip_str} to be allowed"
        );
    }
}

#[test]
fn test_ssrf_malicious_hostnames_and_obfuscated_ips() {
    let malicious = [
        ("localhost", 80),
        ("localhost.", 80),
        ("sub.localhost", 443),
        ("metadata.google.internal", 80),
        ("service.local", 8080),
        ("2130706433", 80),
        ("0x7f000001", 80),
        ("0177.0.0.1", 80),
        ("127.1", 80),
        ("evil.com\r\nX-Inj: 1", 80),
        ("user@127.0.0.1", 80),
        ("example.com", 0),
    ];
    for (host, port) in malicious {
        assert!(
            host_blocked_strict(host, port),
            "Expected malicious host {host}:{port} to be rejected"
        );
    }
    assert!(sanitize_and_validate_host("example.com", 443).is_ok());
}

#[test]
fn test_mixed_dns_response_rejected_entirely() {
    let mixed: Vec<SocketAddr> = vec![
        "93.184.216.34:443".parse().unwrap(),
        "127.0.0.1:443".parse().unwrap(),
    ];
    assert!(
        validate_resolved_addrs(mixed, OutboundPolicy::StrictPublicOnly).is_err(),
        "Mixed public + loopback DNS response must be rejected completely"
    );

    let public_only: Vec<SocketAddr> = vec![
        "93.184.216.34:443".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
    ];
    assert!(validate_resolved_addrs(public_only, OutboundPolicy::StrictPublicOnly).is_ok());
}

#[test]
fn test_dns_wire_mixed_response_and_txid_validation() {
    let mut pkt = vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 127, 0, 0, 1,
    ];
    assert!(
        parse_dns_response_ips_checked(&pkt, Some(0x1234), OutboundPolicy::StrictPublicOnly)
            .is_err()
    );
    pkt[23..27].copy_from_slice(&[9, 9, 9, 9]);
    assert!(
        parse_dns_response_ips_checked(&pkt, Some(0x9999), OutboundPolicy::StrictPublicOnly)
            .is_err()
    );
    let ips = parse_dns_response_ips_checked(&pkt, Some(0x1234), OutboundPolicy::StrictPublicOnly)
        .unwrap();
    assert_eq!(ips, vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);
}

#[test]
fn test_http_request_smuggling_and_hop_by_hop_headers() {
    let cl_te = b"POST / HTTP/1.1\r\nHost: a.com\r\n\
        Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(parse_http1_headers(cl_te).is_err());

    let dup_cl = b"POST / HTTP/1.1\r\nHost: a.com\r\n\
        Content-Length: 4\r\nContent-Length: 8\r\n\r\n";
    assert!(parse_http1_headers(dup_cl).is_err());

    let bare_lf = b"GET / HTTP/1.1\r\nHost: a.com\nX-Injected: 1\r\n\r\n";
    assert!(parse_http1_headers(bare_lf).is_err());

    let space_colon = b"GET / HTTP/1.1\r\nHost : a.com\r\n\r\n";
    assert!(parse_http1_headers(space_colon).is_err());

    let connect_body =
        b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 10\r\n\r\n";
    assert!(parse_http1_headers(connect_body).is_err());

    let valid = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\
        Connection: keep-alive, X-Custom-Hop\r\nX-Custom-Hop: secret\r\n\r\n";
    let parsed = parse_http1_headers(valid).unwrap().unwrap();
    let nominated = collect_connection_nominated_headers(&parsed);
    assert!(nominated.contains("x-custom-hop"));
}
