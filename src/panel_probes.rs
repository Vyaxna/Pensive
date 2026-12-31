use crate::craftls;
use crate::crypto::{build_tls_crypto_provider, parse_first_pem_section};
use crate::dns::{QUAD9_DOT_ADDR, resolve_quad9_dot};
use crate::mtproto::build_faketls_client_hello;
use crate::mtproto_obf2::{
    PROTO_TAG_SECURE, build_obfuscated2_client_side, verify_obfuscated2_header,
};
use crate::outbound_hops::probe_upstream_hop;
use crate::state::AppState;
use crate::state_hot::MtprotoSecretMode;
use crate::tls_io::CraftTlsConnector;
use base64::Engine;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use std::io::BufReader;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub async fn handle_check_proxy(body: &Value, state: &Arc<AppState>) -> (&'static str, String) {
    let target_id = body
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| state.settings.read().outbound_proxy_id.clone());

    if target_id.is_empty() {
        handle_direct_live_probe().await
    } else {
        handle_upstream_hop_probe(&target_id, state).await
    }
}

pub async fn handle_direct_live_probe() -> (&'static str, String) {
    let start = Instant::now();
    let res =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(QUAD9_DOT_ADDR)).await;
    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(_)) => (
            "200 OK",
            json!({
                "ok": true,
                "mode": "direct",
                "scope": "server_tcp",
                "end_to_end_verified": false,
                "status": "healthy",
                "latency_ms": latency_ms,
                "detail": format!(
                    "Direct outbound TCP reachability verified ({QUAD9_DOT_ADDR})"
                )
            })
            .to_string(),
        ),
        Ok(Err(_)) => (
            "502 Bad Gateway",
            json!({
                "ok": false,
                "mode": "direct",
                "scope": "server_tcp",
                "end_to_end_verified": false,
                "status": "unhealthy",
                "latency_ms": latency_ms,
                "detail": "Direct outbound probe failed"
            })
            .to_string(),
        ),
        Err(_) => (
            "504 Gateway Timeout",
            json!({
                "ok": false,
                "mode": "direct",
                "scope": "server_tcp",
                "end_to_end_verified": false,
                "status": "unhealthy",
                "latency_ms": latency_ms,
                "detail": "Direct outbound probe timed out"
            })
            .to_string(),
        ),
    }
}

pub async fn handle_upstream_hop_probe(
    target_id: &str,
    state: &Arc<AppState>,
) -> (&'static str, String) {
    let hop_opt = state.settings.read().proxies.get(target_id).cloned();
    let Some(hop) = hop_opt else {
        return (
            "404 Not Found",
            json!({"ok": false, "error": "Upstream proxy ID not found"}).to_string(),
        );
    };

    let probe = probe_upstream_hop(
        &hop,
        state.server_outbound_policy(),
        state.tls_strict_256bit,
    )
    .await;
    let status_str = if probe.ok { "healthy" } else { "unhealthy" };

    let id = target_id.to_owned();
    let latency = probe.ok.then_some(probe.latency_ms);
    let detail = if probe.ok {
        "Upstream probe completed"
    } else {
        "Upstream probe failed"
    };
    let error = (!probe.ok).then(|| detail.to_owned());
    let saved = state
        .run_storage(move |state| {
            state.commit_settings_update(|s| {
                let entry = s.proxies.get_mut(&id).ok_or("Proxy no longer exists")?;
                entry.status = status_str.to_string();
                entry.latency_ms = latency;
                entry.last_error = error;
                Ok(())
            })
        })
        .await;
    if !matches!(saved, Ok(Ok(()))) {
        tracing::warn!("Upstream status could not be saved");
    }

    let http_status = if probe.ok {
        "200 OK"
    } else {
        "502 Bad Gateway"
    };
    (
        http_status,
        json!({
            "ok": probe.ok,
            "scope": "server_upstream",
            "end_to_end_verified": false,
            "id": target_id,
            "status": status_str,
            "latency_ms": if probe.ok { Value::from(probe.latency_ms) } else { Value::Null },
            "detail": detail,
            "status_saved": matches!(saved,Ok(Ok(())))
        })
        .to_string(),
    )
}

pub async fn handle_dot_live_probe(state: &AppState) -> (&'static str, String) {
    let start = Instant::now();
    let res = resolve_quad9_dot("quad9.net", state.tls_strict_256bit).await;
    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(ips) => (
            "200 OK",
            json!({
                "ok": true,
                "latency_ms": latency_ms,
                "scope": "server_dns",
                "end_to_end_verified": false,
                "resolved_count": ips.len(),
                "detail": format!("Quad9 DoT verified ({} addresses resolved)", ips.len())
            })
            .to_string(),
        ),
        Err(_) => (
            "502 Bad Gateway",
            json!({
                "ok": false,
                "latency_ms": latency_ms,
                "scope": "server_dns",
                "end_to_end_verified": false,
                "detail": "Probe failed"
            })
            .to_string(),
        ),
    }
}

fn build_loopback_tls_client_config(
    state: &AppState,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<craftls::ClientConfig>, String> {
    let ca_pem = state.pki.read().ca_cert_pem.clone();
    let mut reader = BufReader::new(ca_pem.as_bytes());
    let ca_der = parse_first_pem_section(&mut reader, "CERTIFICATE")
        .ok_or_else(|| "Unable to parse Parsa Root CA PEM".to_string())?;
    let mut roots = craftls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der))
        .map_err(|e| format!("Failed adding Root CA to probe trust store: {e}"))?;
    let provider = build_tls_crypto_provider(state.tls_strict_256bit);
    let mut fp_builder = craftls::craft::CHROME_112.builder().do_not_override_alpn();
    if state.tls_strict_256bit {
        fp_builder = fp_builder.dangerous_disable_override_suite();
    }
    let mut cfg = craftls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Probe TLS config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .with_fingerprint(fp_builder);
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

async fn loopback_http2(
    state: &AppState,
    port: u16,
) -> Result<(h2::client::SendRequest<bytes::Bytes>, crate::OwnedTask), String> {
    let tls_cfg = build_loopback_tls_client_config(state, vec![b"h2".to_vec()])?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "Loopback TCP connect timed out".to_string())?
    .map_err(|e| format!("Loopback TCP connect failed: {e}"))?;
    let sni = ServerName::try_from("localhost".to_string())
        .map_err(|_| "Invalid probe SNI".to_string())?;
    let tls = tokio::time::timeout(
        Duration::from_secs(4),
        CraftTlsConnector::from(tls_cfg).connect(sni, tcp),
    )
    .await
    .map_err(|_| "TLS handshake timed out".to_string())?
    .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let (client, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| format!("H2 client handshake failed: {e}"))?;
    let conn_task = crate::OwnedTask::spawn(async move {
        let _ = conn.await;
    });

    Ok((client, conn_task))
}

pub async fn handle_trusttunnel_live_probe(state: &AppState) -> (&'static str, String) {
    if !state.settings.read().trusttunnel_enabled {
        return (
            "503 Service Unavailable",
            json!({"ok": false, "detail": "TrustTunnel service is disabled"}).to_string(),
        );
    }
    let start = Instant::now();
    let port = state.listen_port();
    let res: Result<String, String> = async {
        let (mut client, conn_task) = loopback_http2(state, port).await?;
        let (user, pass) = {
            let s = state.settings.read();
            (
                s.proxy_username.clone(),
                state.proxy_client_secret.read().to_string(),
            )
        };
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://_check/")
            .header("proxy-authorization", format!("Basic {b64}"))
            .body(())
            .map_err(|e| e.to_string())?;
        let (resp_fut, _send) = client
            .send_request(req, true)
            .map_err(|e| format!("H2 CONNECT _check send failed: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(4), resp_fut)
            .await
            .map_err(|_| "H2 CONNECT _check response timed out".to_string())?
            .map_err(|e| format!("H2 CONNECT _check failed: {e}"))?;
        conn_task.abort();
        let _ = conn_task.await;
        if resp.status() == http::StatusCode::OK {
            Ok("TrustTunnel TLS + HTTP/2 CONNECT _check returned 200 OK".to_string())
        } else {
            Err(format!(
                "TrustTunnel CONNECT _check returned HTTP {}",
                resp.status().as_u16()
            ))
        }
    }
    .await;

    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(detail) => (
            "200 OK",
            json!({
                "ok": true,
                "latency_ms": latency_ms,
                "detail": detail,
                "scope": "local_listener",
                "end_to_end_verified": false
            })
            .to_string(),
        ),
        Err(_) => (
            "502 Bad Gateway",
            json!({
                "ok": false,
                "latency_ms": latency_ms,
                "detail": "Probe failed",
                "scope": "local_listener",
                "end_to_end_verified": false
            })
            .to_string(),
        ),
    }
}

pub async fn handle_vless_live_probe(state: &AppState) -> (&'static str, String) {
    if !state.settings.read().vless_enabled {
        return (
            "503 Service Unavailable",
            json!({"ok": false, "detail": "VLESS service is disabled"}).to_string(),
        );
    }
    let start = Instant::now();
    let port = state.listen_port();
    let xhttp_path = "/xhttp-parsa".to_string();

    let res: Result<String, String> = async {
        let (mut client, conn_task) = loopback_http2(state, port).await?;
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://localhost{xhttp_path}"))
            .body(())
            .map_err(|e| e.to_string())?;
        let (resp_fut, mut send_body) = client
            .send_request(req, false)
            .map_err(|e| format!("H2 POST XHTTP failed: {e}"))?;

        let mut fake_vless = vec![0x00u8; 1 + 16 + 1 + 1 + 2 + 1 + 4];
        fake_vless[18] = 0x01;
        fake_vless[19..21].copy_from_slice(&443u16.to_be_bytes());
        fake_vless[21] = 0x01;
        fake_vless[22..26].copy_from_slice(&[9, 9, 9, 9]);
        send_body
            .send_data(bytes::Bytes::from(fake_vless), true)
            .map_err(|e| format!("XHTTP probe body send failed: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(4), resp_fut)
            .await
            .map_err(|_| "VLESS XHTTP probe timed out".to_string())?
            .map_err(|e| format!("VLESS XHTTP probe error: {e}"))?;
        conn_task.abort();
        let _ = conn_task.await;

        if resp.status() == http::StatusCode::FORBIDDEN {
            Ok(
                "VLESS TLS + H2 XHTTP listener verified (unauthorized UUID rejected with 403)"
                    .to_string(),
            )
        } else {
            Err(format!(
                "Unexpected VLESS XHTTP probe status: {}",
                resp.status().as_u16()
            ))
        }
    }
    .await;

    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(detail) => (
            "200 OK",
            json!({
                "ok": true,
                "latency_ms": latency_ms,
                "detail": detail,
                "scope": "local_listener",
                "end_to_end_verified": false
            })
            .to_string(),
        ),
        Err(_) => (
            "502 Bad Gateway",
            json!({
                "ok": false,
                "latency_ms": latency_ms,
                "detail": "Probe failed",
                "scope": "local_listener",
                "end_to_end_verified": false
            })
            .to_string(),
        ),
    }
}

pub async fn handle_mtproto_live_probe(state: &AppState) -> (&'static str, String) {
    let hot = state.hot_config();
    if !hot.mtproto_enabled {
        return (
            "503 Service Unavailable",
            json!({"ok": false, "detail": "MTProto service is disabled"}).to_string(),
        );
    }
    let start = Instant::now();
    let port = state.listen_port();
    let secret = hot.mtproto_secret;
    let cloak = state.settings.read().mtproto_cloak_domain.clone();

    let res: Result<String, String> = async {
        let mut tcp = tokio::time::timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map_err(|_| "Loopback TCP connect timed out".to_string())?
        .map_err(|e| format!("Loopback TCP connect failed: {e}"))?;

        if hot.mtproto_secret_mode == MtprotoSecretMode::Obfuscated2 {
            let (wire, _, _) = build_obfuscated2_client_side(Some(&secret), PROTO_TAG_SECURE, 2)?;
            if verify_obfuscated2_header(&wire, &secret) != Some(2) {
                return Err("Obfuscated2 header verification failed".to_string());
            }
            tcp.write_all(&wire)
                .await
                .map_err(|e| format!("Obfuscated2 header write failed: {e}"))?;
            Ok("MTProto Obfuscated2 (dd) listener reachable and header verified".to_string())
        } else {
            let ch = build_faketls_client_hello(&secret, &cloak);
            tcp.write_all(&ch)
                .await
                .map_err(|e| format!("Fake-TLS ClientHello write failed: {e}"))?;

            let mut sh_hdr = [0u8; 5];
            tokio::time::timeout(Duration::from_secs(4), tcp.read_exact(&mut sh_hdr))
                .await
                .map_err(|_| "MTProto Fake-TLS ServerHello timed out".to_string())?
                .map_err(|e| format!("MTProto Fake-TLS ServerHello read failed: {e}"))?;
            if sh_hdr[0] == 0x16 && sh_hdr[1] == 0x03 && sh_hdr[2] == 0x03 {
                Ok("MTProto Fake-TLS ClientHello accepted and ServerHello returned".to_string())
            } else {
                Err("Unexpected non-FakeTLS response from listener".to_string())
            }
        }
    }
    .await;

    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(detail) => (
            "200 OK",
            json!({
                "ok": true,
                "latency_ms": latency_ms,
                "detail": detail,
                "scope": "local_listener",
                "end_to_end_verified": false
            })
            .to_string(),
        ),
        Err(_) => (
            "502 Bad Gateway",
            json!({
                "ok": false,
                "latency_ms": latency_ms,
                "detail": "Probe failed",
                "scope": "local_listener",
                "end_to_end_verified": false
            })
            .to_string(),
        ),
    }
}
