use crate::config::{AuthMode, CidrRule};
use crate::crypto::random_hex;
use crate::dns::sanitize_and_validate_host;
use crate::outbound_hops::UpstreamHopConfig;
use crate::panel_api_proto::{
    handle_mtproto_config, handle_mtproto_regenerate, handle_service_toggle,
    handle_subscription_rotate, handle_trusttunnel_config, handle_vless_config, handle_vless_users,
};
use crate::panel_commit::{commit_panel_change, storage_error, worker_error};
use crate::panel_probes::{
    handle_check_proxy, handle_dot_live_probe, handle_mtproto_live_probe,
    handle_trusttunnel_live_probe, handle_vless_live_probe,
};
use crate::state::{
    AppState, AuthError, AuthorizedIpEntry, MAX_AUTHORIZED_IPS, SettingsUpdateError,
};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Arc;

pub const MAX_UPSTREAM_PROXIES: usize = 64;

pub async fn dispatch_api_post_or_delete(
    method: &str,
    path: &str,
    body: &[u8],
    peer_ip: IpAddr,
    state: &Arc<AppState>,
) -> (&'static str, String) {
    let json_body: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    "400 Bad Request",
                    json!({"error": "Invalid JSON request body"}).to_string(),
                );
            }
        }
    };

    if !json_body.is_object() {
        return (
            "400 Bad Request",
            json!({"error":"Expected a JSON object"}).to_string(),
        );
    }

    if method.eq_ignore_ascii_case("POST") {
        match path {
            "/api/change-password" => {
                return handle_change_admin_password(&json_body, peer_ip, state).await;
            }
            "/api/proxy-credentials" => {
                return handle_change_proxy_credentials(&json_body, state).await;
            }
            "/api/proxies/check" => return handle_check_proxy(&json_body, state).await,
            "/api/dns/test" => return handle_dot_live_probe(state).await,
            "/api/mtproto/test" => return handle_mtproto_live_probe(state).await,
            "/api/trusttunnel/test" => return handle_trusttunnel_live_probe(state).await,
            "/api/vless/test" => return handle_vless_live_probe(state).await,
            _ => {}
        }
    }
    let method = method.to_owned();
    let path = path.to_owned();
    state
        .run_storage(move |state| dispatch_write(&method, &path, json_body, state))
        .await
        .unwrap_or_else(worker_error)
}

fn dispatch_write(
    method: &str,
    path: &str,
    json_body: Value,
    state: &AppState,
) -> (&'static str, String) {
    if method.eq_ignore_ascii_case("DELETE") {
        if let Some(ip_raw) = path.strip_prefix("/api/ips/") {
            return handle_remove_ip(ip_raw, state);
        }
        if let Some(id) = path.strip_prefix("/api/proxies/") {
            return commit_panel_change(
                state,
                |s| {
                    if s.outbound_proxy_id == id && s.outbound_fallback_mode != "fallback_direct" {
                        return Err("Deactivate the selected upstream before deleting it");
                    }
                    s.proxies.remove(id);
                    if s.outbound_proxy_id == id {
                        s.outbound_proxy_id.clear();
                    }
                    Ok(())
                },
                || json!({"ok":true}).to_string(),
            );
        }
        return (
            "404 Not Found",
            json!({"error": "DELETE endpoint not found"}).to_string(),
        );
    }

    if !method.eq_ignore_ascii_case("POST") {
        return (
            "405 Method Not Allowed",
            json!({"error":"Unsupported method"}).to_string(),
        );
    }
    match path {
        "/api/ips" => handle_add_ip(&json_body, state),
        "/api/ips/remove" => {
            let ip = json_body.get("ip").and_then(Value::as_str).unwrap_or("");
            handle_remove_ip(ip, state)
        }
        "/api/traffic/reset" => match state.reset_traffic() {
            Ok(()) => ("200 OK", json!({"ok":true}).to_string()),
            Err(error) => storage_error(error),
        },
        "/api/settings" => handle_save_settings(&json_body, state),
        "/api/pki/regenerate" => handle_pki_regenerate(state),
        "/api/proxies" => handle_add_proxy(&json_body, state),
        "/api/http_proxy/service" => handle_service_toggle("http_proxy", &json_body, state),
        "/api/socks/service" => handle_service_toggle("socks", &json_body, state),
        "/api/mtproto/config" => handle_mtproto_config(&json_body, state),
        "/api/mtproto/regenerate" => handle_mtproto_regenerate(&json_body, state),
        "/api/mtproto/service" => handle_service_toggle("mtproto", &json_body, state),
        "/api/trusttunnel/config" => handle_trusttunnel_config(&json_body, state),
        "/api/trusttunnel/service" => handle_service_toggle("trusttunnel", &json_body, state),
        "/api/vless/config" => handle_vless_config(&json_body, state),
        "/api/vless/users" => handle_vless_users(&json_body, state),
        "/api/vless/service" => handle_service_toggle("vless", &json_body, state),
        "/api/subscription/rotate" => handle_subscription_rotate(state),
        _ => (
            "404 Not Found",
            json!({"error": "Endpoint not found"}).to_string(),
        ),
    }
}

fn handle_add_ip(body: &Value, state: &AppState) -> (&'static str, String) {
    let raw_ip = body.get("ip").and_then(Value::as_str).unwrap_or("").trim();
    let label = body
        .get("label")
        .and_then(Value::as_str)
        .unwrap_or("Authorized")
        .trim();
    let rule = match CidrRule::parse(raw_ip) {
        Ok(r) => r,
        Err(e) => return ("400 Bad Request", json!({"error": e}).to_string()),
    };
    let canonical = rule.canonical_string();
    commit_panel_change(
        state,
        |s| {
            if let Some(existing) = s
                .authorized_ips
                .iter_mut()
                .find(|x| x.rule.canonical_string() == canonical)
            {
                existing.label = label.to_string();
            } else {
                if s.authorized_ips.len() >= MAX_AUTHORIZED_IPS {
                    return Err("Maximum allowlist capacity reached");
                }
                s.authorized_ips.push(AuthorizedIpEntry {
                    rule,
                    label: label.to_string(),
                    initial_used_bytes: 0,
                });
            }
            Ok(())
        },
        || {
            json!({
                "ok": true,
                "entry": { "ip": canonical, "label": label },
                "authorized_ips": authorized_ips_list_json(state)
            })
            .to_string()
        },
    )
}

fn handle_remove_ip(raw_ip: &str, state: &AppState) -> (&'static str, String) {
    let decoded = raw_ip.replace("%2F", "/").replace("%2f", "/");
    let target = CidrRule::parse(&decoded)
        .map(|r| r.canonical_string())
        .unwrap_or_else(|_| decoded.trim().to_string());
    commit_panel_change(
        state,
        |s| {
            s.authorized_ips.retain(|x| {
                x.rule.canonical_string() != target && x.rule.canonical_string() != raw_ip
            });
            Ok(())
        },
        || {
            json!({
                "ok": true,
                "authorized_ips": authorized_ips_list_json(state)
            })
            .to_string()
        },
    )
}

fn authorized_ips_list_json(state: &AppState) -> Vec<Value> {
    state
        .settings
        .read()
        .authorized_ips
        .iter()
        .map(|e| {
            let canonical = e.rule.canonical_string();
            json!({
                "ip": canonical,
                "label": e.label,
                "used_bytes": state.used_bytes_for_rule(&canonical)
            })
        })
        .collect()
}

fn handle_save_settings(body: &Value, state: &AppState) -> (&'static str, String) {
    let bad_request =
        |message: &'static str| ("400 Bad Request", json!({"error": message}).to_string());
    let Some(fields) = body.as_object() else {
        return bad_request("Expected a settings object");
    };
    if fields.is_empty()
        || (fields.contains_key("host") && fields.contains_key("tcp_public_host"))
        || (fields.contains_key("confirm_open_access") && !fields.contains_key("auth_mode"))
    {
        return bad_request("Missing or conflicting settings");
    }
    for (field, value) in fields {
        let valid_type = match field.as_str() {
            "host"
            | "tcp_public_host"
            | "auth_mode"
            | "outbound_proxy_id"
            | "outbound_fallback_mode" => value.is_string(),
            "confirm_open_access" => value.is_boolean(),
            _ => return bad_request("This server does not support one or more requested settings"),
        };
        if !valid_type {
            return bad_request("Invalid settings value type");
        }
    }

    let auth_mode = if let Some(raw) = body.get("auth_mode").and_then(Value::as_str) {
        let Some(mode) = AuthMode::parse(raw) else {
            return bad_request("Invalid auth_mode");
        };
        if mode == AuthMode::None {
            let confirmed = body
                .get("confirm_open_access")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !state.allow_open_access || !confirmed {
                let msg = "Open access ('none') requires \
                    PARSA_ALLOW_OPEN_ACCESS=true and explicit confirmation.";
                return ("403 Forbidden", json!({"error": msg}).to_string());
            }
        }
        Some(mode)
    } else {
        None
    };

    let result = state.commit_settings_update(|s| {
        if let Some(mode) = auth_mode {
            s.auth_mode = mode;
        }
        if let Some(h) = body
            .get("host")
            .or_else(|| body.get("tcp_public_host"))
            .and_then(Value::as_str)
        {
            let trimmed = h.trim();
            if !trimmed.is_empty() && sanitize_and_validate_host(trimmed, s.port).is_err() {
                return Err("Invalid public host format");
            }
            s.host = trimmed.to_owned();
        }
        if let Some(ch) = body.get("outbound_proxy_id").and_then(Value::as_str) {
            let trimmed = ch.trim();
            if !trimmed.is_empty() && !s.proxies.contains_key(trimmed) {
                return Err("Selected outbound_proxy_id does not exist");
            }
            s.outbound_proxy_id = trimmed.to_owned();
        }
        if let Some(fb) = body.get("outbound_fallback_mode").and_then(Value::as_str) {
            match fb.trim() {
                "strict" | "fallback_direct" => s.outbound_fallback_mode = fb.trim().to_owned(),
                _ => return Err("Invalid outbound_fallback_mode"),
            }
        }
        Ok(())
    });
    match result {
        Err(SettingsUpdateError::Invalid(message)) => return bad_request(message),
        Err(SettingsUpdateError::Storage(error)) => return storage_error(error),
        Ok(()) => {}
    }
    if state.ensure_pki_current().is_err() {
        tracing::warn!("Failed to refresh TLS SANs after settings update");
    }
    ("200 OK", json!({"ok": true}).to_string())
}

fn validate_change(name: &str, password: &str) -> Result<(), (&'static str, String)> {
    let checked = crate::config::validate_new_password(password).and_then(|_| {
        if name.is_empty() {
            Ok(())
        } else {
            crate::config::validate_account_name(name)
        }
    });
    checked.map_err(|reason| ("400 Bad Request", json!({"error":reason}).to_string()))
}
fn credential_error(_message: String) -> (&'static str, String) {
    tracing::error!("Credential update did not complete");
    (
        "500 Internal Server Error",
        json!({"error":"Credential update failed. Check server storage and try again."})
            .to_string(),
    )
}

fn startup_credential_conflict() -> (&'static str, String) {
    ("409 Conflict", json!({"error": "This credential is set at startup. Update it in the startup configuration."}).to_string())
}

async fn handle_change_admin_password(
    body: &Value,
    peer_ip: IpAddr,
    state: &Arc<AppState>,
) -> (&'static str, String) {
    let cur = body
        .get("current_password")
        .and_then(Value::as_str)
        .unwrap_or("");
    let new_pw = body
        .get("new_password")
        .and_then(Value::as_str)
        .unwrap_or("");
    let new_user = body
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if let Err(e) = validate_change(new_user, new_pw) {
        return e;
    }
    let cur_user = state.admin_username();
    if state.admin_password_pinned
        || (state.admin_username_pinned && !new_user.is_empty() && new_user != cur_user)
    {
        return startup_credential_conflict();
    }
    let current_hash = match state.check_admin_password(peer_ip, &cur_user, cur).await {
        Ok(Some(verified)) => verified,
        Ok(None) => {
            return (
                "403 Forbidden",
                json!({"error": "Current administrator password is incorrect"}).to_string(),
            );
        }
        Err(AuthError::RateLimited(m)) => {
            return ("429 Too Many Requests", json!({"error": m}).to_string());
        }
        Err(AuthError::Overloaded(m)) => {
            return ("503 Service Unavailable", json!({"error": m}).to_string());
        }
        Err(AuthError::Internal(_)) => {
            return (
                "500 Internal Server Error",
                json!({"error": "Authentication unavailable"}).to_string(),
            );
        }
    };

    let hashed = match state.hash_replacement(new_pw).await {
        Ok(v) => v,
        Err(e) => return worker_error(e),
    };
    let current = zeroize::Zeroizing::new(cur.to_owned());
    let name = new_user.to_owned();
    match state
        .run_storage(move |state| {
            state.commit_admin_password(&current_hash, &name, hashed)?;
            state.retire_initial_password(&cur_user, &current);
            Ok(())
        })
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return credential_error(e),
        Err(message) => return worker_error(message),
    }
    (
        "200 OK",
        json!({"ok":true,"detail":"Admin credentials updated. Sign in again."}).to_string(),
    )
}

async fn handle_change_proxy_credentials(
    body: &Value,
    state: &Arc<AppState>,
) -> (&'static str, String) {
    let new_user = body
        .get("proxy_username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let new_pw = body
        .get("proxy_password")
        .and_then(Value::as_str)
        .unwrap_or("");
    if let Err(e) = validate_change(new_user, new_pw) {
        return e;
    }
    if state.proxy_password_pinned
        || (state.proxy_username_pinned
            && !new_user.is_empty()
            && new_user != state.settings.read().proxy_username)
    {
        return startup_credential_conflict();
    }
    let hashed = match state.hash_replacement(new_pw).await {
        Ok(v) => v,
        Err(e) => return worker_error(e),
    };
    let password = zeroize::Zeroizing::new(new_pw.to_owned());
    let name = new_user.to_owned();
    match state
        .run_storage(move |state| state.commit_proxy_password(&name, &password, hashed))
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return credential_error(e),
        Err(message) => return worker_error(message),
    }
    (
        "200 OK",
        json!({"ok":true,"detail":"Proxy client credentials updated"}).to_string(),
    )
}

fn handle_pki_regenerate(state: &AppState) -> (&'static str, String) {
    if let Err(error) = state.renew_pki(true) {
        return storage_error(error);
    }
    let bundle = state.pki.read();
    let sha = &bundle.server_cert_sha256;
    let exp = &bundle.expires_at_iso;
    (
        "200 OK",
        json!({
            "ok": true,
            "tls_cert_sha256": sha,
            "tls_cert_expires_at": exp
        })
        .to_string(),
    )
}

fn handle_add_proxy(body: &Value, state: &AppState) -> (&'static str, String) {
    let host = body
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let port_u64 = body.get("port").and_then(Value::as_u64).unwrap_or(0);
    if host.is_empty() || port_u64 == 0 || port_u64 > 65535 {
        return (
            "400 Bad Request",
            json!({"error": "Valid upstream host and port (1..=65535) are required"}).to_string(),
        );
    }
    let port = port_u64 as u16;
    let clean_host = match sanitize_and_validate_host(host, port) {
        Ok(h) => h,
        Err(_) => {
            return (
                "400 Bad Request",
                json!({"error": "Invalid upstream host"}).to_string(),
            );
        }
    };
    let scheme = body
        .get("scheme")
        .and_then(Value::as_str)
        .unwrap_or("socks5")
        .trim()
        .to_ascii_lowercase();
    if !matches!(scheme.as_str(), "socks5" | "http" | "https") {
        return (
            "400 Bad Request",
            json!({"error": "Upstream scheme must be socks5, http, or https"}).to_string(),
        );
    }

    let Ok(id) = random_hex(6) else {
        return (
            "500 Internal Server Error",
            json!({"error":"Could not generate proxy ID"}).to_string(),
        );
    };
    let hop = UpstreamHopConfig {
        id: id.clone(),
        label: body
            .get("label")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&clean_host)
            .trim()
            .to_string(),
        scheme,
        host: clean_host,
        port,
        timeout_sec: body
            .get("timeout")
            .and_then(Value::as_u64)
            .unwrap_or(6)
            .clamp(2, 30),
        username: body
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        password: body
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        status: "unknown".to_string(),
        latency_ms: None,
        last_error: None,
    };
    commit_panel_change(
        state,
        |s| {
            if s.proxies.len() >= MAX_UPSTREAM_PROXIES {
                return Err("Maximum upstream proxy limit (64) reached");
            }
            if s.proxies.contains_key(&id) {
                return Err("Proxy ID already exists");
            }
            s.proxies.insert(id.clone(), hop);
            if body
                .get("activate")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                s.outbound_proxy_id = id.clone();
            }
            Ok(())
        },
        || json!({"ok": true, "id": id, "status": "unknown"}).to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_jobs_have_distinct_static_responses() {
        let overload = worker_error(crate::state::WorkerError::Busy);
        let internal = worker_error(crate::state::WorkerError::Stopped);
        assert_eq!(overload.0, "503 Service Unavailable");
        assert_eq!(internal.0, "500 Internal Server Error");
        for response in [
            credential_error("private_marker".into()),
            storage_error("private_marker".into()),
        ] {
            assert_eq!(response.0, "500 Internal Server Error");
            assert!(!response.1.contains("private_marker"));
        }
    }
}
