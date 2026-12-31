use crate::crypto::{generate_uuid_v4, random_hex};
use crate::dns::sanitize_and_validate_host;
use crate::panel_commit::commit_panel_change;
use crate::panel_payloads::{
    build_mtproto_json, build_subscription_json, build_trusttunnel_json, build_vless_json,
};
use crate::state::{AppState, VlessUser};
use serde_json::{Value, json};

pub fn handle_service_toggle(
    service: &str,
    body: &Value,
    state: &AppState,
) -> (&'static str, String) {
    let mut enabled = false;
    let result = state.commit_settings_update(|s| {
        let flag = match service {
            "http_proxy" => &mut s.http_proxy_enabled,
            "socks" => &mut s.socks_enabled,
            "mtproto" => &mut s.mtproto_enabled,
            "trusttunnel" => &mut s.trusttunnel_enabled,
            "vless" => &mut s.vless_enabled,
            _ => return Err("Unknown service"),
        };
        enabled = match body.get("enabled") {
            Some(value) => value.as_bool().ok_or("Expected a boolean")?,
            None => !*flag,
        };
        *flag = enabled;
        Ok(())
    });
    match result {
        Ok(()) => (
            "200 OK",
            json!({"ok":true,"service":service,"enabled":enabled}).to_string(),
        ),
        Err(crate::state::SettingsUpdateError::Invalid(reason)) => {
            ("400 Bad Request", json!({"error":reason}).to_string())
        }
        Err(crate::state::SettingsUpdateError::Storage(error)) => {
            crate::panel_commit::storage_error(error)
        }
    }
}

pub fn handle_mtproto_config(body: &Value, state: &AppState) -> (&'static str, String) {
    let mode_update = if let Some(m) = body.get("secret_mode").and_then(Value::as_str) {
        let t = m.trim().to_ascii_lowercase();
        if !matches!(t.as_str(), "ee" | "dd") {
            return (
                "400 Bad Request",
                json!({"error": format!("Invalid secret_mode '{t}' (expected ee or dd)")})
                    .to_string(),
            );
        }
        Some(t)
    } else {
        None
    };

    let cloak_update = if let Some(d) = body.get("cloak_domain").and_then(Value::as_str) {
        let t = d.trim();
        if t.is_empty() || sanitize_and_validate_host(t, 443).is_err() {
            return (
                "400 Bad Request",
                json!({"error": "Invalid MTProto cloak_domain"}).to_string(),
            );
        }
        Some(t.to_string())
    } else {
        None
    };

    commit_panel_change(
        state,
        |s| {
            if let Some(m) = mode_update {
                s.mtproto_secret_mode = m;
            }
            if let Some(d) = cloak_update {
                s.mtproto_cloak_domain = d;
            }
            if let Some(cf) = body.get("cloak_fallback").and_then(Value::as_bool) {
                s.mtproto_cloak_fallback = cf;
            }
            Ok(())
        },
        || json!({"ok": true, "mtproto": build_mtproto_json(state, None)}).to_string(),
    )
}

pub fn handle_mtproto_regenerate(body: &Value, state: &AppState) -> (&'static str, String) {
    let cloak_update = if let Some(d) = body.get("cloak_domain").and_then(Value::as_str) {
        let t = d.trim();
        if !t.is_empty() {
            if sanitize_and_validate_host(t, 443).is_err() {
                return (
                    "400 Bad Request",
                    json!({"error": "Invalid MTProto cloak_domain"}).to_string(),
                );
            }
            Some(t.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let new_sec = match random_hex(16) {
        Ok(sec) => sec,
        Err(e) => {
            return (
                "500 Internal Server Error",
                json!({"error": format!("Failed generating MTProto secret: {e}")}).to_string(),
            );
        }
    };
    commit_panel_change(
        state,
        |s| {
            s.mtproto_secret_hex = new_sec;
            if let Some(d) = cloak_update {
                s.mtproto_cloak_domain = d;
            }
            Ok(())
        },
        || json!({"ok": true, "mtproto": build_mtproto_json(state, None)}).to_string(),
    )
}

pub fn handle_trusttunnel_config(body: &Value, state: &AppState) -> (&'static str, String) {
    let invalid = || {
        (
            "400 Bad Request",
            json!({"error":"Invalid client settings"}).to_string(),
        )
    };
    let Some(fields) = body.as_object() else {
        return invalid();
    };
    if fields.is_empty()
        || (fields.contains_key("custom_sni") && fields.contains_key("hostname"))
        || fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "hostname" | "custom_sni" | "client_socks_port" | "expected_port"
            )
        })
        || fields.iter().any(|(key, value)| match key.as_str() {
            "hostname" | "custom_sni" => !value.is_string(),
            _ => !value
                .as_u64()
                .is_some_and(|port| (1..=65535).contains(&port)),
        })
        || (fields.contains_key("expected_port") && !fields.contains_key("client_socks_port"))
    {
        return invalid();
    }
    let expected = body.get("expected_port").and_then(Value::as_u64);
    let sni_update = if let Some(sni) = body
        .get("custom_sni")
        .or_else(|| body.get("hostname"))
        .and_then(Value::as_str)
    {
        let t = sni.trim();
        if t.is_empty() || sanitize_and_validate_host(t, 443).is_err() {
            return (
                "400 Bad Request",
                json!({"error": "Invalid TrustTunnel custom_sni"}).to_string(),
            );
        }
        Some(t.to_string())
    } else {
        None
    };

    let socks_port_update = if let Some(sp) = body.get("client_socks_port").and_then(Value::as_u64)
    {
        if !(1..=65535).contains(&sp) {
            return (
                "400 Bad Request",
                json!({"error": "client_socks_port must be in 1..=65535"}).to_string(),
            );
        }
        Some(sp as u16)
    } else {
        None
    };

    commit_panel_change(
        state,
        |s| {
            if expected.is_some_and(|port| port != u64::from(s.trusttunnel_client_socks_port)) {
                return Err("Client port changed elsewhere. Reload before saving.");
            }
            if let Some(sni) = sni_update {
                s.trusttunnel_sni = sni;
            }
            if let Some(sp) = socks_port_update {
                s.trusttunnel_client_socks_port = sp;
            }
            Ok(())
        },
        || json!({"ok": true, "trusttunnel": build_trusttunnel_json(state, None)}).to_string(),
    )
}

pub fn handle_vless_config(body: &Value, state: &AppState) -> (&'static str, String) {
    let fp_update = if let Some(fp) = body.get("fingerprint").and_then(Value::as_str) {
        let t = fp.trim().to_ascii_lowercase();
        if !matches!(
            t.as_str(),
            "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "random"
        ) {
            return (
                "400 Bad Request",
                json!({"error": format!("Unsupported uTLS fingerprint: {t}")}).to_string(),
            );
        }
        Some(t)
    } else {
        None
    };

    commit_panel_change(
        state,
        |s| {
            if let Some(fp) = fp_update {
                s.vless_fingerprint = fp;
            }
            Ok(())
        },
        || {
            json!({
                "ok": true,
                "detail": "VLESS configuration saved",
                "vless": build_vless_json(state, None)
            })
            .to_string()
        },
    )
}

const RANDOM_FAILED: &str = "Could not generate fresh credentials";
const UNKNOWN_USER: &str = "VLESS user ID not found";

fn user_update_error(err: crate::state::SettingsUpdateError) -> (&'static str, String) {
    use crate::state::SettingsUpdateError::{Invalid, Storage};
    let (status, detail) = match err {
        Invalid(UNKNOWN_USER) => ("404 Not Found", UNKNOWN_USER),
        Invalid(RANDOM_FAILED) => ("500 Internal Server Error", RANDOM_FAILED),
        Invalid(msg) => ("400 Bad Request", msg),
        Storage(_) => ("500 Internal Server Error", "Could not save credentials"),
    };
    (status, json!({"error":detail}).to_string())
}

pub fn handle_vless_users(body: &Value, state: &AppState) -> (&'static str, String) {
    let action = body.get("action").and_then(Value::as_str).unwrap_or("");
    let id = body.get("id").and_then(Value::as_str).unwrap_or("");
    let label = body
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Client");
    let result = state.commit_settings_update(|s| {
        match action {
            "add" => {
                if s.vless_users.len() >= crate::state::MAX_VLESS_USERS {
                    return Err("Maximum VLESS user limit (128) reached");
                }
                s.vless_users.push(VlessUser {
                    id: generate_uuid_v4().map_err(|_| RANDOM_FAILED)?,
                    label: label.to_owned(),
                    subscription_token: random_hex(16).map_err(|_| RANDOM_FAILED)?,
                });
            }
            "remove" => {
                if s.vless_users.len() <= 1 {
                    return Err("Cannot remove the last VLESS user");
                }
                let index = s
                    .vless_users
                    .iter()
                    .position(|u| u.id == id)
                    .ok_or(UNKNOWN_USER)?;
                s.vless_users.remove(index);
            }
            "regenerate_uuid" => {
                let u = s
                    .vless_users
                    .iter_mut()
                    .find(|u| u.id == id)
                    .ok_or(UNKNOWN_USER)?;
                u.id = generate_uuid_v4().map_err(|_| RANDOM_FAILED)?;
                u.subscription_token = random_hex(16).map_err(|_| RANDOM_FAILED)?;
            }
            _ => return Err("Invalid VLESS user action"),
        }
        Ok(())
    });
    if let Err(e) = result {
        return user_update_error(e);
    }
    (
        "200 OK",
        json!({"ok": true, "vless": build_vless_json(state, None)}).to_string(),
    )
}

pub fn handle_subscription_rotate(state: &AppState) -> (&'static str, String) {
    if let Err(e) = state.commit_settings_update(|s| {
        for user in &mut s.vless_users {
            user.subscription_token = random_hex(16).map_err(|_| RANDOM_FAILED)?;
        }
        Ok(())
    }) {
        return user_update_error(e);
    }
    (
        "200 OK",
        json!({
            "ok": true,
            "detail": "Rotated all subscription links",
            "subscription": build_subscription_json(state, None),
            "vless": build_vless_json(state, None)
        })
        .to_string(),
    )
}
