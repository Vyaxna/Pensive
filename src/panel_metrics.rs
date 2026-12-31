use crate::dns_cache::global_dns_cache;
use crate::state::AppState;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::Ordering;

pub fn build_prometheus_metrics(state: &AppState) -> String {
    let uptime = state.started_at.elapsed().as_secs();
    let total_bytes = state.total_bytes.load(Ordering::Relaxed);
    let active_total = state.active_conns.len();
    let active_tasks = state.active_tasks_count();
    let sessions = state.sessions.len();
    let (dns_hits, dns_misses, dns_entries) = global_dns_cache().stats();
    let hot = state.hot_config();
    let allowlist_count = state.settings.read().authorized_ips.len();

    let mut by_proto: BTreeMap<String, usize> = BTreeMap::new();
    for item in state.active_conns.iter() {
        *by_proto.entry(item.value().protocol.clone()).or_insert(0) += 1;
    }

    let mut out = String::with_capacity(1536);
    let _ = writeln!(out, "# HELP parsa_uptime_seconds Server uptime in seconds.");
    let _ = writeln!(out, "# TYPE parsa_uptime_seconds gauge");
    let _ = writeln!(out, "parsa_uptime_seconds {uptime}");

    let _ = writeln!(
        out,
        "# HELP parsa_traffic_bytes_total Total proxied bytes transferred."
    );
    let _ = writeln!(out, "# TYPE parsa_traffic_bytes_total counter");
    let _ = writeln!(out, "parsa_traffic_bytes_total {total_bytes}");

    let _ = writeln!(
        out,
        "# HELP parsa_active_connections Current active proxy connections."
    );
    let _ = writeln!(out, "# TYPE parsa_active_connections gauge");
    let _ = writeln!(out, "parsa_active_connections {active_total}");

    let _ = writeln!(
        out,
        "# HELP parsa_active_connections_by_protocol Active connections partitioned by protocol."
    );
    let _ = writeln!(out, "# TYPE parsa_active_connections_by_protocol gauge");
    for (proto, count) in by_proto {
        let safe = proto.replace(['"', '\\', '\n'], "");
        let _ = writeln!(
            out,
            "parsa_active_connections_by_protocol{{protocol=\"{safe}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP parsa_active_tasks Current active Tokio connection tasks."
    );
    let _ = writeln!(out, "# TYPE parsa_active_tasks gauge");
    let _ = writeln!(out, "parsa_active_tasks {active_tasks}");

    let _ = writeln!(
        out,
        "# HELP parsa_dashboard_sessions Active authenticated dashboard sessions."
    );
    let _ = writeln!(out, "# TYPE parsa_dashboard_sessions gauge");
    let _ = writeln!(out, "parsa_dashboard_sessions {sessions}");

    let _ = writeln!(out, "# HELP parsa_dns_cache_hits_total DNS cache hits.");
    let _ = writeln!(out, "# TYPE parsa_dns_cache_hits_total counter");
    let _ = writeln!(out, "parsa_dns_cache_hits_total {dns_hits}");

    let _ = writeln!(out, "# HELP parsa_dns_cache_misses_total DNS cache misses.");
    let _ = writeln!(out, "# TYPE parsa_dns_cache_misses_total counter");
    let _ = writeln!(out, "parsa_dns_cache_misses_total {dns_misses}");

    let _ = writeln!(
        out,
        "# HELP parsa_dns_cache_entries Current cached DNS entries."
    );
    let _ = writeln!(out, "# TYPE parsa_dns_cache_entries gauge");
    let _ = writeln!(out, "parsa_dns_cache_entries {dns_entries}");

    let _ = writeln!(
        out,
        "# HELP parsa_allowlisted_ips Number of configured IP/CIDR allowlist rules."
    );
    let _ = writeln!(out, "# TYPE parsa_allowlisted_ips gauge");
    let _ = writeln!(out, "parsa_allowlisted_ips {allowlist_count}");

    let _ = writeln!(
        out,
        "# HELP parsa_service_enabled Whether each protocol listener is enabled (1=on, 0=off)."
    );
    let _ = writeln!(out, "# TYPE parsa_service_enabled gauge");
    for (svc, on) in [
        ("http_proxy", hot.http_proxy_enabled),
        ("socks", hot.socks_enabled),
        ("vless", hot.vless_enabled),
        ("trusttunnel", hot.trusttunnel_enabled),
        ("mtproto", hot.mtproto_enabled),
    ] {
        let v = u8::from(on);
        let _ = writeln!(out, "parsa_service_enabled{{service=\"{svc}\"}} {v}");
    }

    let _ = writeln!(
        out,
        "# HELP parsa_vault_encryption_enabled Envelope encryption at rest status (1=on, 0=off)."
    );
    let _ = writeln!(out, "# TYPE parsa_vault_encryption_enabled gauge");
    let _ = writeln!(
        out,
        "parsa_vault_encryption_enabled {}",
        u8::from(state.vault_encryption_enabled())
    );

    let _ = writeln!(
        out,
        "# HELP parsa_admin_totp_enabled Administrator TOTP 2FA status (1=on, 0=off)."
    );
    let _ = writeln!(out, "# TYPE parsa_admin_totp_enabled gauge");
    let _ = writeln!(
        out,
        "parsa_admin_totp_enabled {}",
        u8::from(state.admin_totp_enabled())
    );

    out
}
