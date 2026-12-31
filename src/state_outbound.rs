use crate::config::AuthMode;
use crate::crypto::{build_rustls_server_config, cached_tls_client_config};
use crate::crypto_vault::VaultKey;
use crate::dns::{
    OutboundPolicy, is_bogon_or_private_ip, is_ip_allowed_by_policy, sanitize_and_validate_host,
};
use crate::dns_cache::{prune_global_dns_cache, prune_stale_dot_pools};
use crate::outbound::{
    DEFAULT_CONNECT_TIMEOUT, OutboundError, OutboundStream, connect_direct_tls_validated,
    connect_direct_validated,
};
use crate::outbound_hops::{UpstreamHopConfig, connect_via_upstream_hop};
use crate::state::{AdminCredentialOrigin, AppState, MAX_AUTHORIZED_IPS};
use crate::state_hot::HotConfig;
use crate::state_pki::{activate_validated_pki, pki_needs_renewal};
use crate::tls_io::CraftTlsConnector;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

impl AppState {
    pub fn refresh_hot_config(&self) {
        let key = self.hot.read().hmac_key();
        let settings = self.settings.read();
        let updated = HotConfig::with_key(&settings, key);
        *self.hot.write() = updated;
        self.dashboard_revision.fetch_add(1, Ordering::Release);
    }

    pub fn set_reality_decoy_dest_override(&self, dest: Option<SocketAddr>) {
        *self.reality_decoy_dest_override.write() = dest;
    }

    pub fn reality_decoy_dest_override(&self) -> Option<SocketAddr> {
        let candidate = *self.reality_decoy_dest_override.read();
        candidate.filter(|sa| is_ip_allowed_by_policy(sa.ip(), self.server_outbound_policy()))
    }

    pub fn rebuild_tls_config(&self) -> Result<(), String> {
        let pki = self.pki.read();
        let cfg = build_rustls_server_config(
            &pki.server_cert_pem,
            &pki.ca_cert_pem,
            &pki.server_key_pem,
            self.tls_strict_256bit,
        )?;
        *self.tls_config.write() = cfg;
        drop(pki);
        Ok(())
    }

    pub async fn ensure_public_ip_for_host(&self, browser_host_hdr: Option<&str>) {
        let cfg_host = self.settings.read().host.clone();
        if !cfg_host.is_empty() && !is_private_ip_str(&cfg_host) {
            return;
        }

        if let Some(bh) = browser_host_hdr {
            let host = extract_host_from_header(bh);
            if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
                return;
            }
            if let Ok(ip) = host.parse::<IpAddr>()
                && !is_bogon_or_private_ip(ip)
            {
                let changed = self.detected_public_ip.read().as_deref() != Some(host);
                if changed {
                    *self.detected_public_ip.write() = Some(ip.to_string());
                    if self.ensure_pki_current().is_err() {
                        tracing::warn!("Certificate refresh failed");
                    }
                }
                return;
            }
        }

        if self.strict_chaining_enabled() || self.detected_public_ip.read().is_some() {
            return;
        }
        if self.public_ip_probed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ip) = detect_egress_public_ipv4(self.tls_strict_256bit).await {
            *self.detected_public_ip.write() = Some(ip);
            if self.ensure_pki_current().is_err() {
                tracing::warn!("Certificate refresh failed");
            }
        } else {
            self.public_ip_probed.store(false, Ordering::Release);
        }
    }

    pub fn ensure_pki_current(&self) -> Result<bool, String> {
        self.renew_pki(false)
    }

    pub(crate) fn renew_pki(&self, force: bool) -> Result<bool, String> {
        let _guard = self.persist_lock.lock();
        let host = self.settings.read().host.clone();
        let effective = if !host.is_empty() {
            host
        } else {
            self.detected_public_ip.read().clone().unwrap_or_default()
        };
        let hosts = if effective.is_empty() {
            vec!["parsa.local".to_string()]
        } else {
            vec![effective, "parsa.local".to_string()]
        };
        let needs = {
            let pki = self.pki.read();
            pki_needs_renewal(&pki, &hosts)
        };
        if !force && !needs {
            return Ok(false);
        }
        let (bundle, config) = activate_validated_pki(
            &self.data_dir,
            &hosts,
            self.vault_key(),
            self.tls_strict_256bit,
        )?;
        let mut pki = self.pki.write();
        let mut tls = self.tls_config.write();
        *pki = bundle;
        *tls = config;
        self.dashboard_revision.fetch_add(1, Ordering::Release);
        Ok(true)
    }

    pub fn listen_port(&self) -> u16 {
        self.settings.read().port
    }

    pub fn hot_config(&self) -> Arc<HotConfig> {
        Arc::clone(&self.hot.read())
    }

    pub fn auth_mode(&self) -> AuthMode {
        self.hot.read().auth_mode
    }

    pub fn admin_username(&self) -> String {
        self.settings.read().admin_username.clone()
    }

    pub fn admin_credential_origin(&self) -> &AdminCredentialOrigin {
        &self.admin_origin
    }

    pub fn vault_key(&self) -> Option<&VaultKey> {
        self.vault_key.as_ref()
    }

    pub fn vault_encryption_enabled(&self) -> bool {
        self.vault_key.is_some()
    }

    pub fn admin_totp_enabled(&self) -> bool {
        self.admin_totp.is_some()
    }

    pub fn active_tasks_count(&self) -> usize {
        self.drain.active.load(Ordering::Acquire)
    }

    pub fn verify_admin_totp(&self, code: Option<&str>) -> bool {
        match self.admin_totp.as_ref() {
            Some(v) => code.is_some_and(|c| v.verify_now_no_replay(c)),
            None => true,
        }
    }

    pub fn tls_server_config(&self) -> Arc<rustls_reality::ServerConfig> {
        Arc::clone(&self.tls_config.read())
    }

    pub fn is_ip_allowlisted(&self, ip: IpAddr) -> bool {
        self.settings.read().allows_ip(ip)
    }

    pub fn prune_caches(&self) {
        self.sessions.prune_expired();
        self.xhttp_sessions.prune_expired();
        self.admin_rate_limiter.prune_expired();
        self.proxy_rate_limiter.prune_expired();
        self.per_ip_limiter.prune_idle();
        self.replay_cache.prune_expired();
        prune_global_dns_cache();
        prune_stale_dot_pools();
    }

    pub fn periodic_maintenance(&self) {
        self.prune_caches();
        match self.ensure_pki_current() {
            Ok(true) => tracing::info!("Automatically renewed TLS PKI certificate"),
            Ok(false) => {}
            Err(_) => tracing::warn!("Automatic TLS PKI renewal failed"),
        }
        let current = self.total_bytes.load(Ordering::Relaxed);
        let persisted = self.last_persisted_bytes.load(Ordering::Relaxed);
        if current != persisted && self.persist_snapshot(false).is_err() {
            tracing::warn!("Periodic state persistence failed");
        }
    }

    pub fn strict_chaining_enabled(&self) -> bool {
        self.hot.read().strict_chaining
    }

    pub(crate) fn matching_ip_counters(&self, ip: IpAddr) -> Vec<Arc<AtomicU64>> {
        let mut out = Vec::new();
        let s = self.settings.read();
        for entry in &s.authorized_ips {
            if entry.rule.matches(ip) {
                let key = entry.rule.canonical_string();
                if let Some(c) = self.ip_traffic.get(&key) {
                    out.push(Arc::clone(c.value()));
                } else if self.ip_traffic.len() < MAX_AUTHORIZED_IPS {
                    let c = self
                        .ip_traffic
                        .entry(key)
                        .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                        .clone();
                    out.push(c);
                }
            }
        }
        out
    }

    pub fn used_bytes_for_rule(&self, canonical_ip: &str) -> u64 {
        self.ip_traffic
            .get(canonical_ip)
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn ip_traffic_snapshot(&self) -> HashMap<String, u64> {
        self.ip_traffic
            .iter()
            .map(|e| (e.key().clone(), e.value().load(Ordering::Relaxed)))
            .collect()
    }

    pub fn uptime_string(&self) -> String {
        let secs = self.started_at.elapsed().as_secs();
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h:02}:{m:02}:{s:02}")
    }

    pub async fn wait_for_drain(&self, grace: Duration) -> usize {
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            let remaining = self.drain.active.load(Ordering::Acquire);
            if remaining == 0 {
                return 0;
            }
            let notified = self.drain.notify.notified();
            if self.drain.active.load(Ordering::Acquire) == 0 {
                return 0;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.drain.active.load(Ordering::Acquire);
            }
        }
    }

    pub fn proxy_outbound_policy(&self) -> OutboundPolicy {
        self.destination_policy()
    }
    pub fn server_outbound_policy(&self) -> OutboundPolicy {
        self.destination_policy()
    }
    fn destination_policy(&self) -> OutboundPolicy {
        if self.allow_private_targets {
            OutboundPolicy::AllowPrivateDestinations
        } else {
            OutboundPolicy::StrictPublicOnly
        }
    }

    pub fn active_mtproto_cloak_domain(&self) -> Option<String> {
        self.hot_config().mtproto_cloak_domain.clone()
    }

    fn selected_upstream(&self) -> Result<Option<(UpstreamHopConfig, bool)>, OutboundError> {
        let settings = self.settings.read();
        let id = settings.outbound_proxy_id.as_str();
        if id.is_empty() {
            return Ok(None);
        }
        let allow_direct = settings.outbound_fallback_mode == "fallback_direct";
        match settings.proxies.get(id) {
            Some(hop) => Ok(Some((hop.clone(), allow_direct))),
            None if allow_direct => Ok(None),
            None => Err(OutboundError::UpstreamRejected(
                "Selected upstream is unavailable".to_string(),
            )),
        }
    }

    async fn selected_stream(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Option<OutboundStream>, OutboundError> {
        let Some((hop, allow_direct)) = self.selected_upstream()? else {
            return Ok(None);
        };
        match connect_via_upstream_hop(
            &hop,
            host,
            port,
            self.server_outbound_policy(),
            self.tls_strict_256bit,
        )
        .await
        {
            Ok(stream) => Ok(Some(stream)),
            Err(error) if !allow_direct || self.strict_chaining_enabled() => Err(error),
            Err(_) => {
                tracing::warn!("Falling back to direct route");
                Ok(None)
            }
        }
    }

    pub async fn connect_outbound(
        &self,
        host: &str,
        port: u16,
    ) -> Result<crate::download::DownloadStream, OutboundError> {
        let inner = self.connect_outbound_raw(host, port).await?;
        Ok(crate::download::DownloadStream::new(
            inner,
            &self.download_budget,
        ))
    }

    async fn connect_outbound_raw(
        &self,
        host: &str,
        port: u16,
    ) -> Result<OutboundStream, OutboundError> {
        let policy = self.proxy_outbound_policy();
        if let Some(stream) = self.selected_stream(host, port).await? {
            return Ok(stream);
        }
        let (tcp, _addr) =
            connect_direct_validated(host, port, policy, DEFAULT_CONNECT_TIMEOUT).await?;
        Ok(OutboundStream::Tcp(tcp))
    }

    pub async fn connect_outbound_tls(
        &self,
        host: &str,
        port: u16,
    ) -> Result<crate::download::DownloadStream, OutboundError> {
        let inner = self.connect_outbound_tls_raw(host, port).await?;
        Ok(crate::download::DownloadStream::new(
            inner,
            &self.download_budget,
        ))
    }

    async fn connect_outbound_tls_raw(
        &self,
        host: &str,
        port: u16,
    ) -> Result<OutboundStream, OutboundError> {
        let policy = self.proxy_outbound_policy();
        if let Some(stream) = self.selected_stream(host, port).await? {
            match stream {
                OutboundStream::Tcp(tcp) => {
                    let clean = sanitize_and_validate_host(host, port)?;
                    let tls_cfg = cached_tls_client_config(self.tls_strict_256bit)
                        .map_err(OutboundError::TlsFailed)?;
                    let connector = CraftTlsConnector::from(tls_cfg);
                    let sni = ServerName::try_from(clean).map_err(|_| {
                        OutboundError::InvalidTarget("Invalid TLS SNI hostname".to_string())
                    })?;
                    let tls =
                        tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, connector.connect(sni, tcp))
                            .await
                            .map_err(|_| {
                                OutboundError::Timeout(
                                    "Upstream-tunneled TLS handshake timeout".to_string(),
                                )
                            })?
                            .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                    return Ok(OutboundStream::Tls(Box::new(tls)));
                }
                OutboundStream::Tls(_) => {
                    return Err(OutboundError::UpstreamRejected(
                        "Nested HTTPS-over-HTTPS forward proxy unsupported; use HTTP CONNECT"
                            .to_string(),
                    ));
                }
            }
        }
        connect_direct_tls_validated(
            host,
            port,
            policy,
            self.tls_strict_256bit,
            DEFAULT_CONNECT_TIMEOUT,
        )
        .await
    }
}

pub fn is_private_ip_str(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(is_bogon_or_private_ip)
}

pub fn extract_host_from_header(hdr: &str) -> &str {
    let trimmed = hdr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    }
}

async fn detect_egress_public_ipv4(tls_strict_256bit: bool) -> Option<String> {
    const PROVIDERS: &[(&str, &str)] = &[
        ("1.1.1.1", "/cdn-cgi/trace"),
        ("api.ipify.org", "/"),
        ("ipv4.icanhazip.com", "/"),
        ("checkip.amazonaws.com", "/"),
    ];
    let mut set = tokio::task::JoinSet::new();
    for &(host, path) in PROVIDERS {
        set.spawn(async move { fetch_public_ipv4(host, path, tls_strict_256bit).await });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, set.join_next()).await {
        if let Ok(Some(ip)) = joined {
            set.abort_all();
            return Some(ip);
        }
    }
    set.abort_all();
    None
}

async fn fetch_public_ipv4(host: &str, path: &str, tls_strict_256bit: bool) -> Option<String> {
    let mut stream = connect_direct_tls_validated(
        host,
        443,
        OutboundPolicy::StrictPublicOnly,
        tls_strict_256bit,
        Duration::from_secs(2),
    )
    .await
    .ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(Duration::from_secs(2), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 256];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while buf.len() < 2048 {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let (_, body) = text.split_once("\r\n\r\n")?;
    extract_public_ipv4_from_body(body)
}

fn extract_public_ipv4_from_body(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        let candidate = trimmed.strip_prefix("ip=").unwrap_or(trimmed);
        if let Ok(v4) = candidate.parse::<Ipv4Addr>()
            && !is_bogon_or_private_ip(IpAddr::V4(v4))
        {
            return Some(v4.to_string());
        }
    }
    None
}
