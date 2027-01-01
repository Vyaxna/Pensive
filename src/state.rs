use crate::config::{
    AppConfig, Argon2Config, AuthMode, CidrRule, DEFAULT_REALITY_DECOY, LogFormat,
    normalize_reality_decoy,
};
use crate::crypto::{
    PkiBundle, build_rustls_server_config, constant_time_eq, derive_reality_public_key,
    generate_reality_keypair, generate_reality_short_id, hash_password_argon2id_with,
    validate_reality_short_id, verify_password_argon2id_bounded,
};
use crate::crypto_vault::{TotpVerifier, VaultKey};
use crate::dns::{DnsResolutionMode, is_bogon_or_private_ip, set_runtime_dns_config};
use crate::outbound_hops::UpstreamHopConfig;
use crate::state_hot::HotConfig;
use crate::state_pki::{
    default_settings, load_or_init_pki, load_state_with_overrides, save_persisted_state,
    save_proxy_secret_file,
};
use crate::state_rate_limit::{
    DEFAULT_MAX_CONNS_PER_IP, LoginRateLimiter, PerIpConnLimiter, ReplayCache, SessionStore,
};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use zeroize::Zeroizing;

pub const MAX_AUTH_WAITING_QUEUE: usize = 32;
pub const MAX_AUTHORIZED_IPS: usize = 1024;
pub const MAX_VLESS_USERS: usize = 128;
pub const MAX_CONCURRENT_H2_STREAMS_GLOBAL: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProxyAccess {
    Denied,
    Passwordless,
    Authenticated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    RateLimited(String),
    Overloaded(String),
    Internal(String),
}

#[derive(Debug)]
pub(crate) enum WorkerError {
    Busy,
    Stopped,
}
pub(crate) enum SettingsUpdateError {
    Invalid(&'static str),
    Storage(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimited(m) | Self::Overloaded(m) | Self::Internal(m) => {
                write!(f, "{m}")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum AdminCredentialOrigin {
    GeneratedRandom,
    EnvironmentOverride,
    PasswordFileOverride,
    LoadedFromState,
}

#[derive(Debug, Clone)]
pub struct AuthorizedIpEntry {
    pub rule: CidrRule,
    pub label: String,
    pub initial_used_bytes: u64,
}

redact_debug!(VlessUser);
#[derive(Clone)]
pub struct VlessUser {
    pub subscription_token: String,
    pub id: String,
    pub label: String,
}

redact_debug!(PersistedSettings);
#[derive(Clone)]
pub struct PersistedSettings {
    pub host: String,
    pub port: u16,
    pub auth_mode: AuthMode,
    pub admin_username: String,
    pub admin_password_argon2: String,
    pub proxy_username: String,
    pub proxy_password_argon2: String,
    pub http_proxy_enabled: bool,
    pub socks_enabled: bool,
    pub mtproto_enabled: bool,
    pub mtproto_secret_hex: String,
    pub mtproto_cloak_domain: String,
    pub mtproto_cloak_fallback: bool,
    pub mtproto_secret_mode: String,
    pub trusttunnel_enabled: bool,
    pub trusttunnel_sni: String,
    pub trusttunnel_client_socks_port: u16,
    pub vless_enabled: bool,
    pub vless_fingerprint: String,
    pub reality_private_key: Zeroizing<String>,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub reality_decoy: String,
    pub sub_xhttp_one: bool,
    pub sub_xhttp_up: bool,
    pub sub_xhttp_packet: bool,
    pub vless_users: Vec<VlessUser>,
    pub outbound_proxy_id: String,
    pub outbound_fallback_mode: String,
    pub authorized_ips: Vec<AuthorizedIpEntry>,
    pub proxies: HashMap<String, UpstreamHopConfig>,
}

#[derive(Debug, Clone)]
pub struct ActiveSessionInfo {
    pub id: u64,
    pub ip: IpAddr,
    pub peer_port: u16,
    pub protocol: String,
    pub username: String,
    pub connected_at: String,
    pub bytes: Arc<AtomicU64>,
}

pub struct ConnectionGuard {
    state: std::sync::Arc<AppState>,
    conn_id: u64,
    conn_bytes: std::sync::Arc<AtomicU64>,
    ip_counters: Vec<std::sync::Arc<AtomicU64>>,
    pub cancel: std::sync::Arc<Notify>,
}

impl ConnectionGuard {
    pub fn record_bytes(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.state.total_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.conn_bytes.fetch_add(bytes, Ordering::Relaxed);
        for counter in &self.ip_counters {
            counter.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.state.active_conns.remove(&self.conn_id);
    }
}

#[derive(Default)]
pub(crate) struct DrainTracker {
    pub(crate) active: AtomicUsize,
    pub(crate) notify: Notify,
}

pub struct TaskDrainGuard {
    tracker: Arc<DrainTracker>,
}

impl Drop for TaskDrainGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

struct AuthQueueGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for AuthQueueGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub panel_proxy: Option<(IpAddr, String)>,
    pub(crate) panel_discovery: Option<crate::panel_edge::Discovery>,
    pub cookie_secure: bool,
    pub allow_open_access: bool,
    pub allow_private_targets: bool,
    pub tls_strict_256bit: bool,
    pub dns_mode: DnsResolutionMode,
    pub log_format: LogFormat,
    pub low_resource: bool,
    pub(crate) download_budget: Option<Arc<crate::download::DownloadBudget>>,
    pub worker_threads: usize,
    pub auth_mode_pinned: bool,
    pub host_pinned: bool,
    pub(crate) admin_username_pinned: bool,
    pub(crate) admin_password_pinned: bool,
    pub(crate) proxy_username_pinned: bool,
    pub(crate) proxy_password_pinned: bool,
    pub reality_decoy_pinned: bool,
    pub argon2_cfg: Argon2Config,
    pub started_at: Instant,
    pub total_bytes: AtomicU64,
    pub(crate) last_persisted_bytes: AtomicU64,
    pub ip_traffic: DashMap<String, Arc<AtomicU64>>,
    pub settings: RwLock<PersistedSettings>,
    pub(crate) hot: RwLock<Arc<HotConfig>>,
    pub(crate) reality_decoy_dest_override: RwLock<Option<SocketAddr>>,
    pub detected_public_ip: RwLock<Option<String>>,
    pub(crate) public_ip_probed: AtomicBool,
    pub proxy_client_secret: RwLock<Zeroizing<String>>,
    pub pki: RwLock<PkiBundle>,
    pub tls_config: RwLock<Arc<rustls_reality::ServerConfig>>,
    pub admin_origin: AdminCredentialOrigin,
    pub(crate) vault_key: Option<VaultKey>,
    pub(crate) admin_totp: Option<TotpVerifier>,
    pub admin_rate_limiter: LoginRateLimiter,
    pub proxy_rate_limiter: LoginRateLimiter,
    pub per_ip_limiter: Arc<PerIpConnLimiter>,
    pub sessions: SessionStore,
    pub replay_cache: ReplayCache,
    pub active_conns: DashMap<u64, ActiveSessionInfo>,
    pub xhttp_sessions: Arc<crate::xhttp_registry::XhttpSessionRegistry>,
    stream_limiter: Arc<Semaphore>,
    pub(crate) persist_lock: Mutex<()>,
    storage_slot: Arc<Semaphore>,
    pub(crate) poll_slots: Arc<Semaphore>,
    pub(crate) dashboard_revision: AtomicU64,
    next_conn_id: AtomicU64,
    auth_semaphore: Arc<Semaphore>,
    auth_waiting: AtomicUsize,
    shutdown_tx: watch::Sender<bool>,
    pub(crate) drain: Arc<DrainTracker>,
}

impl AppState {
    pub async fn initialize(cfg: AppConfig) -> Result<Self, String> {
        let reality_decoy_override = cfg.resolve_reality_decoy_override()?;
        let vault_key = match cfg.master_key.as_ref() {
            Some(pass) => Some(VaultKey::derive_from_passphrase(pass)?),
            None => None,
        };
        let admin_totp = match cfg.admin_totp_secret.as_ref() {
            Some(sec) => Some(TotpVerifier::from_base32(sec)?),
            None => None,
        };

        for password in [
            cfg.admin_password_override.as_ref(),
            cfg.proxy_password_override.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            crate::config::validate_new_password(password)?;
        }
        crate::state_pki::prepare_data_dir(&cfg.data_dir)?;
        let mut first_password = None;
        let (mut settings, mut proxy_secret, mut origin) = match load_state_with_overrides(
            &cfg.data_dir,
            cfg.port,
            &cfg.argon2,
            vault_key.as_ref(),
            cfg.admin_password_override.is_some(),
            cfg.proxy_password_override.as_deref().map(String::as_str),
        )? {
            Some((s, sec)) => (s, sec, AdminCredentialOrigin::LoadedFromState),
            None => {
                let admin_pw = Zeroizing::new(crate::crypto::random_hex(24)?);
                let proxy_pw = Zeroizing::new(crate::crypto::random_hex(24)?);
                let s = default_settings(cfg.port, &admin_pw, &proxy_pw, &cfg.argon2)?;
                first_password = Some(admin_pw);
                (s, proxy_pw, AdminCredentialOrigin::GeneratedRandom)
            }
        };

        settings.port = cfg.port;
        if let Some(m) = cfg.auth_mode_override {
            settings.auth_mode = m;
        }
        if settings.auth_mode == AuthMode::None && !cfg.allow_open_access {
            tracing::warn!(
                "Persisted auth_mode='none' refused without \
                 PARSA_ALLOW_OPEN_ACCESS=true; reverting to 'ip_only'"
            );
            settings.auth_mode = AuthMode::IpOnly;
        }
        if let Some(ref h) = cfg.public_host_override {
            settings.host = h.clone();
        } else if !cfg.allow_private_targets
            && settings
                .host
                .parse::<IpAddr>()
                .is_ok_and(is_bogon_or_private_ip)
        {
            settings.host.clear();
        }
        if let Some(ref decoy) = reality_decoy_override {
            settings.reality_decoy = decoy.clone();
        } else {
            settings.reality_decoy = normalize_reality_decoy(&settings.reality_decoy)
                .unwrap_or_else(|_| DEFAULT_REALITY_DECOY.to_string());
        }
        if let Ok(derived_pub) = derive_reality_public_key(&settings.reality_private_key) {
            settings.reality_public_key = derived_pub;
        } else {
            let kp = generate_reality_keypair()?;
            settings.reality_private_key = kp.private_key_b64;
            settings.reality_public_key = kp.public_key_b64;
        }
        if validate_reality_short_id(&settings.reality_short_id).is_ok() {
            settings.reality_short_id = settings.reality_short_id.trim().to_ascii_lowercase();
        } else {
            settings.reality_short_id = generate_reality_short_id()?;
        }

        if let Some(ref u) = cfg.admin_username_override {
            settings.admin_username = u.clone();
        }
        if let Some(ref pw) = cfg.admin_password_override {
            settings.admin_password_argon2 = hash_password_argon2id_with(pw, &cfg.argon2)?;
            origin = if cfg.password_file_used {
                AdminCredentialOrigin::PasswordFileOverride
            } else {
                AdminCredentialOrigin::EnvironmentOverride
            };
        }
        if let Some(ref u) = cfg.proxy_username_override {
            settings.proxy_username = u.clone();
        }
        if let Some(ref pw) = cfg.proxy_password_override {
            settings.proxy_password_argon2 = hash_password_argon2id_with(pw, &cfg.argon2)?;
            proxy_secret = pw.clone();
        }

        let ip_traffic = DashMap::new();
        let mut initial_snapshot = HashMap::new();
        for entry in &settings.authorized_ips {
            let key = entry.rule.canonical_string();
            ip_traffic.insert(
                key.clone(),
                Arc::new(AtomicU64::new(entry.initial_used_bytes)),
            );
            initial_snapshot.insert(key, entry.initial_used_bytes);
        }

        let hot = HotConfig::from_settings(&settings, None)?;
        crate::state_pki::prepare_existing_private_keys(&cfg.data_dir, vault_key.as_ref())?;
        if matches!(origin, AdminCredentialOrigin::GeneratedRandom) {
            let password = first_password
                .as_deref()
                .ok_or("Missing first-boot credentials")?;
            let message = Zeroizing::new(format!(
                "Admin Username: {}\nAdmin Password: {}\n",
                settings.admin_username, password
            ));
            crate::state_pki::write_initial_credentials(
                &cfg.data_dir.join("initial_admin_password.txt"),
                message.as_bytes(),
            )?;
        }
        drop(first_password);
        save_proxy_secret_file(&cfg.data_dir, &proxy_secret, vault_key.as_ref())?;
        save_persisted_state(
            &cfg.data_dir,
            &settings,
            &initial_snapshot,
            vault_key.as_ref(),
        )?;

        let hosts = if settings.host.is_empty() {
            vec!["parsa.local".to_string()]
        } else {
            vec![settings.host.clone(), "parsa.local".to_string()]
        };
        let pki = load_or_init_pki(&cfg.data_dir, &hosts, vault_key.as_ref())?;
        let tls_cfg = build_rustls_server_config(
            &pki.server_cert_pem,
            &pki.ca_cert_pem,
            &pki.server_key_pem,
            cfg.tls_strict_256bit,
        )?;
        let (shutdown_tx, _rx) = watch::channel(false);

        set_runtime_dns_config(cfg.dns_mode, cfg.tls_strict_256bit);
        Ok(Self {
            data_dir: cfg.data_dir,
            panel_proxy: cfg.panel_proxy,
            panel_discovery: cfg.panel_https_host.map(crate::panel_edge::Discovery::new),
            cookie_secure: cfg.cookie_secure,
            allow_open_access: cfg.allow_open_access,
            allow_private_targets: cfg.allow_private_targets,
            tls_strict_256bit: cfg.tls_strict_256bit,
            dns_mode: cfg.dns_mode,
            log_format: cfg.log_format,
            low_resource: cfg.low_resource,
            download_budget: crate::download::DownloadBudget::new(cfg.download_kib_per_sec),
            worker_threads: cfg.worker_threads,
            auth_mode_pinned: cfg.auth_mode_override.is_some(),
            host_pinned: cfg.public_host_override.is_some(),
            admin_username_pinned: cfg.admin_username_override.is_some(),
            admin_password_pinned: cfg.admin_password_override.is_some(),
            proxy_username_pinned: cfg.proxy_username_override.is_some(),
            proxy_password_pinned: cfg.proxy_password_override.is_some(),
            reality_decoy_pinned: reality_decoy_override.is_some(),
            argon2_cfg: cfg.argon2,
            started_at: Instant::now(),
            total_bytes: AtomicU64::new(0),
            last_persisted_bytes: AtomicU64::new(0),
            ip_traffic,
            settings: RwLock::new(settings),
            hot: RwLock::new(hot),
            reality_decoy_dest_override: RwLock::new(None),
            detected_public_ip: RwLock::new(None),
            public_ip_probed: AtomicBool::new(false),
            proxy_client_secret: RwLock::new(proxy_secret),
            pki: RwLock::new(pki),
            tls_config: RwLock::new(tls_cfg),
            admin_origin: origin,
            vault_key,
            admin_totp,
            admin_rate_limiter: LoginRateLimiter::new(),
            proxy_rate_limiter: LoginRateLimiter::new(),
            per_ip_limiter: PerIpConnLimiter::new(DEFAULT_MAX_CONNS_PER_IP * 10),
            sessions: SessionStore::new(),
            replay_cache: ReplayCache::new(),
            active_conns: DashMap::new(),
            xhttp_sessions: Arc::new(if cfg.low_resource {
                use crate::xhttp_registry::{
                    DEFAULT_XHTTP_PAIRING_TIMEOUT, DEFAULT_XHTTP_TOMBSTONE_TTL,
                    XhttpSessionRegistry,
                };
                XhttpSessionRegistry::with_limits(
                    16,
                    16,
                    DEFAULT_XHTTP_PAIRING_TIMEOUT,
                    crate::outbound::DEFAULT_RELAY_IDLE_TIMEOUT,
                    DEFAULT_XHTTP_TOMBSTONE_TTL,
                )
            } else {
                crate::xhttp_registry::XhttpSessionRegistry::new()
            }),
            stream_limiter: Arc::new(Semaphore::new(if cfg.low_resource {
                32
            } else {
                MAX_CONCURRENT_H2_STREAMS_GLOBAL
            })),
            persist_lock: Mutex::new(()),
            storage_slot: Arc::new(Semaphore::new(1)),
            poll_slots: Arc::new(Semaphore::new(2)),
            dashboard_revision: AtomicU64::new(0),
            next_conn_id: AtomicU64::new(1),
            auth_semaphore: Arc::new(Semaphore::new(cfg.argon2.auth_concurrency)),
            auth_waiting: AtomicUsize::new(0),
            shutdown_tx,
            drain: Arc::default(),
        })
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        let mut receiver = self.shutdown_tx.subscribe();
        if *receiver.borrow() {
            receiver.mark_changed();
        }
        receiver
    }

    pub fn trigger_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
        self.xhttp_sessions.close_all();
    }

    pub fn enter_task(&self) -> TaskDrainGuard {
        self.drain.active.fetch_add(1, Ordering::AcqRel);
        TaskDrainGuard {
            tracker: Arc::clone(&self.drain),
        }
    }

    pub async fn verify_admin_credentials_async(
        &self,
        peer_ip: IpAddr,
        username: &str,
        password: &str,
    ) -> Result<bool, AuthError> {
        self.verify_admin_login(peer_ip, username, password, None)
            .await
            .map(|verified| verified.is_some())
    }

    pub(crate) async fn create_admin_session(
        &self,
        peer_ip: IpAddr,
        username: &str,
        password: &str,
        totp: Option<&str>,
    ) -> Result<Option<(String, String)>, AuthError> {
        let Some(verified_hash) = self
            .verify_admin_login(peer_ip, username, password, totp)
            .await?
        else {
            return Ok(None);
        };
        // Rotation takes the write lock and clears sessions before releasing it.
        let current = self.settings.read();
        if current.admin_username != username || current.admin_password_argon2 != verified_hash {
            return Ok(None);
        }
        self.sessions
            .create_session(username)
            .map(Some)
            .map_err(AuthError::Internal)
    }

    async fn verify_admin_login(
        &self,
        peer_ip: IpAddr,
        username: &str,
        password: &str,
        totp: Option<&str>,
    ) -> Result<Option<String>, AuthError> {
        let Some(verified_hash) = self
            .check_admin_password(peer_ip, username, password)
            .await?
        else {
            return Ok(None);
        };
        if !self.verify_admin_totp(totp) {
            self.admin_rate_limiter.record_login_failure(peer_ip);
            return Ok(None);
        }
        self.admin_rate_limiter.record_login_success(peer_ip);
        Ok(Some(verified_hash))
    }

    pub(crate) async fn check_admin_password(
        &self,
        peer_ip: IpAddr,
        username: &str,
        password: &str,
    ) -> Result<Option<String>, AuthError> {
        if !self.admin_rate_limiter.check_login_allowed(peer_ip) {
            return Err(AuthError::RateLimited(
                "Too many login attempts; please wait 60 seconds".to_string(),
            ));
        }
        let (expected_user, phc) = {
            let s = self.settings.read();
            (s.admin_username.clone(), s.admin_password_argon2.clone())
        };
        let user_ok = constant_time_eq(username.as_bytes(), expected_user.as_bytes());
        let pw_ok = self
            .run_bounded_argon2(password.to_string(), phc.clone())
            .await?;
        if user_ok && pw_ok && self.settings.read().admin_password_argon2 == phc {
            Ok(Some(phc))
        } else {
            self.admin_rate_limiter.record_login_failure(peer_ip);
            Ok(None)
        }
    }

    pub async fn verify_proxy_credentials_async(
        &self,
        peer_ip: IpAddr,
        username: &str,
        password: &str,
    ) -> Result<bool, AuthError> {
        if !self.proxy_rate_limiter.check_login_allowed(peer_ip) {
            return Err(AuthError::RateLimited(
                "Proxy authentication rate limit exceeded".to_string(),
            ));
        }
        let (proxy_user, proxy_phc, fast_secret) = {
            let s = self.settings.read();
            let sec = self.proxy_client_secret.read().clone();
            (
                s.proxy_username.clone(),
                s.proxy_password_argon2.clone(),
                sec,
            )
        };
        let user_ok = constant_time_eq(username.as_bytes(), proxy_user.as_bytes());
        let pass_ok = constant_time_eq(password.as_bytes(), fast_secret.as_bytes());
        if user_ok && pass_ok {
            self.proxy_rate_limiter.record_login_success(peer_ip);
            return Ok(true);
        }

        let pw_ok = self
            .run_bounded_argon2(password.to_string(), proxy_phc)
            .await?;
        if user_ok && pw_ok {
            self.proxy_rate_limiter.record_login_success(peer_ip);
            Ok(true)
        } else {
            self.proxy_rate_limiter.record_login_failure(peer_ip);
            Ok(false)
        }
    }

    pub async fn authorize_proxy_request(
        &self,
        peer_ip: IpAddr,
        creds: Option<(&str, &str)>,
    ) -> Result<bool, AuthError> {
        Ok(self.proxy_access(peer_ip, creds).await? != ProxyAccess::Denied)
    }

    pub(crate) async fn proxy_access(
        &self,
        peer_ip: IpAddr,
        creds: Option<(&str, &str)>,
    ) -> Result<ProxyAccess, AuthError> {
        {
            let settings = self.settings.read();
            let listed = || settings.allows_ip(peer_ip);
            match settings.auth_mode {
                AuthMode::None if self.allow_open_access => return Ok(ProxyAccess::Passwordless),
                AuthMode::IpOnly | AuthMode::Either if listed() => {
                    return Ok(ProxyAccess::Passwordless);
                }
                AuthMode::None | AuthMode::IpOnly => return Ok(ProxyAccess::Denied),
                AuthMode::Dual if !listed() => return Ok(ProxyAccess::Denied),
                AuthMode::Either | AuthMode::CredentialsOnly | AuthMode::Dual => {}
            }
        }
        if let Some((user, password)) = creds
            && self
                .verify_proxy_credentials_async(peer_ip, user, password)
                .await?
        {
            Ok(ProxyAccess::Authenticated)
        } else {
            Ok(ProxyAccess::Denied)
        }
    }

    async fn run_bounded_argon2(&self, password: String, phc: String) -> Result<bool, AuthError> {
        let prev = self.auth_waiting.fetch_add(1, Ordering::AcqRel);
        let _queue_guard = AuthQueueGuard {
            counter: &self.auth_waiting,
        };
        if prev >= MAX_AUTH_WAITING_QUEUE {
            return Err(AuthError::Overloaded(
                "Authentication queue busy; try again shortly".to_string(),
            ));
        }
        let permit = Arc::clone(&self.auth_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("Auth semaphore closed".to_string()))?;
        drop(_queue_guard);
        let cfg = self.argon2_cfg;
        let pw = Zeroizing::new(password);
        let task = self.enter_task();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _task = task;
            verify_password_argon2id_bounded(pw.as_str(), &phc, &cfg)
        })
        .await
        .map_err(|e| AuthError::Internal(format!("Argon2 blocking task join error: {e}")))?
        .map_err(AuthError::Internal)
    }

    pub fn try_acquire_stream_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.stream_limiter).try_acquire_owned().ok()
    }

    pub fn track_connection(
        self: &Arc<Self>,
        peer: SocketAddr,
        proto: &str,
        username: Option<&str>,
    ) -> ConnectionGuard {
        let ip = peer_socket_ip(peer);
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let conn_bytes = Arc::new(AtomicU64::new(0));
        let ip_counters = self.matching_ip_counters(ip);
        let cancel = Arc::new(Notify::new());
        self.active_conns.insert(
            conn_id,
            ActiveSessionInfo {
                id: conn_id,
                ip,
                peer_port: peer.port(),
                protocol: proto.to_string(),
                username: username.unwrap_or("allowlist").to_string(),
                connected_at: self.uptime_string(),
                bytes: Arc::clone(&conn_bytes),
            },
        );
        ConnectionGuard {
            state: Arc::clone(self),
            conn_id,
            conn_bytes,
            ip_counters,
            cancel,
        }
    }

    pub(crate) fn retire_initial_password(&self, username: &str, password: &str) {
        if matches!(
            self.admin_origin,
            AdminCredentialOrigin::PasswordFileOverride
                | AdminCredentialOrigin::EnvironmentOverride
        ) {
            return;
        }
        let path = self.data_dir.join("initial_admin_password.txt");
        let expected = Zeroizing::new(format!(
            "Admin Username: {username}\nAdmin Password: {password}\n"
        ));
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return;
        };
        if !metadata.is_file() || metadata.len() != expected.len() as u64 {
            return;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            let actual = Zeroizing::new(bytes);
            if constant_time_eq(&actual, expected.as_bytes())
                && std::fs::remove_file(&path).is_err()
            {
                tracing::warn!(
                    "Initial credentials could not be retired. Remove the initial password file manually."
                );
            }
        }
    }

    pub(crate) async fn hash_replacement(&self, password: &str) -> Result<String, WorkerError> {
        let permit = Arc::clone(&self.auth_semaphore)
            .try_acquire_owned()
            .map_err(|_| WorkerError::Busy)?;
        let cfg = self.argon2_cfg;
        let password = Zeroizing::new(password.to_owned());
        let task = self.enter_task();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _task = task;
            hash_password_argon2id_with(&password, &cfg)
        })
        .await
        .map_err(|_| WorkerError::Stopped)?
        .map_err(|_| WorkerError::Stopped)
    }

    pub(crate) async fn run_storage<T: Send + 'static>(
        self: &Arc<Self>,
        job: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> Result<T, WorkerError> {
        let permit = Arc::clone(&self.storage_slot)
            .try_acquire_owned()
            .map_err(|_| WorkerError::Busy)?;
        let owner = Arc::clone(self);
        let task = self.enter_task();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _task = task;
            job(&owner)
        })
        .await
        .map_err(|_| WorkerError::Stopped)
    }

    pub(crate) fn commit_settings_update(
        &self,
        update: impl FnOnce(&mut PersistedSettings) -> Result<(), &'static str>,
    ) -> Result<(), SettingsUpdateError> {
        let _guard = self.persist_lock.lock();
        let settings = self.settings.upgradable_read();
        let mut next = settings.clone();
        update(&mut next).map_err(SettingsUpdateError::Invalid)?;
        let key = self.hot.read().hmac_key();
        let updated = HotConfig::with_key(&next, key);
        let membership_changed = !settings
            .authorized_ips
            .iter()
            .map(|e| &e.rule)
            .eq(next.authorized_ips.iter().map(|e| &e.rule));
        let bytes = self.total_bytes.load(Ordering::Relaxed);
        save_persisted_state(
            &self.data_dir,
            &next,
            &self.ip_traffic_snapshot(),
            self.vault_key.as_ref(),
        )
        .map_err(SettingsUpdateError::Storage)?;
        let mut settings = parking_lot::RwLockUpgradableReadGuard::upgrade(settings);
        if membership_changed {
            let keys: std::collections::HashSet<_> = next
                .authorized_ips
                .iter()
                .map(|e| e.rule.canonical_string())
                .collect();
            self.ip_traffic.retain(|key, _| keys.contains(key));
            for key in keys {
                self.ip_traffic
                    .entry(key)
                    .or_insert_with(|| Arc::new(AtomicU64::new(0)));
            }
        }
        let mut hot = self.hot.write();
        *settings = next;
        self.dashboard_revision.fetch_add(1, Ordering::Release);
        *hot = updated;
        self.last_persisted_bytes.store(bytes, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn commit_admin_password(
        &self,
        expected: &str,
        name: &str,
        hash: String,
    ) -> Result<(), String> {
        let _guard = self.persist_lock.lock();
        let settings = self.settings.upgradable_read();
        if settings.admin_password_argon2 != expected {
            return Err("Administrator credentials changed during update".into());
        }
        let mut next = settings.clone();
        if !name.is_empty() {
            next.admin_username = name.to_owned();
        }
        next.admin_password_argon2 = hash;
        save_persisted_state(
            &self.data_dir,
            &next,
            &self.ip_traffic_snapshot(),
            self.vault_key.as_ref(),
        )?;
        let mut settings = parking_lot::RwLockUpgradableReadGuard::upgrade(settings);
        *settings = next;
        self.dashboard_revision.fetch_add(1, Ordering::Release);
        self.sessions.clear_all();
        Ok(())
    }

    pub(crate) fn commit_proxy_password(
        &self,
        name: &str,
        password: &str,
        hash: String,
    ) -> Result<(), String> {
        let _guard = self.persist_lock.lock();
        let settings = self.settings.upgradable_read();
        let mut next = settings.clone();
        if !name.is_empty() {
            next.proxy_username = name.to_owned();
        }
        next.proxy_password_argon2 = hash;
        let vault = self.vault_key.as_ref();
        save_proxy_secret_file(&self.data_dir, password, vault)?;
        if let Err(e) =
            save_persisted_state(&self.data_dir, &next, &self.ip_traffic_snapshot(), vault)
        {
            save_proxy_secret_file(&self.data_dir, &self.proxy_client_secret.read(), vault)
                .map_err(|_| "Could not restore the previous credential file")?;
            return Err(e);
        }
        let mut settings = parking_lot::RwLockUpgradableReadGuard::upgrade(settings);
        *settings = next;
        self.dashboard_revision.fetch_add(1, Ordering::Release);
        *self.proxy_client_secret.write() = Zeroizing::new(password.to_owned());
        Ok(())
    }

    pub(crate) fn reset_traffic(&self) -> Result<(), String> {
        let _guard = self.persist_lock.lock();
        let settings = self.settings.read().clone();
        let total = self.total_bytes.load(Ordering::Relaxed);
        let counters: Vec<_> = self
            .active_conns
            .iter()
            .map(|e| Arc::clone(&e.bytes))
            .chain(self.ip_traffic.iter().map(|e| Arc::clone(e.value())))
            .map(|counter| {
                let old = counter.load(Ordering::Relaxed);
                (counter, old)
            })
            .collect();
        let zeroes = settings
            .authorized_ips
            .iter()
            .map(|e| (e.rule.canonical_string(), 0))
            .collect();
        save_persisted_state(&self.data_dir, &settings, &zeroes, self.vault_key.as_ref())?;
        self.total_bytes.fetch_sub(total, Ordering::Relaxed);
        for (counter, old) in counters {
            counter.fetch_sub(old, Ordering::Relaxed);
        }
        self.last_persisted_bytes.store(0, Ordering::Relaxed);
        Ok(())
    }

    pub fn persist(&self) -> Result<(), String> {
        self.persist_snapshot(true)
    }

    pub(crate) fn persist_snapshot(&self, refresh: bool) -> Result<(), String> {
        let _guard = self.persist_lock.lock();
        let s = self.settings.read().clone();
        let bytes = self.total_bytes.load(Ordering::Relaxed);
        let snap = self.ip_traffic_snapshot();
        let res = save_persisted_state(&self.data_dir, &s, &snap, self.vault_key.as_ref());
        if res.is_ok() {
            if refresh {
                self.refresh_hot_config();
            }
            self.last_persisted_bytes.store(bytes, Ordering::Relaxed);
        }
        res
    }
}

pub fn peer_socket_ip(peer: SocketAddr) -> IpAddr {
    match peer.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

impl PersistedSettings {
    pub(crate) fn allows_ip(&self, ip: IpAddr) -> bool {
        (ip.is_loopback() && self.auth_mode != AuthMode::Either)
            || self
                .authorized_ips
                .iter()
                .any(|entry| entry.rule.matches(ip))
    }
}
