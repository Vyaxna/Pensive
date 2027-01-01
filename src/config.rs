use crate::dns::{DnsResolutionMode, is_bogon_or_private_ip, sanitize_and_validate_host};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
pub const MAX_COMBINED_ARGON2_MEMORY_KIB: u32 = 131_072;
pub const DEFAULT_REALITY_DECOY: &str = "www.microsoft.com:443";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    IpOnly,
    Either,
    Dual,
    CredentialsOnly,
    None,
}
impl AuthMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ip_only" | "ip-only" | "ip" => Some(Self::IpOnly),
            "either" => Some(Self::Either),
            "dual" | "strict" | "both" => Some(Self::Dual),
            "credentials_only" | "credentials-only" | "credentials" | "password" => {
                Some(Self::CredentialsOnly)
            }
            "none" | "open" | "off" => Some(Self::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::IpOnly => "ip_only",
            Self::Either => "either",
            Self::Dual => "dual",
            Self::CredentialsOnly => "credentials_only",
            Self::None => "none",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Compact,
    Json,
}
impl LogFormat {
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compact" | "text" | "pretty" => Ok(Self::Compact),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "Invalid PARSA_LOG_FORMAT '{other}' (expected compact or json)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Json => "json",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Config {
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
    pub auth_concurrency: usize,
}
impl Default for Argon2Config {
    fn default() -> Self {
        Self {
            memory_kib: 12_288,
            time_cost: 2,
            parallelism: 1,
            auth_concurrency: 2,
        }
    }
}
impl Argon2Config {
    pub fn resolve(dotenv: &HashMap<String, String>) -> Result<Self, String> {
        let mut cfg = Self::default();
        if let Some(v) = get_env_or_dotenv("PARSA_ARGON2_MEMORY_KIB", dotenv) {
            cfg.memory_kib = v
                .parse::<u32>()
                .map_err(|_| format!("Invalid PARSA_ARGON2_MEMORY_KIB: {v}"))?;
        }
        if let Some(v) = get_env_or_dotenv("PARSA_ARGON2_TIME_COST", dotenv) {
            cfg.time_cost = v
                .parse::<u32>()
                .map_err(|_| format!("Invalid PARSA_ARGON2_TIME_COST: {v}"))?;
        }
        if let Some(v) = get_env_or_dotenv("PARSA_AUTH_CONCURRENCY", dotenv) {
            cfg.auth_concurrency = v
                .parse::<usize>()
                .map_err(|_| format!("Invalid PARSA_AUTH_CONCURRENCY: {v}"))?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(4096..=65536).contains(&self.memory_kib) {
            return Err(format!(
                "PARSA_ARGON2_MEMORY_KIB ({}) must be in 4096..=65536",
                self.memory_kib
            ));
        }
        if !(1..=10).contains(&self.time_cost) {
            return Err(format!(
                "PARSA_ARGON2_TIME_COST ({}) must be in 1..=10",
                self.time_cost
            ));
        }
        if !(1..=16).contains(&self.auth_concurrency) {
            return Err(format!(
                "PARSA_AUTH_CONCURRENCY ({}) must be in 1..=16",
                self.auth_concurrency
            ));
        }
        let combined = self
            .memory_kib
            .saturating_mul(self.auth_concurrency as u32)
            .saturating_mul(self.parallelism);
        if combined > MAX_COMBINED_ARGON2_MEMORY_KIB {
            return Err(format!(
                "Combined Argon2id memory ({combined} KiB) exceeds 131072 KiB (128 MiB) ceiling"
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidrRule {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}
impl CidrRule {
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("Empty IP/CIDR rule".to_string());
        }
        if let Some((addr_str, pref_str)) = s.split_once('/') {
            let ip: IpAddr = addr_str
                .trim()
                .parse()
                .map_err(|_| format!("Invalid IP in CIDR: {s}"))?;
            let prefix: u8 = pref_str
                .trim()
                .parse()
                .map_err(|_| format!("Invalid prefix in CIDR: {s}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 prefix > 32: {s}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    let net = u32::from(v4) & mask;
                    Ok(Self::V4 { net, mask, prefix })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 prefix > 128: {s}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    let net = u128::from(v6) & mask;
                    Ok(Self::V6 { net, mask, prefix })
                }
            }
        } else {
            let ip: IpAddr = s.parse().map_err(|_| format!("Invalid IP address: {s}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    net: u32::from(v4),
                    mask: u32::MAX,
                    prefix: 32,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    net: u128::from(v6),
                    mask: u128::MAX,
                    prefix: 128,
                }),
            }
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        match (self, canonical) {
            (Self::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }

    pub fn canonical_string(&self) -> String {
        match *self {
            Self::V4 { net, prefix, .. } => {
                let ip = Ipv4Addr::from(net);
                if prefix == 32 {
                    ip.to_string()
                } else {
                    format!("{ip}/{prefix}")
                }
            }
            Self::V6 { net, prefix, .. } => {
                let ip = Ipv6Addr::from(net);
                if prefix == 128 {
                    ip.to_string()
                } else {
                    format!("{ip}/{prefix}")
                }
            }
        }
    }
}
pub fn parse_and_validate_reality_decoy(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    let (host_part, port_part) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("Invalid PARSA_REALITY_DECOY '{trimmed}' (expected host:port)"))?;
    let port = port_part
        .parse::<u16>()
        .map_err(|_| format!("Invalid port in PARSA_REALITY_DECOY '{trimmed}'"))?;
    if port == 0 {
        return Err(format!("Invalid port 0 in PARSA_REALITY_DECOY '{trimmed}'"));
    }
    let host = sanitize_and_validate_host(host_part, port)
        .map_err(|e| format!("Invalid host in PARSA_REALITY_DECOY '{trimmed}': {e}"))?;
    if host.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "PARSA_REALITY_DECOY '{trimmed}' must specify a domain name, not an IP address"
        ));
    }
    Ok((host, port))
}
pub fn normalize_reality_decoy(raw: &str) -> Result<String, String> {
    let (host, port) = parse_and_validate_reality_decoy(raw)?;
    Ok(format!("{host}:{port}"))
}
pub fn resolve_reality_decoy_from_map(
    dotenv: &HashMap<String, String>,
) -> Result<Option<String>, String> {
    match get_env_or_dotenv("PARSA_REALITY_DECOY", dotenv) {
        Some(raw) => Ok(Some(normalize_reality_decoy(&raw)?)),
        None => Ok(None),
    }
}
redact_debug!(AppConfig);
#[derive(Clone)]
pub struct AppConfig {
    pub port: u16,
    pub data_dir: PathBuf,
    pub auth_mode_override: Option<AuthMode>,
    pub allow_open_access: bool,
    pub allow_private_targets: bool,
    pub tls_strict_256bit: bool,
    pub admin_username_override: Option<String>,
    pub admin_password_override: Option<Zeroizing<String>>,
    pub proxy_username_override: Option<String>,
    pub proxy_password_override: Option<Zeroizing<String>>,
    pub password_file_used: bool,
    pub public_host_override: Option<String>,
    pub panel_proxy: Option<(IpAddr, String)>,
    pub panel_https_host: Option<String>,
    pub cookie_secure: bool,
    pub master_key: Option<Zeroizing<String>>,
    pub admin_totp_secret: Option<Zeroizing<String>>,
    pub dns_mode: DnsResolutionMode,
    pub log_format: LogFormat,
    pub low_resource: bool,
    pub download_kib_per_sec: u32,
    pub worker_threads: usize,
    pub argon2: Argon2Config,
}
#[derive(Default)]
struct StartupArgs {
    port: Option<u16>,
    data_dir: Option<PathBuf>,
    password_file: Option<PathBuf>,
    auth_mode: Option<AuthMode>,
    allow_open: bool,
}

impl StartupArgs {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut result = Self::default();
        let mut values = args.iter().skip(1).map(String::as_str);
        while let Some(flag) = values.next() {
            let mut value = || {
                values
                    .next()
                    .ok_or_else(|| format!("Missing value for {flag}"))
            };
            match flag {
                "--port" => {
                    result.port = Some(
                        value()?
                            .parse::<std::num::NonZeroU16>()
                            .map_err(|_| "Invalid --port")?
                            .get(),
                    )
                }
                "--data-dir" => result.data_dir = Some(Self::path(value()?)?),
                "--password-file" => result.password_file = Some(Self::path(value()?)?),
                "--auth-mode" => {
                    result.auth_mode = Some(AuthMode::parse(value()?).ok_or("Invalid --auth-mode")?)
                }
                "--allow-open-access" => result.allow_open = true,
                "--healthcheck" | "--self-test" => (),
                _ => return Err("Unknown or incomplete startup argument".into()),
            }
        }
        Ok(result)
    }

    fn path(value: &str) -> Result<PathBuf, String> {
        if value.trim().is_empty() || value.starts_with("--") || value.contains('\0') {
            return Err("Missing or invalid path argument".into());
        }
        Ok(PathBuf::from(value))
    }
}

struct CredentialInputs {
    admin_username_override: Option<String>,
    admin_password_override: Option<Zeroizing<String>>,
    proxy_username_override: Option<String>,
    proxy_password_override: Option<Zeroizing<String>>,
    password_file_used: bool,
}
impl CredentialInputs {
    fn resolve(file: Option<PathBuf>, dotenv: &HashMap<String, String>) -> Result<Self, String> {
        let mut admin_username_override = get_env_or_dotenv("PARSA_ADMIN_USERNAME", dotenv);
        let mut admin_password_override =
            get_env_or_dotenv("PARSA_ADMIN_PASSWORD", dotenv).map(Zeroizing::new);
        let mut proxy_username_override = get_env_or_dotenv("PARSA_PROXY_USERNAME", dotenv);
        let mut proxy_password_override =
            get_env_or_dotenv("PARSA_PROXY_PASSWORD", dotenv).map(Zeroizing::new);
        let mut password_file_used = false;

        let pw_file =
            file.or_else(|| get_env_or_dotenv("PARSA_PASSWORD_FILE", dotenv).map(PathBuf::from));
        if let Some(ref path) = pw_file {
            let parsed = parse_password_file(path)?;
            password_file_used = true;
            if let Some((u, p)) = parsed.admin {
                if !u.is_empty() {
                    admin_username_override = Some(u);
                }
                admin_password_override = Some(p);
            }
            if let Some((u, p)) = parsed.proxy {
                if !u.is_empty() {
                    proxy_username_override = Some(u);
                }
                proxy_password_override = Some(p);
            }
        }

        for password in [
            admin_password_override.as_ref(),
            proxy_password_override.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_new_password(password)?;
        }
        for name in [
            admin_username_override.as_deref(),
            proxy_username_override.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_account_name(name)?;
        }
        Ok(Self {
            admin_username_override,
            admin_password_override,
            proxy_username_override,
            proxy_password_override,
            password_file_used,
        })
    }
}

impl AppConfig {
    pub fn resolve_reality_decoy_override(&self) -> Result<Option<String>, String> {
        let dotenv = load_dotenv_map(&self.data_dir);
        resolve_reality_decoy_from_map(&dotenv)
    }

    pub fn from_args_and_env(args: &[String]) -> Result<Self, String> {
        let cli = StartupArgs::parse(args)?;
        let bootstrap_dotenv = load_dotenv_map(Path::new("./data"));
        let data_dir = cli
            .data_dir
            .or_else(|| get_env_or_dotenv("DATA_DIR", &bootstrap_dotenv).map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("./data"));

        let dotenv = load_dotenv_map(&data_dir);
        let low_resource =
            parse_bool_env("PARSA_LOW_RESOURCE", &dotenv, crate::resources::detect())?;
        let download_kib_per_sec = match get_env_or_dotenv("PARSA_DOWNLOAD_KIB_PER_SEC", &dotenv) {
            None if low_resource => 2048,
            None => 0,
            Some(raw) => match raw.trim().parse::<u32>() {
                Ok(n @ (0 | 64..=1_048_576)) => n,
                _ => return Err("PARSA_DOWNLOAD_KIB_PER_SEC must be 0 or 64..=1048576".into()),
            },
        };
        let mut argon2 = Argon2Config::resolve(&dotenv)?;
        if low_resource {
            argon2.auth_concurrency = 1;
        }

        let port = match cli.port {
            Some(p) => p,
            None => resolve_port_from_env(&dotenv)?.unwrap_or(25662),
        };

        let allow_open_access =
            cli.allow_open || parse_bool_env("PARSA_ALLOW_OPEN_ACCESS", &dotenv, false)?;

        let auth_mode_override = match cli.auth_mode {
            Some(m) => Some(m),
            None => match get_env_or_dotenv("PARSA_AUTH_MODE", &dotenv) {
                Some(v) => Some(AuthMode::parse(&v).ok_or_else(|| {
                    format!(
                        "Invalid PARSA_AUTH_MODE '{v}' \
                     (expected ip_only, either, dual, credentials_only, or none)"
                    )
                })?),
                None => None,
            },
        };

        if auth_mode_override == Some(AuthMode::None) && !allow_open_access {
            return Err(
                "AuthMode 'none' (open proxy) requires explicit confirmation via \
             PARSA_ALLOW_OPEN_ACCESS=true or --allow-open-access"
                    .to_string(),
            );
        }

        let allow_private_targets = parse_bool_env("PARSA_ALLOW_PRIVATE_TARGETS", &dotenv, false)?;
        let tls_strict_256bit = parse_bool_env("PARSA_TLS_STRICT_256BIT", &dotenv, false)?;

        let CredentialInputs {
            admin_username_override,
            admin_password_override,
            proxy_username_override,
            proxy_password_override,
            password_file_used,
        } = CredentialInputs::resolve(cli.password_file, &dotenv)?;
        let public_host_override = get_env_or_dotenv("PUBLIC_DOMAIN", &dotenv)
            .or_else(|| get_env_or_dotenv("PUBLIC_SERVER_IP", &dotenv))
            .or_else(|| {
                get_env_or_dotenv("SERVER_IP", &dotenv)
                    .filter(|h| !h.parse::<IpAddr>().is_ok_and(is_bogon_or_private_ip))
            });
        if let Some(ref h) = public_host_override {
            sanitize_and_validate_host(h, port)
                .map_err(|e| format!("Invalid public host override '{h}': {e}"))?;
        }
        let _ = resolve_reality_decoy_from_map(&dotenv)?;

        let panel_proxy = get_env_or_dotenv("PARSA_PANEL_PROXY_IP", &dotenv)
            .map(|value| {
                let host = get_env_or_dotenv("PUBLIC_DOMAIN", &dotenv)
                    .ok_or("PARSA_PANEL_PROXY_IP requires PUBLIC_DOMAIN")?;
                let ip = value
                    .parse::<IpAddr>()
                    .map_err(|_| "Invalid PARSA_PANEL_PROXY_IP")?
                    .to_canonical();
                if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
                    return Err("Expected one non-loopback proxy address");
                }
                Ok((ip, host))
            })
            .transpose()?;
        let cookie_secure = parse_bool_env("PARSA_COOKIE_SECURE", &dotenv, true)?;
        let panel_https_host =
            get_env_or_dotenv("PARSA_PANEL_HTTPS_HOST", &dotenv).map(|s| s.to_ascii_lowercase());
        if let Some(host) = &panel_https_host {
            if panel_proxy.is_some() || !cookie_secure {
                return Err(
                    "Panel HTTPS discovery requires secure cookies and no fixed proxy IP".into(),
                );
            }
            if sanitize_and_validate_host(host, 443).as_ref().ok() != Some(host)
                || !host.contains('.')
                || host.contains('_')
                || host.parse::<IpAddr>().is_ok()
            {
                return Err("PARSA_PANEL_HTTPS_HOST must be a bare DNS name".into());
            }
        }
        let master_key = get_env_or_dotenv("PARSA_MASTER_KEY", &dotenv).map(Zeroizing::new);
        let admin_totp_secret =
            get_env_or_dotenv("PARSA_ADMIN_TOTP_SECRET", &dotenv).map(Zeroizing::new);

        let dns_mode = match get_env_or_dotenv("PARSA_DNS_MODE", &dotenv) {
            Some(v) => DnsResolutionMode::parse_strict(&v)?,
            None => DnsResolutionMode::DotWithFallback,
        };
        let log_format = match get_env_or_dotenv("PARSA_LOG_FORMAT", &dotenv) {
            Some(v) => LogFormat::parse_strict(&v)?,
            None => LogFormat::Compact,
        };
        let worker_threads = resolve_worker_threads(&dotenv)?;

        Ok(Self {
            port,
            data_dir,
            auth_mode_override,
            allow_open_access,
            allow_private_targets,
            tls_strict_256bit,
            admin_username_override,
            admin_password_override,
            proxy_username_override,
            proxy_password_override,
            password_file_used,
            public_host_override,
            panel_proxy,
            panel_https_host,
            cookie_secure,
            master_key,
            admin_totp_secret,
            dns_mode,
            log_format,
            low_resource,
            download_kib_per_sec,
            worker_threads: if low_resource { 1 } else { worker_threads },
            argon2,
        })
    }
}
fn parse_bool_env(
    key: &str,
    dotenv: &HashMap<String, String>,
    default: bool,
) -> Result<bool, String> {
    let Some(raw) = get_env_or_dotenv(key, dotenv) else {
        return Ok(default);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "Invalid boolean for {key}: '{other}' (expected true/false/1/0)"
        )),
    }
}
fn resolve_worker_threads(dotenv: &HashMap<String, String>) -> Result<usize, String> {
    if let Some(raw) = get_env_or_dotenv("TOKIO_WORKER_THREADS", dotenv) {
        let parsed = raw
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("Invalid TOKIO_WORKER_THREADS: '{raw}'"))?;
        if !(1..=32).contains(&parsed) {
            return Err(format!("TOKIO_WORKER_THREADS ({parsed}) must be in 1..=32"));
        }
        return Ok(parsed);
    }
    Ok(std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 2))
        .unwrap_or(2))
}
pub(crate) fn validate_new_password(value: &str) -> Result<(), &'static str> {
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err("Passwords cannot contain control characters or start or end with whitespace");
    }
    if value.len() > 255 || value.chars().count() < 12 {
        return Err("Use at least 12 characters and at most 255 UTF-8 bytes");
    }
    Ok(())
}

pub(crate) fn validate_account_name(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > 255
        || value.contains(':')
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err("Invalid account name");
    }
    Ok(())
}

struct ParsedPasswordFile {
    admin: Option<(String, Zeroizing<String>)>,
    proxy: Option<(String, Zeroizing<String>)>,
}
fn parse_password_file(path: &Path) -> Result<ParsedPasswordFile, String> {
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read password file {}: {e}", path.display()))?,
    );
    let mut admin = None;
    let mut proxy = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("admin=") {
            if admin.is_some() {
                return Err("Duplicate admin entry in password file".into());
            }
            let (u, p) = rest.split_once(':').unwrap_or(("Parsa", rest));
            admin = Some((u.trim().to_string(), Zeroizing::new(p.trim().to_string())));
        } else if let Some(rest) = trimmed.strip_prefix("proxy=") {
            if proxy.is_some() {
                return Err("Duplicate proxy entry in password file".into());
            }
            let (u, p) = rest.split_once(':').unwrap_or(("Parsa", rest));
            proxy = Some((u.trim().to_string(), Zeroizing::new(p.trim().to_string())));
        } else {
            return Err("Unrecognized field in password file".into());
        }
    }
    if admin.is_none() && proxy.is_none() {
        return Err("No credentials in password file".into());
    }
    Ok(ParsedPasswordFile { admin, proxy })
}
fn resolve_port_from_env(dotenv: &HashMap<String, String>) -> Result<Option<u16>, String> {
    const KEYS: &[&str] = &["SERVER_PORT", "PORT", "APP_PORT", "WEB_PORT", "PARSA_PORT"];
    for k in KEYS {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                let p = t
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid {k}: '{t}'"))?;
                if p == 0 {
                    return Err(format!("{k} must be in 1..=65535"));
                }
                return Ok(Some(p));
            }
        }
    }
    for k in KEYS {
        if let Some(v) = dotenv.get(*k) {
            let t = v.trim();
            if !t.is_empty() {
                let p = t
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid {k} in .env: '{t}'"))?;
                if p == 0 {
                    return Err(format!("{k} in .env must be in 1..=65535"));
                }
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}
pub fn get_env_or_dotenv(key: &str, dotenv: &HashMap<String, String>) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    dotenv.get(key).and_then(|v| {
        let t = v.trim();
        (!t.is_empty()).then(|| t.to_string())
    })
}
pub fn load_dotenv_map(data_dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut candidates = vec![PathBuf::from("./.env")];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        candidates.push(parent.join(".env"));
    }
    candidates.push(data_dir.join(".env"));

    for path in candidates {
        if let Ok(content) = std::fs::read_to_string(&path) {
            for line in content.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let t = t.strip_prefix("export ").unwrap_or(t);
                if let Some((k, v)) = t.split_once('=') {
                    let key = k.trim().to_string();
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    map.entry(key).or_insert(val);
                }
            }
        }
    }
    map
}
