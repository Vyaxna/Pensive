use crate::dns_cache::{global_dns_cache, resolve_quad9_dot_pooled};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;
pub const QUAD9_DOT_ADDR: &str = "9.9.9.9:853";
pub const QUAD9_SNI: &str = "dns.quad9.net";
pub const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DOT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const SYSTEM_DNS_CACHE_TTL_SECS: u32 = 60;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    PolicyViolation(String),
    Protocol(String),
}
impl std::fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyViolation(m) | Self::Protocol(m) => write!(f, "{m}"),
        }
    }
}
const DNS_MODE_UNSET: u8 = 0;
const DNS_MODE_DOT_FALLBACK: u8 = 1;
const DNS_MODE_DOT_ONLY: u8 = 2;
const DNS_MODE_SYSTEM_ONLY: u8 = 3;
static ACTIVE_DNS_MODE: AtomicU8 = AtomicU8::new(DNS_MODE_UNSET);
static ACTIVE_DNS_TLS_STRICT: AtomicBool = AtomicBool::new(false);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsResolutionMode {
    DotWithFallback,
    DotOnly,
    SystemOnly,
}
impl DnsResolutionMode {
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dot_fallback" | "dot-fallback" | "dot" | "default" => Ok(Self::DotWithFallback),
            "dot_only" | "dot-only" | "strict_dot" => Ok(Self::DotOnly),
            "system" | "system_only" | "system-only" | "local" => Ok(Self::SystemOnly),
            other => Err(format!(
                "Invalid PARSA_DNS_MODE '{other}' (expected dot_fallback, dot_only, or system)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DotWithFallback => "dot_fallback",
            Self::DotOnly => "dot_only",
            Self::SystemOnly => "system",
        }
    }
}
pub fn set_runtime_dns_config(mode: DnsResolutionMode, tls_strict_256bit: bool) {
    let encoded = match mode {
        DnsResolutionMode::DotWithFallback => DNS_MODE_DOT_FALLBACK,
        DnsResolutionMode::DotOnly => DNS_MODE_DOT_ONLY,
        DnsResolutionMode::SystemOnly => DNS_MODE_SYSTEM_ONLY,
    };
    ACTIVE_DNS_MODE.store(encoded, Ordering::Release);
    ACTIVE_DNS_TLS_STRICT.store(tls_strict_256bit, Ordering::Release);
}
pub fn configured_dns_mode() -> DnsResolutionMode {
    match ACTIVE_DNS_MODE.load(Ordering::Acquire) {
        DNS_MODE_DOT_FALLBACK => DnsResolutionMode::DotWithFallback,
        DNS_MODE_DOT_ONLY => DnsResolutionMode::DotOnly,
        DNS_MODE_SYSTEM_ONLY => DnsResolutionMode::SystemOnly,
        _ => match std::env::var("PARSA_DNS_MODE") {
            Ok(v) if !v.trim().is_empty() => {
                DnsResolutionMode::parse_strict(&v).unwrap_or(DnsResolutionMode::DotWithFallback)
            }
            _ => DnsResolutionMode::DotWithFallback,
        },
    }
}
pub fn configured_tls_strict_256bit() -> bool {
    ACTIVE_DNS_TLS_STRICT.load(Ordering::Acquire)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundPolicy {
    StrictPublicOnly,
    AllowPrivateDestinations,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionError {
    InvalidTarget(String),
    BlockedByPolicy(String),
    DnsFailed(String),
}
impl std::fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(m) => write!(f, "Invalid target: {m}"),
            Self::BlockedByPolicy(m) => write!(f, "Blocked by outbound security policy: {m}"),
            Self::DnsFailed(m) => write!(f, "DNS resolution failed: {m}"),
        }
    }
}
pub fn is_bogon_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_bogon_v4(v4),
        IpAddr::V6(v6) => is_bogon_v6(v6),
    }
}
fn is_bogon_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] >= 240)
}
fn is_bogon_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_bogon_v4(v4);
    }
    let segs = v6.segments();
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        if segs[6] == 0 && (segs[7] == 0 || segs[7] == 1) {
            return true;
        }
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xFF) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xFF) as u8,
        );
        return is_bogon_v4(embedded);
    }
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
            let embedded = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xFF) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xFF) as u8,
            );
            return is_bogon_v4(embedded);
        }
        return true;
    }
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xFF) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xFF) as u8,
        );
        return is_bogon_v4(embedded);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xFE00) == 0xFC00
        || (segs[0] & 0xFFC0) == 0xFE80
        || (segs[0] & 0xFFC0) == 0xFEC0
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
        || (segs[0] == 0x2001 && segs[1] == 0x0DB8)
}
pub fn is_ip_allowed_by_policy(ip: IpAddr, policy: OutboundPolicy) -> bool {
    match policy {
        OutboundPolicy::StrictPublicOnly => !is_bogon_or_private_ip(ip),
        OutboundPolicy::AllowPrivateDestinations => match ip {
            IpAddr::V4(v4) => {
                !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && v4.octets()[0] != 0
            }
            IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
        },
    }
}
pub fn sanitize_and_validate_host(host: &str, port: u16) -> Result<String, ResolutionError> {
    if port == 0 {
        return Err(ResolutionError::InvalidTarget(
            "Port 0 is forbidden".to_string(),
        ));
    }
    let trimmed = host.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let cleaned = stripped.trim_end_matches('.');
    if cleaned.is_empty() || cleaned.len() > 253 {
        return Err(ResolutionError::InvalidTarget(
            "Empty or oversized hostname".to_string(),
        ));
    }
    if cleaned.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b'%')
    }) {
        return Err(ResolutionError::InvalidTarget(
            "Hostname contains forbidden characters".to_string(),
        ));
    }

    if cleaned.parse::<IpAddr>().is_ok() {
        return Ok(cleaned.to_string());
    }

    if is_obfuscated_numeric_host(cleaned) {
        return Err(ResolutionError::BlockedByPolicy(format!(
            "Obfuscated numeric host rejected: {cleaned}"
        )));
    }

    for label in cleaned.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ResolutionError::InvalidTarget(format!(
                "Invalid DNS label in host: {cleaned}"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ResolutionError::InvalidTarget(format!(
                "DNS label cannot start or end with hyphen: {cleaned}"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ResolutionError::InvalidTarget(format!(
                "Invalid character in DNS label: {cleaned}"
            )));
        }
    }

    Ok(cleaned.to_ascii_lowercase())
}
fn is_obfuscated_numeric_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if (lower.starts_with("0x")
        && lower.len() > 2
        && lower[2..].bytes().all(|b| b.is_ascii_hexdigit()))
        || lower.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    let parts: Vec<&str> = lower.split('.').collect();
    (2..=4).contains(&parts.len())
        && parts.iter().all(|p| {
            !p.is_empty()
                && ((p.starts_with("0x")
                    && p.len() > 2
                    && p[2..].bytes().all(|b| b.is_ascii_hexdigit()))
                    || p.bytes().all(|b| b.is_ascii_digit()))
        })
}
pub fn is_forbidden_hostname_for_policy(host: &str, policy: OutboundPolicy) -> bool {
    if policy == OutboundPolicy::AllowPrivateDestinations {
        return false;
    }
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower == "metadata.google.internal"
}
pub fn validate_resolved_addrs(
    addrs: Vec<SocketAddr>,
    policy: OutboundPolicy,
) -> Result<Vec<SocketAddr>, ResolutionError> {
    if addrs.is_empty() {
        return Err(ResolutionError::DnsFailed(
            "DNS resolution returned no addresses".to_string(),
        ));
    }
    for sa in &addrs {
        if !is_ip_allowed_by_policy(sa.ip(), policy) {
            return Err(ResolutionError::BlockedByPolicy(format!(
                "Resolved address {} is prohibited by outbound policy",
                sa.ip()
            )));
        }
    }
    Ok(addrs)
}
pub async fn resolve_and_validate(
    host: &str,
    port: u16,
    policy: OutboundPolicy,
) -> Result<Vec<SocketAddr>, ResolutionError> {
    let cleaned = sanitize_and_validate_host(host, port)?;
    if is_forbidden_hostname_for_policy(&cleaned, policy) {
        return Err(ResolutionError::BlockedByPolicy(format!(
            "Hostname '{cleaned}' is prohibited"
        )));
    }

    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return validate_resolved_addrs(vec![SocketAddr::new(ip, port)], policy);
    }

    let mode = configured_dns_mode();
    let strict_tls = configured_tls_strict_256bit();
    let dot = resolve_quad9_dot_pooled(&cleaned, strict_tls);
    let system = async {
        let lookup = tokio::time::timeout(
            DNS_RESOLVE_TIMEOUT,
            tokio::net::lookup_host((cleaned.as_str(), port)),
        )
        .await
        .map_err(|_| ResolutionError::DnsFailed(format!("DNS lookup timed out for {cleaned}")))?
        .map_err(|e| ResolutionError::DnsFailed(format!("DNS lookup failed for {cleaned}: {e}")))?;
        Ok(lookup.map(|sa| sa.ip()).collect())
    };
    resolve_hostname(&cleaned, port, policy, (mode, strict_tls), dot, system).await
}

async fn resolve_hostname(
    host: &str,
    port: u16,
    policy: OutboundPolicy,
    config: (DnsResolutionMode, bool),
    dot: impl Future<Output = Result<(Vec<IpAddr>, u32), DnsWireError>>,
    system: impl Future<Output = Result<Vec<IpAddr>, ResolutionError>>,
) -> Result<Vec<SocketAddr>, ResolutionError> {
    let (mode, strict_tls) = config;
    if mode == DnsResolutionMode::DotOnly
        && is_forbidden_hostname_for_policy(host, OutboundPolicy::StrictPublicOnly)
    {
        return Err(ResolutionError::BlockedByPolicy(
            "Local names are unavailable in strict DNS-over-TLS mode".into(),
        ));
    }
    let use_dot = mode == DnsResolutionMode::DotOnly
        || (mode == DnsResolutionMode::DotWithFallback
            && policy == OutboundPolicy::StrictPublicOnly);
    let cache = global_dns_cache();
    let key = if use_dot {
        format!("{}:{strict_tls}:{host}", mode.as_str())
    } else {
        host.to_owned()
    };
    let validate = |ips: &[IpAddr]| {
        validate_resolved_addrs(
            ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect(),
            policy,
        )
    };
    if let Some(ips) = cache.get(&key) {
        return validate(&ips);
    }
    let (ips, ttl) = if use_dot {
        match dot.await {
            Ok((ips, ttl)) if !ips.is_empty() => (ips, ttl),
            Err(DnsWireError::PolicyViolation(m)) => {
                return Err(ResolutionError::BlockedByPolicy(m));
            }
            Err(DnsWireError::Protocol(e)) if mode == DnsResolutionMode::DotOnly => {
                return Err(ResolutionError::DnsFailed(e));
            }
            Ok(_) if mode == DnsResolutionMode::DotOnly => {
                return Err(ResolutionError::DnsFailed(
                    "DNS-over-TLS returned no addresses".into(),
                ));
            }
            _ => (system.await?, SYSTEM_DNS_CACHE_TTL_SECS),
        }
    } else {
        (system.await?, SYSTEM_DNS_CACHE_TTL_SECS)
    };
    let result = validate(&ips)?;
    cache.insert(key, ips, ttl);
    Ok(result)
}
pub fn build_dns_query(domain: &str, qtype: u16, tx_id: u16) -> Result<Vec<u8>, String> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Invalid DNS domain length".to_string());
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err("Invalid DNS label length".to_string());
        }
        pkt.push(lb.len() as u8);
        pkt.extend_from_slice(lb);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Ok(pkt)
}
pub fn parse_dns_response_with_ttl(
    pkt: &[u8],
    expected_tx_id: Option<u16>,
    policy: OutboundPolicy,
) -> Result<(Vec<IpAddr>, Option<u32>), DnsWireError> {
    if pkt.len() < 12 {
        return Err(DnsWireError::Protocol(
            "DNS response shorter than 12-byte header".to_string(),
        ));
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if let Some(exp) = expected_tx_id
        && tx_id != exp
    {
        return Err(DnsWireError::Protocol(
            "DNS response transaction ID mismatch".to_string(),
        ));
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err(DnsWireError::Protocol(
            "DNS packet is not a response".to_string(),
        ));
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(DnsWireError::Protocol(format!(
            "DNS server returned error RCODE={rcode}"
        )));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount.min(16) {
        pos = skip_dns_name(pkt, pos).map_err(DnsWireError::Protocol)?;
        if pos + 4 > pkt.len() {
            return Err(DnsWireError::Protocol(
                "Truncated DNS question section".to_string(),
            ));
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount.min(64) {
        pos = skip_dns_name(pkt, pos).map_err(DnsWireError::Protocol)?;
        if pos + 10 > pkt.len() {
            return Err(DnsWireError::Protocol(
                "Truncated DNS resource record header".to_string(),
            ));
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rr_ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return Err(DnsWireError::Protocol("Truncated DNS RDATA".to_string()));
        }
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            if !is_ip_allowed_by_policy(ip, policy) {
                return Err(DnsWireError::PolicyViolation(format!(
                    "DNS response contained prohibited IPv4 address: {ip}"
                )));
            }
            min_ttl = Some(min_ttl.map_or(rr_ttl, |cur| cur.min(rr_ttl)));
            ips.push(ip);
        } else if rtype == 28 && rdlen == 16 {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(rdata);
            let ip = IpAddr::V6(Ipv6Addr::from(raw));
            if !is_ip_allowed_by_policy(ip, policy) {
                return Err(DnsWireError::PolicyViolation(format!(
                    "DNS response contained prohibited IPv6 address: {ip}"
                )));
            }
            min_ttl = Some(min_ttl.map_or(rr_ttl, |cur| cur.min(rr_ttl)));
            ips.push(ip);
        }
    }
    Ok((ips, min_ttl))
}
pub fn parse_dns_response_ips_checked(
    pkt: &[u8],
    expected_tx_id: Option<u16>,
    policy: OutboundPolicy,
) -> Result<Vec<IpAddr>, String> {
    parse_dns_response_with_ttl(pkt, expected_tx_id, policy)
        .map(|(ips, _)| ips)
        .map_err(|e| e.to_string())
}
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() {
            return Err("DNS name out of bounds".to_string());
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err("Truncated DNS compression pointer".to_string());
            }
            return Ok(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return Err("Invalid DNS label prefix bits".to_string());
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name label count exceeded".to_string());
        }
    }
}
pub async fn resolve_quad9_dot(domain: &str, strict_256bit: bool) -> Result<Vec<IpAddr>, String> {
    resolve_quad9_dot_pooled(domain, strict_256bit)
        .await
        .map(|(ips, _)| ips)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod resolution_tests {
    use super::*;
    use std::future::ready;

    async fn unused_system() -> Result<Vec<IpAddr>, ResolutionError> {
        panic!("unexpected system DNS query")
    }

    async fn unused_dot() -> Result<(Vec<IpAddr>, u32), DnsWireError> {
        panic!("unexpected DNS-over-TLS query")
    }

    #[tokio::test]
    async fn strict_dns_ignores_system_cache_and_never_falls_back() {
        let local = OutboundPolicy::AllowPrivateDestinations;
        let strict = (DnsResolutionMode::DotOnly, false);
        let name = "resolver-policy.test";
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let system = (DnsResolutionMode::SystemOnly, false);
        let first = resolve_hostname(name, 70, local, system, unused_dot(), ready(Ok(vec![ip])))
            .await
            .unwrap();
        assert_eq!(first, [SocketAddr::new(ip, 70)]);
        let cached = resolve_hostname(name, 71, local, system, unused_dot(), unused_system())
            .await
            .unwrap();
        assert_eq!(cached, [SocketAddr::new(ip, 71)]);
        for result in [
            Ok((vec![], 30)),
            Err(DnsWireError::Protocol("offline".into())),
        ] {
            let error =
                resolve_hostname(name, 72, local, strict, ready(result), unused_system()).await;
            assert!(matches!(error, Err(ResolutionError::DnsFailed(_))));
        }
        let local_name = resolve_hostname(
            "localhost",
            73,
            local,
            strict,
            unused_dot(),
            unused_system(),
        )
        .await;
        assert!(matches!(
            local_name,
            Err(ResolutionError::BlockedByPolicy(_))
        ));
        let denied = resolve_hostname(
            name,
            74,
            OutboundPolicy::StrictPublicOnly,
            system,
            unused_dot(),
            unused_system(),
        )
        .await;
        assert!(matches!(denied, Err(ResolutionError::BlockedByPolicy(_))));
    }

    #[tokio::test]
    async fn fallback_respects_policy_and_cache_context() {
        let name = "resolver-fallback.test";
        let public = OutboundPolicy::StrictPublicOnly;
        let fallback = (DnsResolutionMode::DotWithFallback, false);
        let blocked = ready(Err(DnsWireError::PolicyViolation("disallowed".into())));
        assert!(matches!(
            resolve_hostname(name, 80, public, fallback, blocked, unused_system()).await,
            Err(ResolutionError::BlockedByPolicy(_))
        ));
        let first = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let next = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        let unavailable = ready(Err(DnsWireError::Protocol("offline".into())));
        let answer = resolve_hostname(
            name,
            81,
            public,
            fallback,
            unavailable,
            ready(Ok(vec![first])),
        )
        .await
        .unwrap();
        assert_eq!(answer, [SocketAddr::new(first, 81)]);
        let strict = (DnsResolutionMode::DotOnly, true);
        let answer = resolve_hostname(
            name,
            82,
            public,
            strict,
            ready(Ok((vec![next], 30))),
            unused_system(),
        )
        .await
        .unwrap();
        assert_eq!(answer, [SocketAddr::new(next, 82)]);
        let other = (DnsResolutionMode::DotOnly, false);
        assert!(matches!(
            resolve_hostname(
                name,
                83,
                public,
                other,
                ready(Ok((vec![], 30))),
                unused_system()
            )
            .await,
            Err(ResolutionError::DnsFailed(_))
        ));
    }
}
