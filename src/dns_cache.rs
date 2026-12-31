use crate::crypto::{cached_tls_client_config, fill_random};
use crate::dns::{
    DOT_CONNECT_TIMEOUT, DnsWireError, OutboundPolicy, QUAD9_DOT_ADDR, QUAD9_SNI, build_dns_query,
    parse_dns_response_with_ttl,
};
use crate::tls_io::{CraftTlsConnector, CraftTlsStream};
use rustls_pki_types::ServerName;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

pub const MAX_DNS_CACHE_ENTRIES: usize = 4096;
pub const MIN_DNS_TTL_SECS: u32 = 30;
pub const MAX_DNS_TTL_SECS: u32 = 300;
const DOT_IDLE_MAX_AGE: Duration = Duration::from_secs(25);

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
    inserted_at: Instant,
}

#[derive(Default)]
struct CacheEntries {
    answers: HashMap<Arc<str>, CachedDnsEntry>,
    by_expiry: BTreeSet<(Instant, Arc<str>)>,
    by_insertion: BTreeSet<(Instant, Arc<str>)>,
}

impl CacheEntries {
    fn remove(&mut self, host: &str) {
        if let Some((key, entry)) = self.answers.remove_entry(host) {
            self.by_expiry.remove(&(entry.expires_at, key.clone()));
            self.by_insertion.remove(&(entry.inserted_at, key));
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((expiry, key)) = self.by_expiry.first() {
            if *expiry > now {
                break;
            }
            let key = key.clone();
            self.remove(&key);
        }
    }

    fn insert(&mut self, host: String, ips: Vec<IpAddr>, ttl_secs: u32, now: Instant) {
        if let Some(previous) = self.answers.get(host.as_str()) {
            if previous.inserted_at > now {
                return;
            }
            self.remove(&host);
        }
        if self.answers.len() >= MAX_DNS_CACHE_ENTRIES {
            self.prune(now);
            if self.answers.len() >= MAX_DNS_CACHE_ENTRIES
                && let Some((_, key)) = self.by_insertion.first()
            {
                let key = key.clone();
                self.remove(&key);
            }
        }
        let ttl = ttl_secs.clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS);
        let expires_at = now + Duration::from_secs(u64::from(ttl));
        let key: Arc<str> = host.into();
        self.by_expiry.insert((expires_at, key.clone()));
        self.by_insertion.insert((now, key.clone()));
        self.answers.insert(
            key,
            CachedDnsEntry {
                ips,
                expires_at,
                inserted_at: now,
            },
        );
    }
}

#[derive(Default)]
pub struct DnsCache {
    entries: parking_lot::RwLock<CacheEntries>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.get_at(host, Instant::now())
    }

    pub fn get_at(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let entries = self.entries.read();
        if let Some(entry) = entries.answers.get(host) {
            if now < entry.expires_at {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(entry.ips.clone());
            }
            drop(entries);
            let mut entries = self.entries.write();
            if entries
                .answers
                .get(host)
                .is_some_and(|entry| now >= entry.expires_at)
            {
                entries.remove(host);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    pub fn insert(&self, host: String, ips: Vec<IpAddr>, ttl_secs: u32) {
        self.insert_at(host, ips, ttl_secs, Instant::now());
    }

    pub fn insert_at(&self, host: String, ips: Vec<IpAddr>, ttl_secs: u32, now: Instant) {
        if !ips.is_empty() {
            self.entries.write().insert(host, ips, ttl_secs, now);
        }
    }

    pub fn prune_expired(&self) {
        self.prune_expired_at(Instant::now());
    }

    pub fn prune_expired_at(&self, now: Instant) {
        self.entries.write().prune(now);
    }

    pub fn stats(&self) -> (u64, u64, usize) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.entries.read().answers.len(),
        )
    }
}

static GLOBAL_DNS_CACHE: OnceLock<DnsCache> = OnceLock::new();

pub fn global_dns_cache() -> &'static DnsCache {
    GLOBAL_DNS_CACHE.get_or_init(DnsCache::new)
}

pub fn prune_global_dns_cache() {
    if let Some(cache) = GLOBAL_DNS_CACHE.get() {
        cache.prune_expired();
    }
}

struct PooledDotConn {
    stream: CraftTlsStream<TcpStream>,
    last_used: Instant,
}

static DOT_POOL_DEFAULT: OnceLock<Mutex<Option<PooledDotConn>>> = OnceLock::new();
static DOT_POOL_STRICT: OnceLock<Mutex<Option<PooledDotConn>>> = OnceLock::new();

fn dot_pool(strict_256bit: bool) -> &'static Mutex<Option<PooledDotConn>> {
    let cell = if strict_256bit {
        &DOT_POOL_STRICT
    } else {
        &DOT_POOL_DEFAULT
    };
    cell.get_or_init(|| Mutex::new(None))
}

async fn open_dot_stream(strict_256bit: bool) -> Result<CraftTlsStream<TcpStream>, DnsWireError> {
    let tls_cfg = cached_tls_client_config(strict_256bit).map_err(DnsWireError::Protocol)?;
    let connector = CraftTlsConnector::from(tls_cfg);
    let tcp = tokio::time::timeout(DOT_CONNECT_TIMEOUT, TcpStream::connect(QUAD9_DOT_ADDR))
        .await
        .map_err(|_| DnsWireError::Protocol("Quad9 DoT connect timeout".to_string()))?
        .map_err(|e| DnsWireError::Protocol(format!("Quad9 DoT connect failed: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let sni = ServerName::try_from(QUAD9_SNI.to_string())
        .map_err(|_| DnsWireError::Protocol("Invalid Quad9 SNI".to_string()))?;
    tokio::time::timeout(DOT_CONNECT_TIMEOUT, connector.connect(sni, tcp))
        .await
        .map_err(|_| DnsWireError::Protocol("Quad9 DoT TLS handshake timeout".to_string()))?
        .map_err(|e| DnsWireError::Protocol(format!("Quad9 DoT TLS handshake failed: {e}")))
}

async fn exchange_pipelined_a_aaaa(
    tls: &mut CraftTlsStream<TcpStream>,
    domain: &str,
) -> Result<(Vec<IpAddr>, u32), DnsWireError> {
    let mut tx_bytes = [0u8; 4];
    fill_random(&mut tx_bytes).map_err(DnsWireError::Protocol)?;
    let tx_v4 = u16::from_be_bytes([tx_bytes[0], tx_bytes[1]]);
    let mut tx_v6 = u16::from_be_bytes([tx_bytes[2], tx_bytes[3]]);
    if tx_v6 == tx_v4 {
        tx_v6 = tx_v4.wrapping_add(1);
    }

    let q4 = build_dns_query(domain, 1, tx_v4).map_err(DnsWireError::Protocol)?;
    let q6 = build_dns_query(domain, 28, tx_v6).map_err(DnsWireError::Protocol)?;

    let mut wire = Vec::with_capacity(4 + q4.len() + q6.len());
    wire.extend_from_slice(&(q4.len() as u16).to_be_bytes());
    wire.extend_from_slice(&q4);
    wire.extend_from_slice(&(q6.len() as u16).to_be_bytes());
    wire.extend_from_slice(&q6);

    let deadline = tokio::time::Instant::now() + DOT_CONNECT_TIMEOUT;
    tokio::time::timeout_at(deadline, tls.write_all(&wire))
        .await
        .map_err(|_| DnsWireError::Protocol("Quad9 DoT write timeout".to_string()))?
        .map_err(|e| DnsWireError::Protocol(format!("Quad9 DoT write failed: {e}")))?;

    let mut ips = Vec::new();
    let mut min_ttl = MAX_DNS_TTL_SECS;
    let mut saw_v4 = false;
    let mut saw_v6 = false;
    let mut last_err: Option<DnsWireError> = None;

    for _ in 0..2 {
        let mut len_buf = [0u8; 2];
        tokio::time::timeout_at(deadline, tls.read_exact(&mut len_buf))
            .await
            .map_err(|_| DnsWireError::Protocol("Quad9 DoT len read timeout".to_string()))?
            .map_err(|e| DnsWireError::Protocol(format!("Quad9 DoT len read failed: {e}")))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=4096).contains(&resp_len) {
            return Err(DnsWireError::Protocol(
                "Quad9 DoT response length out of bounds".to_string(),
            ));
        }
        let mut resp = vec![0u8; resp_len];
        tokio::time::timeout_at(deadline, tls.read_exact(&mut resp))
            .await
            .map_err(|_| DnsWireError::Protocol("Quad9 DoT body read timeout".to_string()))?
            .map_err(|e| DnsWireError::Protocol(format!("Quad9 DoT body read failed: {e}")))?;

        let rx_id = u16::from_be_bytes([resp[0], resp[1]]);
        let expected = if rx_id == tx_v4 && !saw_v4 {
            saw_v4 = true;
            tx_v4
        } else if rx_id == tx_v6 && !saw_v6 {
            saw_v6 = true;
            tx_v6
        } else {
            return Err(DnsWireError::Protocol(
                "Quad9 DoT unexpected transaction ID".to_string(),
            ));
        };

        match parse_dns_response_with_ttl(&resp, Some(expected), OutboundPolicy::StrictPublicOnly) {
            Ok((parsed_ips, ttl_opt)) => {
                if let Some(ttl) = ttl_opt {
                    min_ttl = min_ttl.min(ttl);
                }
                ips.extend(parsed_ips);
            }
            Err(DnsWireError::PolicyViolation(m)) => {
                return Err(DnsWireError::PolicyViolation(m));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    if ips.is_empty() {
        return Err(last_err.unwrap_or_else(|| {
            DnsWireError::Protocol(format!(
                "Quad9 DoT returned no usable A/AAAA records for {domain}"
            ))
        }));
    }
    Ok((ips, min_ttl.clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS)))
}

pub async fn resolve_quad9_dot_pooled(
    domain: &str,
    strict_256bit: bool,
) -> Result<(Vec<IpAddr>, u32), DnsWireError> {
    let pool = dot_pool(strict_256bit);
    let pooled = {
        let mut guard = pool.lock().await;
        guard
            .take()
            .filter(|c| c.last_used.elapsed() < DOT_IDLE_MAX_AGE)
    };

    if let Some(mut conn) = pooled {
        match exchange_pipelined_a_aaaa(&mut conn.stream, domain).await {
            Ok(res) => {
                conn.last_used = Instant::now();
                *pool.lock().await = Some(conn);
                return Ok(res);
            }
            Err(DnsWireError::PolicyViolation(m)) => {
                return Err(DnsWireError::PolicyViolation(m));
            }
            Err(_) => {}
        }
    }

    let mut fresh = open_dot_stream(strict_256bit).await?;
    let res = exchange_pipelined_a_aaaa(&mut fresh, domain).await?;
    *pool.lock().await = Some(PooledDotConn {
        stream: fresh,
        last_used: Instant::now(),
    });
    Ok(res)
}

pub fn prune_stale_dot_pools() {
    for cell in [&DOT_POOL_DEFAULT, &DOT_POOL_STRICT] {
        if let Some(pool) = cell.get()
            && let Ok(mut guard) = pool.try_lock()
            && guard
                .as_ref()
                .is_some_and(|c| c.last_used.elapsed() >= DOT_IDLE_MAX_AGE)
        {
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    #[test]
    fn refresh_owns_one_expiry_and_ignores_late_older_writes() {
        let c = DnsCache::new();
        let start = Instant::now();
        let name = "refresh.test";
        c.insert_at(name.into(), vec![ip(1)], 0, start);
        let at = |n| start + Duration::from_secs(n);
        assert_eq!(c.get_at(name, at(29)), Some(vec![ip(1)]));
        c.insert_at(name.into(), vec![ip(2)], u32::MAX, at(30));
        c.insert_at(name.into(), vec![ip(1)], 90, at(29));
        c.insert_at(name.into(), vec![], 30, at(31));
        c.prune_expired_at(at(30));
        assert_eq!(c.get_at(name, at(329)), Some(vec![ip(2)]));
        assert_eq!(c.get_at(name, at(330)), None);
        assert_eq!(c.stats(), (2, 1, 0));
        let entries = c.entries.read();
        assert!(entries.by_expiry.is_empty() && entries.by_insertion.is_empty());
    }

    #[test]
    fn concurrent_capacity_and_refresh_keep_indexes_bounded() {
        let cache = DnsCache::new();
        let now = Instant::now();
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let cache = &cache;
                scope.spawn(move || {
                    for i in 0..1024 {
                        let time = now + Duration::from_micros(worker * 1024 + i);
                        cache.insert_at(format!("{worker}-{i}.test"), vec![ip(1)], 90, time);
                        cache.insert_at("shared.test".into(), vec![ip(2)], 30, time);
                        assert!(cache.stats().2 <= MAX_DNS_CACHE_ENTRIES);
                    }
                });
            }
        });
        let entries = cache.entries.read();
        assert_eq!(entries.answers.len(), MAX_DNS_CACHE_ENTRIES);
        assert_eq!(entries.by_insertion.len(), entries.answers.len());
        assert_eq!(entries.by_expiry.len(), entries.answers.len());
        for (key, value) in &entries.answers {
            assert!(
                entries
                    .by_insertion
                    .contains(&(value.inserted_at, key.clone()))
            );
            assert!(entries.by_expiry.contains(&(value.expires_at, key.clone())));
        }
        drop(entries);
        cache.prune_expired_at(now + Duration::from_secs(91));
        assert_eq!(cache.stats().2, 0);
    }

    #[test]
    fn full_cache_prunes_expired_answers_before_evicting_oldest_live() {
        let cache = DnsCache::new();
        let now = Instant::now();
        for n in 0..MAX_DNS_CACHE_ENTRIES {
            let time = now + Duration::from_micros(n as u64);
            cache.insert_at(
                format!("{n}.test"),
                vec![ip(3)],
                if n == 2 { 30 } else { 180 },
                time,
            );
        }
        let time = now + Duration::from_secs(31);
        cache.insert_at("first.test".into(), vec![ip(4)], 60, time);
        assert_eq!(cache.get_at("0.test", time), Some(vec![ip(3)]));
        assert!(cache.get_at("2.test", time).is_none());
        cache.insert_at("second.test".into(), vec![ip(5)], 60, time);
        assert!(cache.get_at("0.test", time).is_none());
        assert_eq!(cache.get_at("1.test", time), Some(vec![ip(3)]));
        assert_eq!(cache.stats().2, MAX_DNS_CACHE_ENTRIES);
    }
}
