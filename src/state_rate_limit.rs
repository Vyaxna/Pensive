use crate::crypto::{constant_time_eq, random_hex};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const PER_IP_MAX_ATTEMPTS_PER_MIN: u32 = 10;
pub const GLOBAL_MAX_ATTEMPTS_PER_MIN: u32 = 250;
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
pub const MAX_RATE_LIMIT_ENTRIES: usize = 4096;
pub const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
pub const SESSION_IDLE_TTL: Duration = Duration::from_secs(2 * 3600);
pub const MAX_SESSIONS: usize = 256;
pub const REPLAY_CACHE_TTL: Duration = Duration::from_secs(360);
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 8192;
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 2048;
pub const MAX_TRACKED_CLIENT_IPS: usize = 65536;

#[derive(Debug, Clone)]
struct IpAttemptRecord {
    window_start: Instant,
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Debug)]
struct GlobalWindow {
    window_start: Instant,
    attempts: u32,
}

pub struct LoginRateLimiter {
    per_ip: DashMap<IpAddr, IpAttemptRecord>,
    global: Mutex<GlobalWindow>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self {
            per_ip: DashMap::new(),
            global: Mutex::new(GlobalWindow {
                window_start: Instant::now(),
                attempts: 0,
            }),
        }
    }

    pub fn check_login_allowed(&self, ip: IpAddr) -> bool {
        self.check_login_allowed_at(ip, Instant::now())
    }

    pub fn check_login_allowed_at(&self, ip: IpAddr, now: Instant) -> bool {
        let key = normalize_rate_limit_key(ip);
        {
            let mut g = self.global.lock();
            if window_expired(now, g.window_start, RATE_LIMIT_WINDOW) {
                g.window_start = now;
                g.attempts = 0;
            }
            if g.attempts >= GLOBAL_MAX_ATTEMPTS_PER_MIN {
                return false;
            }
        }
        if let Some(rec) = self.per_ip.get(&key) {
            if let Some(until) = rec.locked_until
                && now < until
            {
                return false;
            }
            if !window_expired(now, rec.window_start, RATE_LIMIT_WINDOW)
                && rec.failures >= PER_IP_MAX_ATTEMPTS_PER_MIN
            {
                return false;
            }
        }
        true
    }

    pub fn record_login_failure(&self, ip: IpAddr) {
        self.record_login_failure_at(ip, Instant::now());
    }

    pub fn record_login_failure_at(&self, ip: IpAddr, now: Instant) {
        let key = normalize_rate_limit_key(ip);
        {
            let mut g = self.global.lock();
            if window_expired(now, g.window_start, RATE_LIMIT_WINDOW) {
                g.window_start = now;
                g.attempts = 0;
            }
            g.attempts = g.attempts.saturating_add(1);
        }

        if self.per_ip.len() >= MAX_RATE_LIMIT_ENTRIES && !self.per_ip.contains_key(&key) {
            self.prune_expired_at(now);
        }
        if self.per_ip.len() >= MAX_RATE_LIMIT_ENTRIES && !self.per_ip.contains_key(&key) {
            let oldest = self
                .per_ip
                .iter()
                .min_by_key(|item| item.value().window_start)
                .map(|item| *item.key());
            if let Some(evict_key) = oldest {
                self.per_ip.remove(&evict_key);
            }
        }

        let mut entry = self.per_ip.entry(key).or_insert(IpAttemptRecord {
            window_start: now,
            failures: 0,
            locked_until: None,
        });
        if window_expired(now, entry.window_start, RATE_LIMIT_WINDOW) {
            entry.window_start = now;
            entry.failures = 0;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= PER_IP_MAX_ATTEMPTS_PER_MIN {
            entry.locked_until = Some(now + RATE_LIMIT_WINDOW);
        }
    }

    pub fn record_login_success(&self, ip: IpAddr) {
        let key = normalize_rate_limit_key(ip);
        self.per_ip.remove(&key);
    }

    pub fn prune_expired(&self) {
        self.prune_expired_at(Instant::now());
    }

    pub fn prune_expired_at(&self, now: Instant) {
        let removable: Vec<IpAddr> = self
            .per_ip
            .iter()
            .filter_map(|item| {
                let rec = item.value();
                let locked = rec.locked_until.is_some_and(|u| now < u);
                if !locked && window_expired(now, rec.window_start, RATE_LIMIT_WINDOW) {
                    Some(*item.key())
                } else {
                    None
                }
            })
            .collect();
        for k in removable {
            self.per_ip.remove(&k);
        }
    }
}

pub struct PerIpConnLimiter {
    counts: DashMap<IpAddr, Arc<AtomicUsize>>,
    max_per_ip: usize,
}

pub struct PerIpConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PerIpConnLimiter {
    pub fn new(max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: DashMap::new(),
            max_per_ip: max_per_ip.max(1),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpConnGuard> {
        let key = normalize_rate_limit_key(ip);
        if self.counts.len() >= MAX_TRACKED_CLIENT_IPS && !self.counts.contains_key(&key) {
            self.prune_idle();
            if self.counts.len() >= MAX_TRACKED_CLIENT_IPS && !self.counts.contains_key(&key) {
                return None;
            }
        }
        let counter = self
            .counts
            .entry(key)
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .clone();
        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= self.max_per_ip {
                return None;
            }
            if counter
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(PerIpConnGuard { counter });
            }
        }
    }

    pub fn prune_idle(&self) {
        self.counts
            .retain(|_, v| Arc::strong_count(v) > 1 || v.load(Ordering::Acquire) > 0);
    }
}

pub fn window_expired(now: Instant, start: Instant, window: Duration) -> bool {
    match now.checked_duration_since(start) {
        Some(elapsed) => elapsed >= window,
        None => true,
    }
}

fn session_window_expired(now: Instant, start: Instant, window: Duration) -> bool {
    now.saturating_duration_since(start) >= window
}

pub fn normalize_rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let segs = v6.segments();
            IpAddr::V6(Ipv6Addr::new(
                segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
            ))
        }
    }
}

redact_debug!(WebSession);
#[derive(Clone)]
pub struct WebSession {
    pub username: String,
    pub csrf_token: String,
    pub created_at: Instant,
    pub last_seen: Instant,
}

pub struct SessionStore {
    sessions: DashMap<String, WebSession>,
    create_lock: Mutex<()>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
            create_lock: Mutex::new(()),
        }
    }

    pub fn create_session(&self, username: &str) -> Result<(String, String), String> {
        let _guard = self.create_lock.lock();
        let now = Instant::now();
        self.prune_expired_at(now);

        while self.sessions.len() >= MAX_SESSIONS {
            let oldest_key = self
                .sessions
                .iter()
                .min_by_key(|e| e.value().last_seen)
                .map(|e| e.key().clone());
            match oldest_key {
                Some(k) => {
                    self.sessions.remove(&k);
                }
                None => break,
            }
        }

        let sid = random_hex(32)?;
        let csrf = random_hex(24)?;
        self.sessions.insert(
            sid.clone(),
            WebSession {
                username: username.to_string(),
                csrf_token: csrf.clone(),
                created_at: now,
                last_seen: now,
            },
        );
        Ok((sid, csrf))
    }

    pub fn validate_session(&self, sid: &str) -> Option<WebSession> {
        let mut entry = self.sessions.get_mut(sid)?;
        let now = Instant::now();
        if session_window_expired(now, entry.created_at, SESSION_TTL)
            || session_window_expired(now, entry.last_seen, SESSION_IDLE_TTL)
        {
            drop(entry);
            self.sessions.remove(sid);
            return None;
        }
        if now > entry.last_seen {
            entry.last_seen = now;
        }
        Some(entry.clone())
    }

    pub fn remove_session(&self, sid: &str) -> bool {
        self.sessions.remove(sid).is_some()
    }

    pub fn clear_all(&self) {
        self.sessions.clear();
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn prune_expired(&self) {
        self.prune_expired_at(Instant::now());
    }

    pub fn prune_expired_at(&self, now: Instant) {
        self.sessions.retain(|_, s| {
            !session_window_expired(now, s.created_at, SESSION_TTL)
                && !session_window_expired(now, s.last_seen, SESSION_IDLE_TTL)
        });
    }

    pub fn verify_csrf(&self, sid: &str, csrf_header: &str) -> bool {
        let Some(sess) = self.validate_session(sid) else {
            return false;
        };
        !csrf_header.is_empty()
            && constant_time_eq(sess.csrf_token.as_bytes(), csrf_header.as_bytes())
    }
}

pub struct ReplayCache {
    seen: DashMap<[u8; 32], Instant>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            seen: DashMap::new(),
        }
    }

    pub fn check_and_insert(&self, nonce: [u8; 32]) -> bool {
        let now = Instant::now();
        if let Some(existing) = self.seen.get(&nonce)
            && !window_expired(now, *existing, REPLAY_CACHE_TTL)
        {
            return false;
        }
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            self.prune_expired_at(now);
            if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
                return false;
            }
        }
        self.seen.insert(nonce, now);
        true
    }

    pub fn prune_expired(&self) {
        self.prune_expired_at(Instant::now());
    }

    pub fn prune_expired_at(&self, now: Instant) {
        let expired: Vec<[u8; 32]> = self
            .seen
            .iter()
            .filter_map(|e| window_expired(now, *e.value(), REPLAY_CACHE_TTL).then_some(*e.key()))
            .collect();
        for k in expired {
            self.seen.remove(&k);
        }
    }
}
