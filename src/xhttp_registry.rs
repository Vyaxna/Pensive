use crate::outbound::DEFAULT_RELAY_IDLE_TIMEOUT;
use crate::state::{AppState, peer_socket_ip};
use crate::state_rate_limit::normalize_rate_limit_key;
use crate::xhttp_session::{RegistryCounterGuard, XhttpSession};
use dashmap::DashMap;
use http::StatusCode;
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const MAX_XHTTP_SESSIONS: usize = 1024;
pub const MAX_XHTTP_SESSIONS_PER_IP: usize = 256;
pub const MAX_XHTTP_TOMBSTONES: usize = 2048;
pub const DEFAULT_XHTTP_PAIRING_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_XHTTP_TOMBSTONE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLookupError {
    Closed,
    CapacityExceeded,
    RateLimited,
}

impl SessionLookupError {
    pub fn status_code(self) -> StatusCode {
        match self {
            Self::Closed => StatusCode::GONE,
            Self::CapacityExceeded => StatusCode::SERVICE_UNAVAILABLE,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Closed => "XHTTP session has already closed",
            Self::CapacityExceeded => "XHTTP session registry capacity reached",
            Self::RateLimited => "Too many XHTTP sessions from client IP",
        }
    }
}

pub struct XhttpSessionRegistry {
    sessions: DashMap<String, Arc<XhttpSession>>,
    per_ip_counts: DashMap<IpAddr, Arc<AtomicUsize>>,
    tombstones: DashMap<String, Instant>,
    drivers: Mutex<tokio::task::JoinSet<()>>,
    queue_budget: Arc<tokio::sync::Semaphore>,
    max_sessions: AtomicUsize,
    max_per_ip: AtomicUsize,
    pairing_timeout_ms: AtomicU64,
    idle_timeout_ms: AtomicU64,
    tombstone_ttl_ms: AtomicU64,
}

impl Default for XhttpSessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl XhttpSessionRegistry {
    pub fn new() -> Self {
        Self::with_limits(
            MAX_XHTTP_SESSIONS,
            MAX_XHTTP_SESSIONS_PER_IP,
            DEFAULT_XHTTP_PAIRING_TIMEOUT,
            DEFAULT_RELAY_IDLE_TIMEOUT,
            DEFAULT_XHTTP_TOMBSTONE_TTL,
        )
    }

    pub fn with_limits(
        max_sessions: usize,
        max_per_ip: usize,
        pairing_timeout: Duration,
        idle_timeout: Duration,
        tombstone_ttl: Duration,
    ) -> Self {
        Self {
            sessions: DashMap::new(),
            per_ip_counts: DashMap::new(),
            tombstones: DashMap::new(),
            drivers: Mutex::new(tokio::task::JoinSet::new()),
            queue_budget: Arc::new(tokio::sync::Semaphore::new(
                crate::xhttp_session::MAX_REGISTRY_QUEUE_BYTES,
            )),
            max_sessions: AtomicUsize::new(max_sessions.max(1)),
            max_per_ip: AtomicUsize::new(max_per_ip.max(1)),
            pairing_timeout_ms: AtomicU64::new(timeout_ms(pairing_timeout)),
            idle_timeout_ms: AtomicU64::new(timeout_ms(idle_timeout)),
            tombstone_ttl_ms: AtomicU64::new(timeout_ms(tombstone_ttl)),
        }
    }

    pub fn configure_limits(
        &self,
        max_sessions: usize,
        max_per_ip: usize,
        pairing_timeout: Duration,
        idle_timeout: Duration,
        tombstone_ttl: Duration,
    ) {
        self.max_sessions
            .store(max_sessions.max(1), Ordering::Release);
        self.max_per_ip.store(max_per_ip.max(1), Ordering::Release);
        self.pairing_timeout_ms
            .store(timeout_ms(pairing_timeout), Ordering::Release);
        self.idle_timeout_ms
            .store(timeout_ms(idle_timeout), Ordering::Release);
        self.tombstone_ttl_ms
            .store(timeout_ms(tombstone_ttl), Ordering::Release);
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    pub fn get(&self, id: &str) -> Option<Arc<XhttpSession>> {
        self.sessions.get(id).map(|r| Arc::clone(&r))
    }

    fn tombstone_ttl(&self) -> Duration {
        Duration::from_millis(self.tombstone_ttl_ms.load(Ordering::Acquire))
    }

    fn lookup_active(&self, id: &str) -> Result<Option<Arc<XhttpSession>>, SessionLookupError> {
        let Some(existing) = self.sessions.get(id) else {
            return Ok(None);
        };
        if existing.is_closed() {
            return Err(SessionLookupError::Closed);
        }
        Ok(Some(Arc::clone(&existing)))
    }

    pub fn get_or_create(
        &self,
        id: &str,
        peer: SocketAddr,
        state: &Arc<AppState>,
    ) -> Result<(Arc<XhttpSession>, bool), SessionLookupError> {
        if let Some(s) = self.lookup_active(id)? {
            return Ok((s, false));
        }
        let mut drivers = self.drivers.lock();
        if *state.subscribe_shutdown().borrow() {
            return Err(SessionLookupError::Closed);
        }
        while let Some(joined) = drivers.try_join_next() {
            if joined.is_err() {
                tracing::warn!("Session worker stopped");
            }
        }
        if let Some(s) = self.lookup_active(id)? {
            return Ok((s, false));
        }

        let now = Instant::now();
        let ttl = self.tombstone_ttl();
        if let Some(ts) = self.tombstones.get(id) {
            if now.saturating_duration_since(*ts) < ttl {
                return Err(SessionLookupError::Closed);
            }
            drop(ts);
            self.tombstones.remove(id);
        }

        let max_sess = self.max_sessions.load(Ordering::Acquire);
        if self.sessions.len() >= max_sess {
            self.prune_expired_at(now);
            if self.sessions.len() >= max_sess {
                return Err(SessionLookupError::CapacityExceeded);
            }
        }

        let max_ip = self.max_per_ip.load(Ordering::Acquire);
        let ip_key = normalize_rate_limit_key(peer_socket_ip(peer));
        let ip_counter = self
            .per_ip_counts
            .entry(ip_key)
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .clone();
        if ip_counter.load(Ordering::Acquire) >= max_ip {
            self.prune_expired_at(now);
            if ip_counter.load(Ordering::Acquire) >= max_ip {
                return Err(SessionLookupError::RateLimited);
            }
        }
        ip_counter.fetch_add(1, Ordering::AcqRel);

        let pairing_timeout =
            Duration::from_millis(self.pairing_timeout_ms.load(Ordering::Acquire));
        let idle_timeout = Duration::from_millis(self.idle_timeout_ms.load(Ordering::Acquire));
        let session = Arc::new(XhttpSession::new(
            id.to_string(),
            peer,
            pairing_timeout,
            idle_timeout,
            Arc::clone(&self.queue_budget),
            RegistryCounterGuard {
                per_ip_counter: ip_counter,
            },
        ));
        self.sessions.insert(id.to_string(), Arc::clone(&session));
        drivers.spawn(crate::xhttp_relay::split_session_driver(
            Arc::clone(&session),
            Arc::clone(state),
        ));
        Ok((session, true))
    }

    pub fn remove_session(&self, session: &Arc<XhttpSession>) {
        if self
            .sessions
            .remove_if(&session.id, |_, v| Arc::ptr_eq(v, session))
            .is_some()
        {
            self.record_tombstone(&session.id);
        }
        self.prune_idle_ip_counters();
    }

    pub(crate) async fn shutdown_drivers(&self) {
        let mut drivers = std::mem::take(&mut *self.drivers.lock());
        drivers.shutdown().await;
    }
    pub fn close_all(&self) {
        let _guard = self.drivers.lock();
        let all: Vec<Arc<XhttpSession>> = self
            .sessions
            .iter()
            .map(|e| Arc::clone(e.value()))
            .collect();
        for s in all {
            s.close();
            self.remove_session(&s);
        }
    }

    fn record_tombstone(&self, id: &str) {
        let now = Instant::now();
        if self.tombstones.len() >= MAX_XHTTP_TOMBSTONES {
            self.prune_tombstones_at(now);
            if self.tombstones.len() >= MAX_XHTTP_TOMBSTONES
                && let Some(oldest) = self
                    .tombstones
                    .iter()
                    .min_by_key(|e| *e.value())
                    .map(|e| e.key().clone())
            {
                self.tombstones.remove(&oldest);
            }
        }
        self.tombstones.insert(id.to_string(), now);
    }

    pub fn prune_expired(&self) {
        self.prune_expired_at(Instant::now());
    }

    pub fn prune_expired_at(&self, now: Instant) {
        let expired: Vec<Arc<XhttpSession>> = self
            .sessions
            .iter()
            .filter_map(|e| {
                let s = e.value();
                (s.is_closed() || s.is_idle_expired(now)).then(|| Arc::clone(s))
            })
            .collect();
        for s in expired {
            s.close();
            self.remove_session(&s);
        }
        self.prune_tombstones_at(now);
        self.prune_idle_ip_counters();
    }

    fn prune_tombstones_at(&self, now: Instant) {
        let ttl = self.tombstone_ttl();
        self.tombstones
            .retain(|_, ts| now.saturating_duration_since(*ts) < ttl);
    }

    fn prune_idle_ip_counters(&self) {
        self.per_ip_counts
            .retain(|_, c| c.load(Ordering::Acquire) > 0 || Arc::strong_count(c) > 1);
    }
}

fn timeout_ms(timeout: Duration) -> u64 {
    u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(10)
}
#[cfg(test)]
mod tests {
    #[test]
    fn timeout_bounds() {
        assert_eq!(super::timeout_ms(std::time::Duration::ZERO), 10);
        assert_eq!(super::timeout_ms(std::time::Duration::MAX), u64::MAX);
    }
}
