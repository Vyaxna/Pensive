use bytes::Bytes;
use http::StatusCode;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::futures::Notified;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

pub const MAX_PACKET_UP_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BUFFERED_PACKETS: usize = 32;
pub const MAX_PRE_AUTH_BYTES: usize = 128 * 1024;
pub const MAX_SESSION_QUEUE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_REGISTRY_QUEUE_BYTES: usize = 16 * 1024 * 1024;

struct ChargedBytes {
    data: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for ChargedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SplitModeKind {
    #[default]
    Unbound,
    StreamUp,
    PacketUp,
}

pub enum DownlinkTransport {
    H2(h2::SendStream<Bytes>),
    H1(mpsc::Sender<Bytes>),
}

pub enum StreamUpBody {
    H2(h2::RecvStream),
    H1 {
        initial: Bytes,
        rx: mpsc::Receiver<Result<Bytes, String>>,
    },
}

#[derive(Default)]
struct SessionInner {
    mode: SplitModeKind,
    downlink_claimed: bool,
    downlink: Option<DownlinkTransport>,
    stream_up_claimed: bool,
    stream_up_body: Option<StreamUpBody>,
    stream_up_eof: bool,
    authenticated: bool,
    next_expected_seq: u64,
    in_flight_seqs: HashSet<u64>,
    in_flight_bytes: usize,
    ooo_packets: BTreeMap<u64, Bytes>,
    ready_queue: VecDeque<Bytes>,
    buffered_bytes: usize,
}

pub struct PacketSlotGuard {
    session: Arc<XhttpSession>,
    seq: u64,
    credit: Option<OwnedSemaphorePermit>,
    committed: bool,
}

impl PacketSlotGuard {
    fn reserved(&self) -> usize {
        self.credit
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits)
    }

    pub fn try_reserve_chunk(&mut self, add_len: usize) -> Result<bool, StatusCode> {
        self.session
            .reserve_packet_bytes(self.seq, &mut self.credit, add_len)
    }

    pub fn commit(mut self, chunk: Bytes) -> Result<(), StatusCode> {
        if chunk.len() != self.reserved() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let data = match self.credit.take() {
            Some(permit) => Bytes::from_owner(ChargedBytes {
                data: chunk,
                _permit: permit,
            }),
            None => chunk,
        };
        let res = self.session.commit_packet_inner(self.seq, data);
        self.committed = true;
        res
    }
}

impl Drop for PacketSlotGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.session
                .release_in_flight_seq(self.seq, self.reserved());
        }
    }
}

pub(crate) struct RegistryCounterGuard {
    pub(crate) per_ip_counter: Arc<AtomicUsize>,
}

impl Drop for RegistryCounterGuard {
    fn drop(&mut self) {
        self.per_ip_counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct XhttpSession {
    pub id: String,
    pub peer: SocketAddr,
    pub created_at: Instant,
    pairing_timeout: Duration,
    idle_timeout: Duration,
    last_activity_ms: AtomicU64,
    header_parsed: AtomicBool,
    closed: AtomicBool,
    inner: Mutex<SessionInner>,
    uplink_wake: Notify,
    downlink_wake: Notify,
    space_notify: Notify,
    cancel_notify: Notify,
    handshake_tx: watch::Sender<Option<Result<(), StatusCode>>>,
    header_parsed_tx: watch::Sender<bool>,
    stream_up_done_tx: watch::Sender<bool>,
    queue_budget: Arc<Semaphore>,
    _counter_guard: RegistryCounterGuard,
}

impl XhttpSession {
    pub(crate) fn new(
        id: String,
        peer: SocketAddr,
        pairing_timeout: Duration,
        idle_timeout: Duration,
        queue_budget: Arc<Semaphore>,
        counter_guard: RegistryCounterGuard,
    ) -> Self {
        let (handshake_tx, _) = watch::channel(None);
        let (header_parsed_tx, _) = watch::channel(false);
        let (stream_up_done_tx, _) = watch::channel(false);
        Self {
            id,
            peer,
            created_at: Instant::now(),
            pairing_timeout,
            idle_timeout,
            last_activity_ms: AtomicU64::new(0),
            header_parsed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            inner: Mutex::new(SessionInner::default()),
            uplink_wake: Notify::new(),
            downlink_wake: Notify::new(),
            space_notify: Notify::new(),
            cancel_notify: Notify::new(),
            handshake_tx,
            header_parsed_tx,
            stream_up_done_tx,
            queue_budget,
            _counter_guard: counter_guard,
        }
    }

    pub fn pairing_timeout(&self) -> Duration {
        self.pairing_timeout
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn touch_activity(&self) {
        let ms = self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_activity_ms.store(ms, Ordering::Release);
    }

    pub fn time_since_activity(&self) -> Duration {
        let elapsed = self.created_at.elapsed();
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        elapsed.saturating_sub(Duration::from_millis(last_ms))
    }

    pub fn is_idle_expired(&self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.created_at);
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        let idle = elapsed.saturating_sub(Duration::from_millis(last_ms));
        if !self.is_authenticated() {
            let grace = self.pairing_timeout.min(Duration::from_secs(5));
            elapsed > self.pairing_timeout.saturating_add(grace)
        } else {
            let grace = self.idle_timeout.min(Duration::from_secs(10));
            idle > self.idle_timeout.saturating_add(grace)
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn is_header_parsed(&self) -> bool {
        self.header_parsed.load(Ordering::Acquire)
    }

    pub fn mark_header_parsed(&self) {
        self.header_parsed.store(true, Ordering::Release);
        self.header_parsed_tx.send_replace(true);
    }

    pub fn subscribe_header_parsed(&self) -> watch::Receiver<bool> {
        self.header_parsed_tx.subscribe()
    }

    pub fn is_authenticated(&self) -> bool {
        self.inner.lock().authenticated
    }

    pub fn current_mode(&self) -> SplitModeKind {
        self.inner.lock().mode
    }

    pub fn subscribe_handshake(&self) -> watch::Receiver<Option<Result<(), StatusCode>>> {
        self.handshake_tx.subscribe()
    }

    pub fn publish_handshake(&self, res: Result<(), StatusCode>) {
        if res.is_ok() {
            self.inner.lock().authenticated = true;
            self.touch_activity();
        }
        self.handshake_tx.send_replace(Some(res));
    }

    pub fn subscribe_stream_up_done(&self) -> watch::Receiver<bool> {
        self.stream_up_done_tx.subscribe()
    }

    pub fn mark_stream_up_done(&self) {
        self.inner.lock().stream_up_eof = true;
        self.stream_up_done_tx.send_replace(true);
    }

    pub fn try_claim_downlink(&self) -> Result<(), StatusCode> {
        let mut g = self.inner.lock();
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        if g.downlink_claimed {
            return Err(StatusCode::CONFLICT);
        }
        g.downlink_claimed = true;
        self.touch_activity();
        Ok(())
    }

    pub fn attach_downlink(&self, transport: DownlinkTransport) -> Result<(), StatusCode> {
        let mut g = self.inner.lock();
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        if g.downlink.is_some() {
            return Err(StatusCode::CONFLICT);
        }
        g.downlink = Some(transport);
        self.touch_activity();
        drop(g);
        self.downlink_wake.notify_waiters();
        Ok(())
    }

    pub fn take_downlink(&self) -> Option<DownlinkTransport> {
        self.inner.lock().downlink.take()
    }

    pub fn attach_stream_up(&self, body: StreamUpBody) -> Result<(), StatusCode> {
        let mut g = self.inner.lock();
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        match g.mode {
            SplitModeKind::PacketUp => return Err(StatusCode::BAD_REQUEST),
            SplitModeKind::StreamUp if g.stream_up_claimed => return Err(StatusCode::CONFLICT),
            SplitModeKind::Unbound | SplitModeKind::StreamUp => {
                g.mode = SplitModeKind::StreamUp;
                g.stream_up_claimed = true;
                g.stream_up_body = Some(body);
            }
        }
        self.touch_activity();
        drop(g);
        self.uplink_wake.notify_waiters();
        Ok(())
    }

    pub fn take_stream_up_body(&self) -> Option<StreamUpBody> {
        self.inner.lock().stream_up_body.take()
    }

    pub(crate) async fn bounded_io<T, E>(
        &self,
        future: impl Future<Output = Result<T, E>>,
    ) -> Option<T> {
        let cancelled = self.cancel_notified();
        if self.is_closed() {
            return None;
        }
        tokio::select! {
            _ = cancelled => None,
            result = tokio::time::timeout(self.idle_timeout(), future) => result.ok().and_then(Result::ok),
        }
    }

    fn try_credit(&self, len: usize) -> Result<OwnedSemaphorePermit, StatusCode> {
        let count = u32::try_from(len).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        Arc::clone(&self.queue_budget)
            .try_acquire_many_owned(count)
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)
    }

    pub(crate) fn charge_stream(&self, data: Bytes) -> Result<Bytes, StatusCode> {
        if data.is_empty() {
            return Ok(data);
        }
        let permit = self.try_credit(data.len())?;
        Ok(Bytes::from_owner(ChargedBytes {
            data,
            _permit: permit,
        }))
    }

    pub fn reserve_packet_slot(self: &Arc<Self>, seq: u64) -> Result<PacketSlotGuard, StatusCode> {
        let mut g = self.inner.lock();
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        match g.mode {
            SplitModeKind::StreamUp => return Err(StatusCode::BAD_REQUEST),
            SplitModeKind::Unbound => g.mode = SplitModeKind::PacketUp,
            SplitModeKind::PacketUp => {}
        }
        if seq < g.next_expected_seq
            || g.ooo_packets.contains_key(&seq)
            || g.in_flight_seqs.contains(&seq)
            || seq
                >= g.next_expected_seq
                    .saturating_add(MAX_BUFFERED_PACKETS as u64)
        {
            return Err(StatusCode::CONFLICT);
        }
        if g.in_flight_seqs.len() + g.ooo_packets.len() + g.ready_queue.len()
            >= MAX_BUFFERED_PACKETS
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        g.in_flight_seqs.insert(seq);
        self.touch_activity();
        Ok(PacketSlotGuard {
            session: Arc::clone(self),
            seq,
            credit: None,
            committed: false,
        })
    }

    fn reserve_packet_bytes(
        &self,
        seq: u64,
        credit: &mut Option<OwnedSemaphorePermit>,
        add_len: usize,
    ) -> Result<bool, StatusCode> {
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        let reserved = credit.as_ref().map_or(0, OwnedSemaphorePermit::num_permits);
        if reserved.saturating_add(add_len) > MAX_PACKET_UP_BODY_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let mut g = self.inner.lock();
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        let total = g
            .buffered_bytes
            .saturating_add(g.in_flight_bytes)
            .saturating_add(add_len);
        if !g.authenticated && seq > 0 && total > MAX_PRE_AUTH_BYTES {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if total > MAX_SESSION_QUEUE_BYTES {
            if g.ready_queue.is_empty() {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            return Ok(false);
        }
        if add_len > 0 {
            let permit = self.try_credit(add_len)?;
            match credit {
                Some(held) => held.merge(permit),
                None => *credit = Some(permit),
            }
            g.in_flight_bytes += add_len;
        }
        Ok(true)
    }

    fn commit_packet_inner(&self, seq: u64, chunk: Bytes) -> Result<(), StatusCode> {
        let mut g = self.inner.lock();
        g.in_flight_seqs.remove(&seq);
        g.in_flight_bytes = g.in_flight_bytes.saturating_sub(chunk.len());
        if self.is_closed() {
            return Err(StatusCode::GONE);
        }
        if seq < g.next_expected_seq || g.ooo_packets.contains_key(&seq) {
            return Err(StatusCode::CONFLICT);
        }
        g.buffered_bytes = g.buffered_bytes.saturating_add(chunk.len());
        g.ooo_packets.insert(seq, chunk);
        loop {
            let seq_next = g.next_expected_seq;
            let Some(pkt) = g.ooo_packets.remove(&seq_next) else {
                break;
            };
            g.next_expected_seq = g.next_expected_seq.saturating_add(1);
            if !pkt.is_empty() {
                g.ready_queue.push_back(pkt);
            }
        }
        self.touch_activity();
        drop(g);
        self.uplink_wake.notify_waiters();
        Ok(())
    }

    fn release_in_flight_seq(&self, seq: u64, reserved_bytes: usize) {
        let mut g = self.inner.lock();
        g.in_flight_seqs.remove(&seq);
        g.in_flight_bytes = g.in_flight_bytes.saturating_sub(reserved_bytes);
        drop(g);
        self.space_notify.notify_waiters();
    }

    pub fn pop_ready_chunk(&self) -> Option<Bytes> {
        let mut g = self.inner.lock();
        let pkt = g.ready_queue.pop_front()?;
        g.buffered_bytes = g.buffered_bytes.saturating_sub(pkt.len());
        drop(g);
        self.space_notify.notify_waiters();
        Some(pkt)
    }

    pub fn uplink_notified(&self) -> Notified<'_> {
        self.uplink_wake.notified()
    }

    pub fn downlink_notified(&self) -> Notified<'_> {
        self.downlink_wake.notified()
    }

    pub fn space_notified(&self) -> Notified<'_> {
        self.space_notify.notified()
    }

    pub fn cancel_notified(&self) -> Notified<'_> {
        self.cancel_notify.notified()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let mut g = self.inner.lock();
            g.ooo_packets.clear();
            g.ready_queue.clear();
            g.in_flight_seqs.clear();
            g.in_flight_bytes = 0;
            g.buffered_bytes = 0;
            g.stream_up_body = None;
            g.downlink = None;
            drop(g);
            self.stream_up_done_tx.send_replace(true);
            self.cancel_notify.notify_waiters();
            self.uplink_wake.notify_waiters();
            self.downlink_wake.notify_waiters();
            self.space_notify.notify_waiters();
        }
    }
}

pub(crate) enum UplinkSource {
    Pending,
    PacketUp,
    StreamUpH2(h2::RecvStream),
    StreamUpH1 {
        initial: Bytes,
        rx: mpsc::Receiver<Result<Bytes, String>>,
    },
}

impl UplinkSource {
    pub(crate) async fn next_chunk(
        &mut self,
        session: &XhttpSession,
    ) -> Result<Option<Bytes>, String> {
        loop {
            match self {
                Self::Pending | Self::PacketUp => {
                    let notified = session.uplink_notified();
                    let cancelled = session.cancel_notified();
                    tokio::pin!(notified);
                    tokio::pin!(cancelled);
                    if let Some(chunk) = session.pop_ready_chunk() {
                        if matches!(self, Self::Pending) {
                            *self = Self::PacketUp;
                        }
                        return Ok(Some(chunk));
                    }
                    if matches!(self, Self::Pending)
                        && let Some(body) = session.take_stream_up_body()
                    {
                        *self = match body {
                            StreamUpBody::H2(r) => Self::StreamUpH2(r),
                            StreamUpBody::H1 { initial, rx } => Self::StreamUpH1 { initial, rx },
                        };
                        continue;
                    }
                    if session.is_closed() {
                        return Ok(None);
                    }
                    tokio::select! {
                        _ = &mut notified => {}
                        _ = &mut cancelled => return Ok(None),
                    }
                }
                Self::StreamUpH2(recv) => match recv.data().await {
                    Some(Ok(data)) => {
                        let _ = recv.flow_control().release_capacity(data.len());
                        session.touch_activity();
                        return Ok(Some(data));
                    }
                    Some(Err(e)) => return Err(format!("XHTTP H2 stream-up read error: {e}")),
                    None => {
                        session.mark_stream_up_done();
                        return Ok(None);
                    }
                },
                Self::StreamUpH1 { initial, rx } => {
                    if !initial.is_empty() {
                        session.touch_activity();
                        return Ok(Some(std::mem::take(initial)));
                    }
                    match rx.recv().await {
                        Some(Ok(data)) => {
                            session.touch_activity();
                            return Ok(Some(data));
                        }
                        Some(Err(e)) => return Err(e),
                        None => {
                            session.mark_stream_up_done();
                            return Ok(None);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_session(budget: &Arc<Semaphore>) -> Arc<XhttpSession> {
        Arc::new(XhttpSession::new(
            "test".into(),
            "127.0.0.1:14000".parse().unwrap(),
            Duration::from_secs(2),
            Duration::from_secs(10),
            budget.clone(),
            RegistryCounterGuard {
                per_ip_counter: Arc::new(AtomicUsize::new(1)),
            },
        ))
    }

    #[test]
    fn reservations_survive_queue_handoff_and_recover_exactly_once() {
        let budget = Arc::new(Semaphore::new(8));
        let s = new_session(&budget);
        let other = new_session(&budget);
        let mut a = s.reserve_packet_slot(0).unwrap();
        assert!(a.try_reserve_chunk(5).unwrap());
        assert!(a.try_reserve_chunk(3).unwrap());
        let mut b = other.reserve_packet_slot(0).unwrap();
        assert_eq!(b.try_reserve_chunk(1), Err(StatusCode::TOO_MANY_REQUESTS));
        a.commit(Bytes::from_static(b"01234567")).unwrap();
        assert_eq!(budget.available_permits(), 0);
        let held = s.pop_ready_chunk().unwrap();
        let slice = held.slice(1..);
        drop(held);
        assert!(other.charge_stream(Bytes::from_static(b"a")).is_err());
        drop(slice);
        assert!(b.try_reserve_chunk(8).unwrap());
        assert_eq!(
            b.commit(Bytes::from_static(b"x")),
            Err(StatusCode::BAD_REQUEST)
        );
        let mut retry = other.reserve_packet_slot(0).unwrap();
        assert!(retry.try_reserve_chunk(8).unwrap());
        other.close();
        assert_eq!(retry.try_reserve_chunk(0), Err(StatusCode::GONE));
        assert_eq!(
            retry.commit(Bytes::from_static(b"12345678")),
            Err(StatusCode::GONE)
        );
        assert_eq!(budget.available_permits(), 8);
    }

    #[test]
    fn aggregate_limit_covers_parallel_sessions_and_releases_on_drop() {
        let budget = Arc::new(Semaphore::new(MAX_REGISTRY_QUEUE_BYTES));
        let slots = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        let s = new_session(&budget);
                        let mut slot = s.reserve_packet_slot(0).unwrap();
                        match slot.try_reserve_chunk(MAX_SESSION_QUEUE_BYTES) {
                            Ok(true) => Some(slot),
                            Err(StatusCode::TOO_MANY_REQUESTS) => None,
                            _ => panic!("unexpected capacity response"),
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(budget.available_permits(), 0);
        assert_eq!(
            slots.len(),
            MAX_REGISTRY_QUEUE_BYTES / MAX_SESSION_QUEUE_BYTES
        );
        drop(slots);
        assert_eq!(budget.available_permits(), MAX_REGISTRY_QUEUE_BYTES);
    }

    #[test]
    fn pending_reorder_and_ready_queues_have_hard_limits() {
        let budget = Arc::new(Semaphore::new(MAX_REGISTRY_QUEUE_BYTES));
        let s = new_session(&budget);
        let mut future = s.reserve_packet_slot(1).unwrap();
        assert_eq!(
            future.try_reserve_chunk(MAX_PRE_AUTH_BYTES + 1),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert!(future.try_reserve_chunk(MAX_PRE_AUTH_BYTES).unwrap());
        future
            .commit(Bytes::from(vec![1; MAX_PRE_AUTH_BYTES]))
            .unwrap();
        let mut head = s.reserve_packet_slot(0).unwrap();
        assert_eq!(
            head.try_reserve_chunk(MAX_SESSION_QUEUE_BYTES),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(
            head.try_reserve_chunk(MAX_PACKET_UP_BODY_BYTES + 1),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        let remaining = MAX_SESSION_QUEUE_BYTES - MAX_PRE_AUTH_BYTES;
        assert!(head.try_reserve_chunk(remaining).unwrap());
        head.commit(Bytes::from(vec![0; remaining])).unwrap();
        s.publish_handshake(Ok(()));
        assert_eq!(*s.subscribe_handshake().borrow(), Some(Ok(())));
        let mut next = s.reserve_packet_slot(2).unwrap();
        assert!(!next.try_reserve_chunk(1).unwrap());
        assert_eq!(s.pop_ready_chunk().unwrap().len(), remaining);
        assert!(next.try_reserve_chunk(1).unwrap());
        next.commit(Bytes::from_static(b"a")).unwrap();
        for seq in 3..=MAX_BUFFERED_PACKETS as u64 {
            let mut slot = s.reserve_packet_slot(seq).unwrap();
            assert!(slot.try_reserve_chunk(1).unwrap());
            slot.commit(Bytes::from_static(b"b")).unwrap();
        }
        assert!(matches!(
            s.reserve_packet_slot(MAX_BUFFERED_PACKETS as u64 + 1),
            Err(StatusCode::TOO_MANY_REQUESTS)
        ));
        s.close();
        assert_eq!(budget.available_permits(), MAX_REGISTRY_QUEUE_BYTES);
    }

    #[tokio::test]
    async fn closing_a_session_unblocks_full_stream_channels() {
        let budget = Arc::new(Semaphore::new(2));
        let s = new_session(&budget);
        let (tx, rx) = mpsc::channel(1);
        tx.send(s.charge_stream(Bytes::from_static(b"a")).unwrap())
            .await
            .unwrap();
        let data = s.charge_stream(Bytes::from_static(b"b")).unwrap();
        let request = s.bounded_io(tx.send(data));
        tokio::pin!(request);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut request)
                .await
                .is_err()
        );
        s.close();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), request)
                .await
                .unwrap()
                .is_none()
        );
        drop(rx);
        assert_eq!(budget.available_permits(), 2);
    }
}
