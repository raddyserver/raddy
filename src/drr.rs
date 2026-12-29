use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Write as _,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::{Body as HyperBody, Frame, SizeHint};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWrite;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const DEFAULT_QUANTUM_BYTES: usize = 16_384;
const DEFAULT_INTERACTIVE_THRESHOLD_BYTES: usize = 4_096;
const DEFAULT_MAX_QUEUED_BYTES_PER_USER: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DrrConfig {
    pub enabled: bool,
    pub quantum_bytes: usize,
    pub interactive_threshold_bytes: usize,
    /// Per-user rate limit in bits per second (`0` = unlimited).
    pub per_user_rate_bps: u64,
    /// Node-wide aggregate rate limit in bits per second (`0` = unlimited).
    pub node_rate_bps: u64,
    pub max_queued_bytes_per_user: usize,
}

impl Default for DrrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            quantum_bytes: DEFAULT_QUANTUM_BYTES,
            interactive_threshold_bytes: DEFAULT_INTERACTIVE_THRESHOLD_BYTES,
            per_user_rate_bps: 0,
            node_rate_bps: 0,
            max_queued_bytes_per_user: DEFAULT_MAX_QUEUED_BYTES_PER_USER,
        }
    }
}

impl DrrConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.quantum_bytes == 0 {
            bail!("drr quantum_bytes must be positive");
        }
        if self.max_queued_bytes_per_user == 0 {
            bail!("drr max_queued_bytes_per_user must be positive");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UserKey {
    Session(String),
    ClientIp(IpAddr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrrTier {
    Interactive,
    Bulk,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DrrEnqueueError {
    #[error("DRR scheduler is closed")]
    Closed,
    #[error("chunk size {len} exceeds max_queued_bytes_per_user {limit}")]
    ChunkExceedsMaxQueue { len: usize, limit: usize },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DrrTryEnqueueError {
    #[error("DRR scheduler is closed")]
    Closed,
    #[error("user queue is full (queued={queued}, incoming={incoming}, limit={limit})")]
    Full {
        queued: usize,
        incoming: usize,
        limit: usize,
    },
    #[error("chunk size {len} exceeds max_queued_bytes_per_user {limit}")]
    ChunkExceedsMaxQueue { len: usize, limit: usize },
}

#[derive(Debug, PartialEq, Eq)]
pub enum DrrDequeuePoll {
    Chunk(UserKey, Bytes),
    Empty,
    Throttled(Duration),
    Closed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrrMetricsSnapshot {
    pub active_users: usize,
    pub bytes_scheduled_interactive: u64,
    pub bytes_scheduled_bulk: u64,
    pub throttled_events: u64,
}

#[derive(Debug)]
struct TokenBucket {
    rate_bytes_per_sec: f64,
    capacity_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_bps: u64, quantum_bytes: usize, now: Instant) -> Option<Self> {
        if rate_bps == 0 {
            return None;
        }
        let rate_bytes_per_sec = (rate_bps as f64) / 8.0;
        let max_burst = (quantum_bytes.saturating_mul(2)).max(4096) as f64;
        let min_burst = rate_bytes_per_sec.clamp(256.0, 1024.0);
        let capacity_bytes = (rate_bytes_per_sec / 4.0).clamp(min_burst, max_burst);
        Some(Self {
            rate_bytes_per_sec,
            capacity_bytes,
            tokens: capacity_bytes,
            last_refill: now,
        })
    }

    fn new_interactive_fast(rate_bps: u64, threshold_bytes: usize, now: Instant) -> Option<Self> {
        if rate_bps == 0 {
            return None;
        }
        let rate_bytes_per_sec = (rate_bps as f64) / 8.0;
        let max_burst = (threshold_bytes.saturating_mul(4)).max(4096) as f64;
        let min_burst = rate_bytes_per_sec.clamp(256.0, 1024.0);
        let capacity_bytes = max_burst.min((rate_bytes_per_sec / 2.0).max(min_burst));
        Some(Self {
            rate_bytes_per_sec,
            capacity_bytes,
            tokens: capacity_bytes,
            last_refill: now,
        })
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens =
                (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.capacity_bytes);
            self.last_refill = now;
        }
    }

    fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= self.capacity_bytes - 1e-6
    }

    fn max_single_grant(&self) -> usize {
        (self.capacity_bytes.floor() as usize).max(1)
    }

    fn check(&mut self, needed: usize, now: Instant) -> std::result::Result<usize, Duration> {
        self.refill(now);
        let target = needed.min(self.max_single_grant()).max(1);
        if self.tokens >= target as f64 {
            Ok(target)
        } else {
            let deficit = target as f64 - self.tokens;
            let wait_secs = (deficit / self.rate_bytes_per_sec).max(0.000_1);
            Err(Duration::from_secs_f64(wait_secs))
        }
    }

    fn consume(&mut self, bytes: usize) {
        self.tokens = (self.tokens - bytes as f64).max(0.0);
    }

    fn debit_with_floor(&mut self, bytes: usize) {
        self.tokens = (self.tokens - bytes as f64).max(-self.capacity_bytes);
    }
}

struct PacedDemand {
    stream_id: u64,
    next_chunk_len: usize,
    pending_hint: usize,
    waker: Option<Waker>,
}

struct UserQueueState {
    chunks: VecDeque<Bytes>,
    queued_bytes: usize,
    queue_deficit: usize,
    queue_turn_active: bool,
    queue_tier: DrrTier,
    in_queue_ring: bool,
    producer_closed: bool,
    producer_waiters: VecDeque<Waker>,

    paced_demands: VecDeque<PacedDemand>,
    paced_deficit: usize,
    paced_turn_active: bool,
    paced_tier: DrrTier,
    in_paced_ring: bool,

    bucket: Option<TokenBucket>,
    last_active: Instant,
}

impl UserQueueState {
    fn new(per_user_rate_bps: u64, quantum_bytes: usize, now: Instant) -> Self {
        Self {
            chunks: VecDeque::new(),
            queued_bytes: 0,
            queue_deficit: 0,
            queue_turn_active: false,
            queue_tier: DrrTier::Interactive,
            in_queue_ring: false,
            producer_closed: false,
            producer_waiters: VecDeque::new(),
            paced_demands: VecDeque::new(),
            paced_deficit: 0,
            paced_turn_active: false,
            paced_tier: DrrTier::Interactive,
            in_paced_ring: false,
            bucket: TokenBucket::new(per_user_rate_bps, quantum_bytes, now),
            last_active: now,
        }
    }

    fn paced_total_pending(&self) -> usize {
        self.paced_demands
            .iter()
            .fold(0usize, |acc, d| acc.saturating_add(d.pending_hint))
    }

    fn is_idle(&self) -> bool {
        self.chunks.is_empty() && self.paced_demands.is_empty() && self.producer_waiters.is_empty()
    }
}

struct SchedulerState {
    users: HashMap<UserKey, UserQueueState>,
    queue_interactive_ring: VecDeque<UserKey>,
    queue_bulk_ring: VecDeque<UserKey>,
    paced_interactive_ring: VecDeque<UserKey>,
    paced_bulk_ring: VecDeque<UserKey>,
    consumer_waiters: VecDeque<Waker>,
    node_bucket: Option<TokenBucket>,
    interactive_node_bucket: Option<TokenBucket>,
    closed: bool,
    in_throttle_episode: bool,
    next_gc_threshold: usize,
    consecutive_interactive_queue_grants: u8,
    consecutive_interactive_paced_grants: u8,
}

impl SchedulerState {
    fn active_user_count(&self) -> usize {
        self.users
            .values()
            .filter(|u| !u.chunks.is_empty() || !u.paced_demands.is_empty())
            .count()
    }

    fn remove_from_ring(ring: &mut VecDeque<UserKey>, user: &UserKey) {
        if let Some(pos) = ring.iter().position(|k| k == user) {
            ring.remove(pos);
        }
    }

    fn sync_queue_ring(&mut self, user: &UserKey, interactive_threshold: usize) {
        let Some(u) = self.users.get_mut(user) else {
            return;
        };
        if u.chunks.is_empty() {
            if u.in_queue_ring {
                u.in_queue_ring = false;
                u.queue_deficit = 0;
                u.queue_turn_active = false;
                match u.queue_tier {
                    DrrTier::Interactive => {
                        Self::remove_from_ring(&mut self.queue_interactive_ring, user);
                    }
                    DrrTier::Bulk => {
                        Self::remove_from_ring(&mut self.queue_bulk_ring, user);
                    }
                }
            }
            return;
        }

        let desired_tier = if u.queued_bytes <= interactive_threshold {
            DrrTier::Interactive
        } else {
            DrrTier::Bulk
        };

        if !u.in_queue_ring {
            u.queue_tier = desired_tier;
            u.in_queue_ring = true;
            match desired_tier {
                DrrTier::Interactive => self.queue_interactive_ring.push_back(user.clone()),
                DrrTier::Bulk => self.queue_bulk_ring.push_back(user.clone()),
            }
        } else if u.queue_tier != desired_tier {
            let old_tier = u.queue_tier;
            u.queue_tier = desired_tier;
            match old_tier {
                DrrTier::Interactive => {
                    Self::remove_from_ring(&mut self.queue_interactive_ring, user);
                }
                DrrTier::Bulk => Self::remove_from_ring(&mut self.queue_bulk_ring, user),
            }
            match desired_tier {
                DrrTier::Interactive => self.queue_interactive_ring.push_back(user.clone()),
                DrrTier::Bulk => self.queue_bulk_ring.push_back(user.clone()),
            }
        }
    }

    fn sync_paced_ring(&mut self, user: &UserKey, interactive_threshold: usize) {
        let Some(u) = self.users.get_mut(user) else {
            return;
        };
        if u.paced_demands.is_empty() {
            if u.in_paced_ring {
                u.in_paced_ring = false;
                u.paced_deficit = 0;
                u.paced_turn_active = false;
                match u.paced_tier {
                    DrrTier::Interactive => {
                        Self::remove_from_ring(&mut self.paced_interactive_ring, user);
                    }
                    DrrTier::Bulk => {
                        Self::remove_from_ring(&mut self.paced_bulk_ring, user);
                    }
                }
            }
            return;
        }

        let total_pending = u.paced_total_pending();
        let desired_tier = if total_pending <= interactive_threshold {
            DrrTier::Interactive
        } else {
            DrrTier::Bulk
        };

        if !u.in_paced_ring {
            u.paced_tier = desired_tier;
            u.in_paced_ring = true;
            match desired_tier {
                DrrTier::Interactive => self.paced_interactive_ring.push_back(user.clone()),
                DrrTier::Bulk => self.paced_bulk_ring.push_back(user.clone()),
            }
        } else if u.paced_tier != desired_tier {
            let old_tier = u.paced_tier;
            u.paced_tier = desired_tier;
            match old_tier {
                DrrTier::Interactive => {
                    Self::remove_from_ring(&mut self.paced_interactive_ring, user);
                }
                DrrTier::Bulk => Self::remove_from_ring(&mut self.paced_bulk_ring, user),
            }
            match desired_tier {
                DrrTier::Interactive => self.paced_interactive_ring.push_back(user.clone()),
                DrrTier::Bulk => self.paced_bulk_ring.push_back(user.clone()),
            }
        }
    }

    fn maybe_gc_user(&mut self, user: &UserKey, now: Instant) {
        let remove = if let Some(u) = self.users.get_mut(user) {
            if !u.is_idle() {
                false
            } else if let Some(b) = u.bucket.as_mut() {
                b.is_full(now)
            } else {
                true
            }
        } else {
            false
        };
        if remove {
            self.users.remove(user);
        }
    }

    fn gc_idle_users_if_needed(&mut self, now: Instant) {
        const SOFT_SWEEP_THRESHOLD: usize = 4096;
        const HARD_USER_CAP: usize = 65_536;
        const IDLE_BUCKET_TTL: Duration = Duration::from_secs(60);

        if self.users.len() < self.next_gc_threshold {
            return;
        }
        self.users.retain(|_, u| {
            if !u.is_idle() {
                return true;
            }
            if now.saturating_duration_since(u.last_active) >= IDLE_BUCKET_TTL {
                return false;
            }
            if let Some(b) = u.bucket.as_mut() {
                !b.is_full(now)
            } else {
                false
            }
        });
        if self.users.len() >= HARD_USER_CAP {
            let mut idle_by_age: Vec<(Instant, UserKey)> = self
                .users
                .iter()
                .filter(|(_, u)| u.is_idle())
                .map(|(k, u)| (u.last_active, k.clone()))
                .collect();
            idle_by_age.sort_by_key(|(ts, _)| *ts);
            let excess = self.users.len().saturating_sub(HARD_USER_CAP - 1);
            for (_, k) in idle_by_age.into_iter().take(excess) {
                self.users.remove(&k);
            }
        }
        // Amortize sweeps when many users are actively tracked so steady-state inserts stay O(1).
        self.next_gc_threshold = self
            .users
            .len()
            .saturating_mul(2)
            .clamp(SOFT_SWEEP_THRESHOLD, HARD_USER_CAP);
    }

    fn wake_all_consumers(&mut self) {
        while let Some(w) = self.consumer_waiters.pop_front() {
            w.wake();
        }
    }
}

#[derive(Debug)]
enum PacedGrantPoll {
    Granted(usize),
    Wait(Duration),
    Pending,
}

/// Deficit Round Robin (DRR) outbound fair-sharing scheduler with interactive priority tier,
/// optional per-user & node-wide token-bucket rate caps, and bounded per-user backpressure.
pub struct DrrScheduler {
    config: DrrConfig,
    state: Mutex<SchedulerState>,
    next_stream_id: AtomicU64,
    bytes_scheduled_interactive: AtomicU64,
    bytes_scheduled_bulk: AtomicU64,
    throttled_events: AtomicU64,
    closed_atomic: AtomicBool,
}

impl DrrScheduler {
    pub fn new(config: DrrConfig) -> Self {
        let now = Instant::now();
        let node_bucket = TokenBucket::new(config.node_rate_bps, config.quantum_bytes, now);
        let interactive_node_bucket = TokenBucket::new_interactive_fast(
            config.node_rate_bps,
            config.interactive_threshold_bytes,
            now,
        );
        Self {
            config,
            state: Mutex::new(SchedulerState {
                users: HashMap::new(),
                queue_interactive_ring: VecDeque::new(),
                queue_bulk_ring: VecDeque::new(),
                paced_interactive_ring: VecDeque::new(),
                paced_bulk_ring: VecDeque::new(),
                consumer_waiters: VecDeque::new(),
                node_bucket,
                interactive_node_bucket,
                closed: false,
                in_throttle_episode: false,
                next_gc_threshold: 4096,
                consecutive_interactive_queue_grants: 0,
                consecutive_interactive_paced_grants: 0,
            }),
            next_stream_id: AtomicU64::new(1),
            bytes_scheduled_interactive: AtomicU64::new(0),
            bytes_scheduled_bulk: AtomicU64::new(0),
            throttled_events: AtomicU64::new(0),
            closed_atomic: AtomicBool::new(false),
        }
    }

    pub fn config(&self) -> &DrrConfig {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn queue_handle(self: &Arc<Self>, user: UserKey) -> DrrQueueHandle {
        DrrQueueHandle {
            scheduler: Arc::clone(self),
            user,
        }
    }

    pub fn pace_body<B>(self: &Arc<Self>, user: UserKey, body: B) -> DrrPacedBody<B>
    where
        B: HyperBody<Data = Bytes>,
    {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        DrrPacedBody {
            inner: body,
            scheduler: Arc::clone(self),
            user,
            stream_id,
            buffered: VecDeque::new(),
            buffered_bytes: 0,
            pending_trailers: None,
            inner_eof: false,
            sleep: None,
            finished: false,
            registered: false,
        }
    }

    /// Non-blocking enqueue into `user`'s DRR queue, enforcing `max_queued_bytes_per_user`.
    pub fn try_enqueue(
        &self,
        user: UserKey,
        data: Bytes,
    ) -> std::result::Result<(), DrrTryEnqueueError> {
        if self.closed_atomic.load(Ordering::Acquire) {
            return Err(DrrTryEnqueueError::Closed);
        }
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > self.config.max_queued_bytes_per_user {
            return Err(DrrTryEnqueueError::ChunkExceedsMaxQueue {
                len: data.len(),
                limit: self.config.max_queued_bytes_per_user,
            });
        }

        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.closed {
            return Err(DrrTryEnqueueError::Closed);
        }
        let per_user_bps = self.config.per_user_rate_bps;
        let quantum = self.config.quantum_bytes.max(1);
        let max_q = self.config.max_queued_bytes_per_user;
        let threshold = self.config.interactive_threshold_bytes;

        if !st.users.contains_key(&user) {
            st.gc_idle_users_if_needed(now);
        }
        let u = st
            .users
            .entry(user.clone())
            .or_insert_with(|| UserQueueState::new(per_user_bps, quantum, now));
        u.last_active = now;
        if u.queued_bytes.saturating_add(data.len()) > max_q {
            return Err(DrrTryEnqueueError::Full {
                queued: u.queued_bytes,
                incoming: data.len(),
                limit: max_q,
            });
        }
        u.queued_bytes = u.queued_bytes.saturating_add(data.len());
        u.chunks.push_back(data);
        st.sync_queue_ring(&user, threshold);
        st.wake_all_consumers();
        Ok(())
    }

    /// Async enqueue into `user`'s DRR queue, waiting for space when `max_queued_bytes_per_user`
    /// is reached (backpressure).
    pub async fn enqueue(
        &self,
        user: UserKey,
        data: Bytes,
    ) -> std::result::Result<(), DrrEnqueueError> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > self.config.max_queued_bytes_per_user {
            return Err(DrrEnqueueError::ChunkExceedsMaxQueue {
                len: data.len(),
                limit: self.config.max_queued_bytes_per_user,
            });
        }

        std::future::poll_fn(|cx| {
            let now = Instant::now();
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.closed {
                return Poll::Ready(Err(DrrEnqueueError::Closed));
            }
            let per_user_bps = self.config.per_user_rate_bps;
            let quantum = self.config.quantum_bytes.max(1);
            let max_q = self.config.max_queued_bytes_per_user;
            let threshold = self.config.interactive_threshold_bytes;

            if !st.users.contains_key(&user) {
                st.gc_idle_users_if_needed(now);
            }
            let u = st
                .users
                .entry(user.clone())
                .or_insert_with(|| UserQueueState::new(per_user_bps, quantum, now));
            u.last_active = now;
            if u.queued_bytes.saturating_add(data.len()) > max_q {
                u.producer_waiters.push_back(cx.waker().clone());
                return Poll::Pending;
            }
            u.queued_bytes = u.queued_bytes.saturating_add(data.len());
            u.chunks.push_back(data.clone());
            st.sync_queue_ring(&user, threshold);
            st.wake_all_consumers();
            Poll::Ready(Ok(()))
        })
        .await
    }

    fn poll_enqueue_write(
        &self,
        user: &UserKey,
        buf: &[u8],
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "DRR scheduler closed",
            )));
        }
        let per_user_bps = self.config.per_user_rate_bps;
        let quantum = self.config.quantum_bytes.max(1);
        let max_q = self.config.max_queued_bytes_per_user;
        let threshold = self.config.interactive_threshold_bytes;

        if !st.users.contains_key(user) {
            st.gc_idle_users_if_needed(now);
        }
        let u = st
            .users
            .entry(user.clone())
            .or_insert_with(|| UserQueueState::new(per_user_bps, quantum, now));
        u.last_active = now;
        let avail = max_q.saturating_sub(u.queued_bytes);
        if avail == 0 {
            u.producer_waiters.push_back(cx.waker().clone());
            return Poll::Pending;
        }
        let take = buf.len().min(avail).min(quantum.max(1));
        u.queued_bytes = u.queued_bytes.saturating_add(take);
        u.chunks.push_back(Bytes::copy_from_slice(&buf[..take]));
        st.sync_queue_ring(user, threshold);
        st.wake_all_consumers();
        Poll::Ready(Ok(take))
    }

    fn close_user_producer(&self, user: &UserKey) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(u) = st.users.get_mut(user) {
            u.producer_closed = true;
        }
        st.wake_all_consumers();
    }

    pub fn user_queued_bytes(&self, user: &UserKey) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .users
            .get(user)
            .map_or(0, |u| u.queued_bytes)
    }

    /// Non-blocking DRR dequeue across interactive and bulk rings.
    pub fn try_dequeue(&self) -> DrrDequeuePoll {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        self.try_dequeue_locked(&mut st, Instant::now())
    }

    /// Async DRR dequeue, waiting cleanly when empty or rate-limited until next chunk or close.
    pub async fn dequeue(&self) -> Option<(UserKey, Bytes)> {
        let mut sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            if let Some(mut s) = sleep.take() {
                s.as_mut().await;
            }
            enum Step {
                Chunk(UserKey, Bytes),
                Wait(Duration),
                Closed,
            }
            let step = std::future::poll_fn(|cx| {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                match self.try_dequeue_locked(&mut st, Instant::now()) {
                    DrrDequeuePoll::Chunk(user, data) => Poll::Ready(Step::Chunk(user, data)),
                    DrrDequeuePoll::Throttled(dur) => Poll::Ready(Step::Wait(dur)),
                    DrrDequeuePoll::Closed => Poll::Ready(Step::Closed),
                    DrrDequeuePoll::Empty => {
                        st.consumer_waiters.push_back(cx.waker().clone());
                        Poll::Pending
                    }
                }
            })
            .await;

            match step {
                Step::Chunk(u, b) => return Some((u, b)),
                Step::Wait(dur) => {
                    sleep = Some(Box::pin(tokio::time::sleep(dur)));
                }
                Step::Closed => return None,
            }
        }
    }

    fn try_dequeue_locked(&self, st: &mut SchedulerState, now: Instant) -> DrrDequeuePoll {
        if st.queue_interactive_ring.is_empty() && st.queue_bulk_ring.is_empty() {
            return if st.closed {
                DrrDequeuePoll::Closed
            } else {
                DrrDequeuePoll::Empty
            };
        }

        let bulk_node_cap = st.node_bucket.as_ref().map(TokenBucket::max_single_grant);
        let int_node_cap = st
            .interactive_node_bucket
            .as_ref()
            .map(TokenBucket::max_single_grant);

        let tier_order =
            if st.consecutive_interactive_queue_grants >= 7 && !st.queue_bulk_ring.is_empty() {
                [DrrTier::Bulk, DrrTier::Interactive]
            } else {
                [DrrTier::Interactive, DrrTier::Bulk]
            };

        let mut earliest_wait: Option<Duration> = None;
        for _pass in 0..2 {
            let mut rotated_for_deficit = false;
            for tier in tier_order {
                let tier_node_cap = match tier {
                    DrrTier::Interactive => int_node_cap,
                    DrrTier::Bulk => bulk_node_cap,
                };
                let ring_len = match tier {
                    DrrTier::Interactive => st.queue_interactive_ring.len(),
                    DrrTier::Bulk => st.queue_bulk_ring.len(),
                };
                for _ in 0..ring_len {
                    let Some(user_key) = (match tier {
                        DrrTier::Interactive => st.queue_interactive_ring.pop_front(),
                        DrrTier::Bulk => st.queue_bulk_ring.pop_front(),
                    }) else {
                        break;
                    };

                    let quantum = self.config.quantum_bytes.max(1);
                    let result = {
                        let SchedulerState {
                            users,
                            node_bucket,
                            interactive_node_bucket,
                            ..
                        } = &mut *st;
                        let Some(u) = users.get_mut(&user_key) else {
                            continue;
                        };
                        if u.chunks.is_empty() {
                            u.in_queue_ring = false;
                            u.queue_deficit = 0;
                            u.queue_turn_active = false;
                            continue;
                        }

                        if !u.queue_turn_active {
                            u.queue_deficit = u.queue_deficit.saturating_add(quantum);
                            u.queue_turn_active = true;
                        }

                        let front_len = u.chunks.front().map_or(0, Bytes::len);
                        // Must rotate if small chunk exceeds remaining deficit and fits in a single quantum.
                        if front_len > u.queue_deficit && front_len <= quantum {
                            u.queue_turn_active = false;
                            Err(None)
                        } else {
                            let desired_grant = if front_len <= u.queue_deficit {
                                front_len
                            } else {
                                u.queue_deficit.max(1)
                            };
                            let desired_grant = match tier_node_cap {
                                Some(nc) => desired_grant.min(nc),
                                None => desired_grant,
                            };
                            let user_res = if let Some(user_bucket) = u.bucket.as_mut() {
                                user_bucket
                                    .check(desired_grant, now)
                                    .map(|allowed| desired_grant.min(allowed))
                            } else {
                                Ok(desired_grant)
                            };
                            match user_res {
                                Ok(user_grant) => {
                                    let active_node_bucket = match tier {
                                        DrrTier::Interactive => interactive_node_bucket.as_mut(),
                                        DrrTier::Bulk => node_bucket.as_mut(),
                                    };
                                    if let Some(nb) = active_node_bucket {
                                        match nb.check(user_grant, now) {
                                            Ok(node_allowed) => Ok(user_grant.min(node_allowed)),
                                            Err(wait) => Err(Some(wait)),
                                        }
                                    } else {
                                        Ok(user_grant)
                                    }
                                }
                                Err(wait) => Err(Some(wait)),
                            }
                        }
                    };

                    match result {
                        Ok(grant) => {
                            let mut producer_waiters = VecDeque::new();
                            let chunk = {
                                let u = st.users.get_mut(&user_key).expect("checked above");
                                let front = u.chunks.front_mut().expect("non-empty checked");
                                let taken = if front.len() <= grant {
                                    u.chunks.pop_front().expect("checked")
                                } else {
                                    front.split_to(grant)
                                };
                                let taken_len = taken.len();
                                u.queued_bytes = u.queued_bytes.saturating_sub(taken_len);
                                u.queue_deficit = u.queue_deficit.saturating_sub(taken_len);
                                u.last_active = now;

                                if let Some(user_bucket) = u.bucket.as_mut() {
                                    user_bucket.consume(taken_len);
                                }
                                match tier {
                                    DrrTier::Interactive => {
                                        if let Some(ib) = st.interactive_node_bucket.as_mut() {
                                            ib.consume(taken_len);
                                        }
                                        if let Some(nb) = st.node_bucket.as_mut() {
                                            nb.debit_with_floor(taken_len);
                                        }
                                    }
                                    DrrTier::Bulk => {
                                        if let Some(nb) = st.node_bucket.as_mut() {
                                            nb.consume(taken_len);
                                        }
                                    }
                                }

                                if u.chunks.is_empty() {
                                    u.in_queue_ring = false;
                                    u.queue_deficit = 0;
                                    u.queue_turn_active = false;
                                } else {
                                    let next_len = u.chunks.front().map_or(0, Bytes::len);
                                    let stay_front = u.queue_deficit > 0
                                        && (next_len <= u.queue_deficit || next_len > quantum);
                                    if stay_front {
                                        match tier {
                                            DrrTier::Interactive => {
                                                st.queue_interactive_ring
                                                    .push_front(user_key.clone());
                                            }
                                            DrrTier::Bulk => {
                                                st.queue_bulk_ring.push_front(user_key.clone());
                                            }
                                        }
                                    } else {
                                        u.queue_turn_active = false;
                                        match tier {
                                            DrrTier::Interactive => {
                                                st.queue_interactive_ring
                                                    .push_back(user_key.clone());
                                            }
                                            DrrTier::Bulk => {
                                                st.queue_bulk_ring.push_back(user_key.clone());
                                            }
                                        }
                                    }
                                }
                                std::mem::swap(&mut producer_waiters, &mut u.producer_waiters);
                                taken
                            };

                            st.in_throttle_episode = false;
                            st.sync_queue_ring(&user_key, self.config.interactive_threshold_bytes);
                            st.maybe_gc_user(&user_key, now);
                            match tier {
                                DrrTier::Interactive => {
                                    st.consecutive_interactive_queue_grants =
                                        st.consecutive_interactive_queue_grants.saturating_add(1);
                                    self.bytes_scheduled_interactive
                                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                                }
                                DrrTier::Bulk => {
                                    st.consecutive_interactive_queue_grants = 0;
                                    self.bytes_scheduled_bulk
                                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                                }
                            }
                            while let Some(w) = producer_waiters.pop_front() {
                                w.wake();
                            }
                            return DrrDequeuePoll::Chunk(user_key, chunk);
                        }
                        Err(Some(wait)) => {
                            earliest_wait = Some(match earliest_wait {
                                Some(cur) => cur.min(wait),
                                None => wait,
                            });
                            match tier {
                                DrrTier::Interactive => {
                                    st.queue_interactive_ring.push_back(user_key)
                                }
                                DrrTier::Bulk => st.queue_bulk_ring.push_back(user_key),
                            }
                        }
                        Err(None) => {
                            rotated_for_deficit = true;
                            match tier {
                                DrrTier::Interactive => {
                                    st.queue_interactive_ring.push_back(user_key)
                                }
                                DrrTier::Bulk => st.queue_bulk_ring.push_back(user_key),
                            }
                        }
                    }
                }
            }
            if !rotated_for_deficit {
                break;
            }
        }

        if let Some(wait) = earliest_wait {
            if !st.in_throttle_episode {
                st.in_throttle_episode = true;
                self.throttled_events.fetch_add(1, Ordering::Relaxed);
            }
            DrrDequeuePoll::Throttled(wait)
        } else if st.closed {
            DrrDequeuePoll::Closed
        } else {
            DrrDequeuePoll::Empty
        }
    }

    pub fn close(&self) {
        self.closed_atomic.store(true, Ordering::Release);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.closed = true;
        st.wake_all_consumers();
        for u in st.users.values_mut() {
            while let Some(w) = u.producer_waiters.pop_front() {
                w.wake();
            }
            for d in &mut u.paced_demands {
                if let Some(w) = d.waker.take() {
                    w.wake();
                }
            }
        }
    }

    fn poll_paced_grant(
        &self,
        user: &UserKey,
        stream_id: u64,
        next_chunk_len: usize,
        pending_hint: usize,
        cx: &mut Context<'_>,
    ) -> PacedGrantPoll {
        let now = Instant::now();
        let mut to_wake: Vec<Waker> = Vec::new();
        let outcome = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let per_user_bps = self.config.per_user_rate_bps;
            let quantum = self.config.quantum_bytes.max(1);
            let threshold = self.config.interactive_threshold_bytes;

            {
                if !st.users.contains_key(user) {
                    st.gc_idle_users_if_needed(now);
                }
                let u = st
                    .users
                    .entry(user.clone())
                    .or_insert_with(|| UserQueueState::new(per_user_bps, quantum, now));
                u.last_active = now;
                if let Some(existing) = u
                    .paced_demands
                    .iter_mut()
                    .find(|d| d.stream_id == stream_id)
                {
                    existing.next_chunk_len = next_chunk_len;
                    existing.pending_hint = pending_hint;
                    existing.waker = Some(cx.waker().clone());
                } else {
                    u.paced_demands.push_back(PacedDemand {
                        stream_id,
                        next_chunk_len,
                        pending_hint,
                        waker: Some(cx.waker().clone()),
                    });
                }
            }
            st.sync_paced_ring(user, threshold);

            let bulk_node_cap = st.node_bucket.as_ref().map(TokenBucket::max_single_grant);
            let int_node_cap = st
                .interactive_node_bucket
                .as_ref()
                .map(TokenBucket::max_single_grant);

            let tier_order =
                if st.consecutive_interactive_paced_grants >= 7 && !st.paced_bulk_ring.is_empty() {
                    [DrrTier::Bulk, DrrTier::Interactive]
                } else {
                    [DrrTier::Interactive, DrrTier::Bulk]
                };

            let mut earliest_wait: Option<Duration> = None;
            let mut caller_wait: Option<Duration> = None;
            let mut result = None;

            'pass_loop: for _pass in 0..2 {
                let mut rotated_for_deficit = false;
                for tier in tier_order {
                    let tier_node_cap = match tier {
                        DrrTier::Interactive => int_node_cap,
                        DrrTier::Bulk => bulk_node_cap,
                    };
                    let ring_len = match tier {
                        DrrTier::Interactive => st.paced_interactive_ring.len(),
                        DrrTier::Bulk => st.paced_bulk_ring.len(),
                    };
                    for _ in 0..ring_len {
                        let Some(candidate_key) = (match tier {
                            DrrTier::Interactive => st.paced_interactive_ring.pop_front(),
                            DrrTier::Bulk => st.paced_bulk_ring.pop_front(),
                        }) else {
                            break;
                        };

                        let check = {
                            let SchedulerState {
                                users,
                                node_bucket,
                                interactive_node_bucket,
                                ..
                            } = &mut *st;
                            let Some(cu) = users.get_mut(&candidate_key) else {
                                continue;
                            };
                            if cu.paced_demands.is_empty() {
                                cu.in_paced_ring = false;
                                cu.paced_deficit = 0;
                                cu.paced_turn_active = false;
                                continue;
                            }
                            if !cu.paced_turn_active {
                                cu.paced_deficit = cu.paced_deficit.saturating_add(quantum);
                                cu.paced_turn_active = true;
                            }
                            let front_demand = cu.paced_demands.front().expect("checked");
                            let chunk_len = front_demand.next_chunk_len;
                            let target_stream = front_demand.stream_id;

                            if chunk_len > cu.paced_deficit && chunk_len <= quantum {
                                cu.paced_turn_active = false;
                                Err(None)
                            } else {
                                let desired = if chunk_len <= cu.paced_deficit {
                                    chunk_len
                                } else {
                                    cu.paced_deficit.max(1)
                                };
                                let desired = match tier_node_cap {
                                    Some(nc) => desired.min(nc),
                                    None => desired,
                                };
                                let user_res = if let Some(ub) = cu.bucket.as_mut() {
                                    ub.check(desired, now).map(|allowed| desired.min(allowed))
                                } else {
                                    Ok(desired)
                                };
                                match user_res {
                                    Ok(user_grant) => {
                                        let active_node_bucket = match tier {
                                            DrrTier::Interactive => {
                                                interactive_node_bucket.as_mut()
                                            }
                                            DrrTier::Bulk => node_bucket.as_mut(),
                                        };
                                        if let Some(nb) = active_node_bucket {
                                            match nb.check(user_grant, now) {
                                                Ok(node_allowed) => Ok((
                                                    target_stream,
                                                    user_grant.min(node_allowed),
                                                )),
                                                Err(wait) => Err(Some(wait)),
                                            }
                                        } else {
                                            Ok((target_stream, user_grant))
                                        }
                                    }
                                    Err(wait) => Err(Some(wait)),
                                }
                            }
                        };

                        match check {
                            Ok((winner_stream, grant)) => {
                                if candidate_key == *user && winner_stream == stream_id {
                                    match tier {
                                        DrrTier::Interactive => {
                                            if let Some(ib) = st.interactive_node_bucket.as_mut() {
                                                ib.consume(grant);
                                            }
                                            if let Some(nb) = st.node_bucket.as_mut() {
                                                nb.debit_with_floor(grant);
                                            }
                                        }
                                        DrrTier::Bulk => {
                                            if let Some(nb) = st.node_bucket.as_mut() {
                                                nb.consume(grant);
                                            }
                                        }
                                    }
                                    {
                                        let cu = st.users.get_mut(&candidate_key).expect("checked");
                                        cu.paced_deficit = cu.paced_deficit.saturating_sub(grant);
                                        cu.last_active = now;
                                        if let Some(ub) = cu.bucket.as_mut() {
                                            ub.consume(grant);
                                        }

                                        // Remove the caller's active poll entry on grant so an unpolled
                                        // downstream-stalled stream can never cause cross-user HoL deadlock.
                                        let _ = cu.paced_demands.pop_front();

                                        let stay_front = cu.paced_deficit > 0
                                            && cu.paced_demands.front().is_some_and(|f| {
                                                f.next_chunk_len <= cu.paced_deficit
                                                    || f.next_chunk_len > quantum
                                            });
                                        if cu.paced_demands.is_empty() {
                                            cu.in_paced_ring = false;
                                            cu.paced_deficit = 0;
                                            cu.paced_turn_active = false;
                                        } else if stay_front {
                                            match tier {
                                                DrrTier::Interactive => {
                                                    st.paced_interactive_ring
                                                        .push_front(candidate_key.clone());
                                                }
                                                DrrTier::Bulk => {
                                                    st.paced_bulk_ring
                                                        .push_front(candidate_key.clone());
                                                }
                                            }
                                        } else {
                                            cu.paced_turn_active = false;
                                            match tier {
                                                DrrTier::Interactive => {
                                                    st.paced_interactive_ring
                                                        .push_back(candidate_key.clone());
                                                }
                                                DrrTier::Bulk => {
                                                    st.paced_bulk_ring
                                                        .push_back(candidate_key.clone());
                                                }
                                            }
                                        }
                                    }
                                    st.maybe_gc_user(&candidate_key, now);

                                    st.in_throttle_episode = false;
                                    match tier {
                                        DrrTier::Interactive => {
                                            st.consecutive_interactive_paced_grants = st
                                                .consecutive_interactive_paced_grants
                                                .saturating_add(1);
                                            self.bytes_scheduled_interactive
                                                .fetch_add(grant as u64, Ordering::Relaxed);
                                        }
                                        DrrTier::Bulk => {
                                            st.consecutive_interactive_paced_grants = 0;
                                            self.bytes_scheduled_bulk
                                                .fetch_add(grant as u64, Ordering::Relaxed);
                                        }
                                    }

                                    // Wake the next parked stream so concurrent streams keep flowing.
                                    if let Some(next_user) = st
                                        .paced_interactive_ring
                                        .front()
                                        .or_else(|| st.paced_bulk_ring.front())
                                        .cloned()
                                        && let Some(nu) = st.users.get_mut(&next_user)
                                        && let Some(nd) = nu.paced_demands.front_mut()
                                        && let Some(w) = nd.waker.take()
                                    {
                                        to_wake.push(w);
                                    }

                                    result = Some(PacedGrantPoll::Granted(grant));
                                    break 'pass_loop;
                                } else {
                                    // Another user/stream won this round: put it back at front and wake it.
                                    match tier {
                                        DrrTier::Interactive => {
                                            st.paced_interactive_ring
                                                .push_front(candidate_key.clone());
                                        }
                                        DrrTier::Bulk => {
                                            st.paced_bulk_ring.push_front(candidate_key.clone());
                                        }
                                    }
                                    if let Some(cu) = st.users.get_mut(&candidate_key)
                                        && let Some(fd) = cu.paced_demands.front_mut()
                                        && let Some(w) = fd.waker.take()
                                    {
                                        to_wake.push(w);
                                    }
                                    if let Some(wait) = caller_wait {
                                        if let Some(u) = st.users.get_mut(user) {
                                            u.paced_demands.retain(|d| d.stream_id != stream_id);
                                        }
                                        st.sync_paced_ring(user, threshold);
                                        st.maybe_gc_user(user, now);
                                        if !st.in_throttle_episode {
                                            st.in_throttle_episode = true;
                                            self.throttled_events.fetch_add(1, Ordering::Relaxed);
                                        }
                                        result = Some(PacedGrantPoll::Wait(wait));
                                    } else {
                                        result = Some(PacedGrantPoll::Pending);
                                    }
                                    break 'pass_loop;
                                }
                            }
                            Err(Some(wait)) => {
                                earliest_wait = Some(match earliest_wait {
                                    Some(cur) => cur.min(wait),
                                    None => wait,
                                });
                                if candidate_key == *user {
                                    caller_wait = Some(match caller_wait {
                                        Some(cur) => cur.min(wait),
                                        None => wait,
                                    });
                                }
                                match tier {
                                    DrrTier::Interactive => {
                                        st.paced_interactive_ring.push_back(candidate_key);
                                    }
                                    DrrTier::Bulk => st.paced_bulk_ring.push_back(candidate_key),
                                }
                            }
                            Err(None) => {
                                rotated_for_deficit = true;
                                match tier {
                                    DrrTier::Interactive => {
                                        st.paced_interactive_ring.push_back(candidate_key);
                                    }
                                    DrrTier::Bulk => st.paced_bulk_ring.push_back(candidate_key),
                                }
                            }
                        }
                    }
                }
                if result.is_some() || !rotated_for_deficit {
                    break;
                }
            }

            result.unwrap_or_else(|| {
                if let Some(wait) = caller_wait.or(earliest_wait) {
                    if let Some(u) = st.users.get_mut(user) {
                        u.paced_demands.retain(|d| d.stream_id != stream_id);
                    }
                    st.sync_paced_ring(user, threshold);
                    st.maybe_gc_user(user, now);
                    if !st.in_throttle_episode {
                        st.in_throttle_episode = true;
                        self.throttled_events.fetch_add(1, Ordering::Relaxed);
                    }
                    PacedGrantPoll::Wait(wait)
                } else {
                    PacedGrantPoll::Pending
                }
            })
        };

        for w in to_wake {
            w.wake();
        }
        outcome
    }

    fn unregister_paced_stream(&self, user: &UserKey, stream_id: u64) {
        let now = Instant::now();
        let mut to_wake: Option<Waker> = None;
        {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let quantum = self.config.quantum_bytes.max(1);
            if let Some(u) = st.users.get_mut(user) {
                u.paced_demands.retain(|d| d.stream_id != stream_id);
                u.last_active = now;
                if u.paced_demands.is_empty() {
                    u.paced_deficit = 0;
                    u.paced_turn_active = false;
                } else if u.paced_turn_active
                    && u.paced_demands.front().is_some_and(|f| {
                        f.next_chunk_len > u.paced_deficit && f.next_chunk_len <= quantum
                    })
                {
                    u.paced_turn_active = false;
                }
            }
            st.sync_paced_ring(user, self.config.interactive_threshold_bytes);
            st.maybe_gc_user(user, now);

            if let Some(next_user) = st
                .paced_interactive_ring
                .front()
                .or_else(|| st.paced_bulk_ring.front())
                .cloned()
                && let Some(nu) = st.users.get_mut(&next_user)
                && let Some(nd) = nu.paced_demands.front_mut()
            {
                to_wake = nd.waker.take();
            }
        }
        if let Some(w) = to_wake {
            w.wake();
        }
    }

    pub fn tracked_user_entries(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .users
            .len()
    }

    pub fn metrics_snapshot(&self) -> DrrMetricsSnapshot {
        let active_users = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active_user_count();
        DrrMetricsSnapshot {
            active_users,
            bytes_scheduled_interactive: self.bytes_scheduled_interactive.load(Ordering::Relaxed),
            bytes_scheduled_bulk: self.bytes_scheduled_bulk.load(Ordering::Relaxed),
            throttled_events: self.throttled_events.load(Ordering::Relaxed),
        }
    }

    pub fn render_prometheus(&self, out: &mut String) {
        let snap = self.metrics_snapshot();

        let _ = writeln!(
            out,
            "# HELP raddy_drr_active_users Currently active user queues in the DRR scheduler."
        );
        let _ = writeln!(out, "# TYPE raddy_drr_active_users gauge");
        let _ = writeln!(out, "raddy_drr_active_users {}", snap.active_users);

        let _ = writeln!(
            out,
            "# HELP raddy_drr_bytes_scheduled_total Total bytes scheduled by DRR priority tier."
        );
        let _ = writeln!(out, "# TYPE raddy_drr_bytes_scheduled_total counter");
        let _ = writeln!(
            out,
            "raddy_drr_bytes_scheduled_total{{tier=\"interactive\"}} {}",
            snap.bytes_scheduled_interactive
        );
        let _ = writeln!(
            out,
            "raddy_drr_bytes_scheduled_total{{tier=\"bulk\"}} {}",
            snap.bytes_scheduled_bulk
        );

        let _ = writeln!(
            out,
            "# HELP raddy_drr_throttled_events_total Total rate-limiter throttle events in the DRR scheduler."
        );
        let _ = writeln!(out, "# TYPE raddy_drr_throttled_events_total counter");
        let _ = writeln!(
            out,
            "raddy_drr_throttled_events_total {}",
            snap.throttled_events
        );
    }
}

/// Per-user handle supporting async/sync chunk enqueueing and `tokio::io::AsyncWrite`
/// with bounded per-user queue backpressure.
#[derive(Clone)]
pub struct DrrQueueHandle {
    scheduler: Arc<DrrScheduler>,
    user: UserKey,
}

impl DrrQueueHandle {
    pub fn user(&self) -> &UserKey {
        &self.user
    }

    pub fn queued_bytes(&self) -> usize {
        self.scheduler.user_queued_bytes(&self.user)
    }

    pub fn try_enqueue(&self, data: Bytes) -> std::result::Result<(), DrrTryEnqueueError> {
        self.scheduler.try_enqueue(self.user.clone(), data)
    }

    pub async fn enqueue(&self, data: Bytes) -> std::result::Result<(), DrrEnqueueError> {
        self.scheduler.enqueue(self.user.clone(), data).await
    }

    pub fn close(&self) {
        self.scheduler.close_user_producer(&self.user);
    }
}

impl AsyncWrite for DrrQueueHandle {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.scheduler.poll_enqueue_write(&self.user, buf, cx)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.scheduler.close_user_producer(&self.user);
        Poll::Ready(Ok(()))
    }
}

/// `hyper::body::Body` wrapper that schedules downstream response/tunnel frames through
/// [`DrrScheduler`] while exerting upstream backpressure at `max_queued_bytes_per_user`.
pub struct DrrPacedBody<B: HyperBody<Data = Bytes>> {
    inner: B,
    scheduler: Arc<DrrScheduler>,
    user: UserKey,
    stream_id: u64,
    buffered: VecDeque<Bytes>,
    buffered_bytes: usize,
    pending_trailers: Option<Frame<Bytes>>,
    inner_eof: bool,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    finished: bool,
    registered: bool,
}

impl<B: HyperBody<Data = Bytes> + Sync> DrrPacedBody<B> {
    pub fn boxed(self) -> BoxBody<Bytes, BoxError>
    where
        B: Send + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        self.map_err(Into::into).boxed()
    }
}

impl<B: HyperBody<Data = Bytes>> Drop for DrrPacedBody<B> {
    fn drop(&mut self) {
        if self.registered {
            self.registered = false;
            self.scheduler
                .unregister_paced_stream(&self.user, self.stream_id);
        }
    }
}

impl<B: HyperBody<Data = Bytes> + Unpin> HyperBody for DrrPacedBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if !this.scheduler.is_enabled() {
            return Pin::new(&mut this.inner).poll_frame(cx);
        }
        if this.finished {
            return Poll::Ready(None);
        }

        let max_buf = this.scheduler.config.max_queued_bytes_per_user.max(1);
        let threshold = this.scheduler.config.interactive_threshold_bytes;
        let fill_target =
            max_buf.min(threshold.saturating_add(this.scheduler.config.quantum_bytes));

        while !this.inner_eof
            && this.buffered_bytes < fill_target
            && this.pending_trailers.is_none()
        {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => {
                        if !data.is_empty() {
                            this.buffered_bytes = this.buffered_bytes.saturating_add(data.len());
                            this.buffered.push_back(data);
                        }
                    }
                    Err(non_data_frame) => {
                        this.pending_trailers = Some(non_data_frame);
                        break;
                    }
                },
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    if this.registered {
                        this.registered = false;
                        this.scheduler
                            .unregister_paced_stream(&this.user, this.stream_id);
                    }
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    this.inner_eof = true;
                    break;
                }
                Poll::Pending => break,
            }
        }

        if this.buffered.is_empty() {
            if let Some(trailers) = this.pending_trailers.take() {
                return Poll::Ready(Some(Ok(trailers)));
            }
            if this.inner_eof {
                this.finished = true;
                if this.registered {
                    this.registered = false;
                    this.scheduler
                        .unregister_paced_stream(&this.user, this.stream_id);
                }
                return Poll::Ready(None);
            }
            if this.registered {
                this.registered = false;
                this.scheduler
                    .unregister_paced_stream(&this.user, this.stream_id);
            }
            return Poll::Pending;
        }

        if let Some(sleep) = this.sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => this.sleep = None,
            }
        }

        let front_len = this.buffered.front().map_or(0, Bytes::len);
        let hint_lower = this.inner.size_hint().lower().min(usize::MAX as u64) as usize;
        let pending_hint = if this.inner_eof {
            this.buffered_bytes
        } else {
            this.buffered_bytes.saturating_add(hint_lower)
        };

        this.registered = true;
        match this.scheduler.poll_paced_grant(
            &this.user,
            this.stream_id,
            front_len,
            pending_hint,
            cx,
        ) {
            PacedGrantPoll::Granted(n) => {
                let out = {
                    let front = this.buffered.front_mut().expect("checked non-empty");
                    if front.len() <= n {
                        this.buffered.pop_front().expect("checked")
                    } else {
                        front.split_to(n)
                    }
                };
                this.buffered_bytes = this.buffered_bytes.saturating_sub(out.len());
                if this.buffered.is_empty() && this.inner_eof && this.pending_trailers.is_none() {
                    this.registered = false;
                    this.scheduler
                        .unregister_paced_stream(&this.user, this.stream_id);
                }
                Poll::Ready(Some(Ok(Frame::data(out))))
            }
            PacedGrantPoll::Wait(dur) => {
                let mut sleep = Box::pin(tokio::time::sleep(dur));
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.sleep = Some(sleep);
                        Poll::Pending
                    }
                    Poll::Ready(()) => {
                        // Timer fired immediately; ask executor to re-poll.
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            }
            PacedGrantPoll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        if !self.scheduler.is_enabled() {
            return self.inner.is_end_stream();
        }
        self.finished
            || (self.buffered.is_empty()
                && self.pending_trailers.is_none()
                && (self.inner_eof || self.inner.is_end_stream()))
    }

    fn size_hint(&self) -> SizeHint {
        if !self.scheduler.is_enabled() {
            return self.inner.size_hint();
        }
        let mut hint = self.inner.size_hint();
        let extra = self.buffered_bytes as u64;
        hint.set_lower(hint.lower().saturating_add(extra));
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(extra));
        }
        hint
    }
}

/// Keeps `active_user_count` deduplicated helper available for external inspection.
pub fn distinct_user_count<'a>(users: impl IntoIterator<Item = &'a UserKey>) -> usize {
    users.into_iter().collect::<HashSet<_>>().len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{Empty, Full, StreamBody};
    use std::net::Ipv4Addr;
    use tokio::io::AsyncWriteExt;

    fn ip_user(last_octet: u8) -> UserKey {
        UserKey::ClientIp(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)))
    }

    #[tokio::test]
    async fn interactive_streams_prioritized_ahead_of_bulk_10_stream_saturation() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 16_384,
            interactive_threshold_bytes: 4_096,
            per_user_rate_bps: 0,
            node_rate_bps: 0,
            max_queued_bytes_per_user: 4 * 1024 * 1024,
        }));

        // Saturate 10 bulk users with 64 KiB each.
        for i in 1..=10u8 {
            sched
                .try_enqueue(ip_user(i), Bytes::from(vec![i; 64 * 1024]))
                .unwrap();
        }
        // Enqueue 1 interactive user with 512 B.
        let interactive = UserKey::Session("interactive-1".to_owned());
        sched
            .try_enqueue(interactive.clone(), Bytes::from_static(b"ping"))
            .unwrap();

        // First dequeue MUST serve the interactive user immediately before all bulk chunks.
        let (first_user, first_chunk) = sched.dequeue().await.unwrap();
        assert_eq!(first_user, interactive);
        assert_eq!(&first_chunk[..], b"ping");

        // Now test concurrent DrrPacedBody tasks: 10 bulk bodies (256 KiB each) + 1 interactive body.
        let paced_sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 16_384,
            interactive_threshold_bytes: 4_096,
            per_user_rate_bps: 0,
            node_rate_bps: 8_000_000, // 1 MB/s node cap so contention occurs
            max_queued_bytes_per_user: 1024 * 1024,
        }));

        let completion_order = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut handles = Vec::new();
        for i in 1..=10u8 {
            let s = Arc::clone(&paced_sched);
            let order = Arc::clone(&completion_order);
            let chunks: Vec<Result<Frame<Bytes>, BoxError>> = (0..4)
                .map(|_| Ok(Frame::data(Bytes::from(vec![i; 32 * 1024]))))
                .collect();
            let body = StreamBody::new(futures_util::stream::iter(chunks));
            let mut paced = s.pace_body(ip_user(100 + i), body);
            handles.push(tokio::spawn(async move {
                while let Some(frame) = paced.frame().await {
                    let _ = frame.unwrap();
                }
                order.lock().unwrap().push(format!("bulk-{i}"));
            }));
        }

        // Yield once so bulk streams register demand, then spawn interactive stream.
        tokio::task::yield_now().await;
        let s_int = Arc::clone(&paced_sched);
        let order_int = Arc::clone(&completion_order);
        let mut paced_int = s_int.pace_body(
            UserKey::Session("int-fast".to_owned()),
            Full::new(Bytes::from_static(b"interactive-ack")).map_err(BoxError::from),
        );
        let int_handle = tokio::spawn(async move {
            let mut out = Vec::new();
            while let Some(frame) = paced_int.frame().await {
                if let Ok(d) = frame.unwrap().into_data() {
                    out.extend_from_slice(&d);
                }
            }
            assert_eq!(&out[..], b"interactive-ack");
            order_int.lock().unwrap().push("interactive".to_owned());
        });

        int_handle.await.unwrap();
        for h in handles {
            h.await.unwrap();
        }

        let order = completion_order.lock().unwrap();
        assert_eq!(order.first().map(String::as_str), Some("interactive"));
        let snap = paced_sched.metrics_snapshot();
        assert!(snap.bytes_scheduled_interactive >= 15);
        assert!(snap.bytes_scheduled_bulk >= 10 * 128 * 1024);
    }

    #[tokio::test]
    async fn drr_round_robin_fair_sharing_across_bulk_users() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 4_096,
            interactive_threshold_bytes: 512,
            per_user_rate_bps: 0,
            node_rate_bps: 0,
            max_queued_bytes_per_user: 1024 * 1024,
        }));

        let u1 = ip_user(1);
        let u2 = ip_user(2);
        sched
            .try_enqueue(u1.clone(), Bytes::from(vec![1u8; 16_384]))
            .unwrap();
        sched
            .try_enqueue(u2.clone(), Bytes::from(vec![2u8; 16_384]))
            .unwrap();

        let mut seq = Vec::new();
        for _ in 0..8 {
            let (u, chunk) = sched.dequeue().await.unwrap();
            assert_eq!(chunk.len(), 4_096);
            seq.push(u);
        }
        assert_eq!(
            seq,
            vec![
                u1.clone(),
                u2.clone(),
                u1.clone(),
                u2.clone(),
                u1.clone(),
                u2.clone(),
                u1,
                u2
            ]
        );
    }

    #[tokio::test]
    async fn per_user_and_node_rate_caps_enforce_pacing() {
        // Per-user cap: 80_000 bps = 10_000 B/s. Burst = 2500 B. Sending 10_000 B takes >= 0.6s.
        let user_sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 4_096,
            interactive_threshold_bytes: 512,
            per_user_rate_bps: 80_000,
            node_rate_bps: 0,
            max_queued_bytes_per_user: 1024 * 1024,
        }));
        user_sched
            .try_enqueue(ip_user(1), Bytes::from(vec![0xaa; 10_000]))
            .unwrap();

        let start = Instant::now();
        let mut got = 0usize;
        while got < 10_000 {
            let (_, chunk) = user_sched.dequeue().await.unwrap();
            got += chunk.len();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(550),
            "expected per-user rate pacing >= 550ms, got {elapsed:?}"
        );
        assert!(user_sched.metrics_snapshot().throttled_events > 0);

        // Node cap: 160_000 bps = 20_000 B/s across 2 users (10_000 B each = 20_000 B total).
        let node_sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 4_096,
            interactive_threshold_bytes: 512,
            per_user_rate_bps: 0,
            node_rate_bps: 160_000,
            max_queued_bytes_per_user: 1024 * 1024,
        }));
        node_sched
            .try_enqueue(ip_user(1), Bytes::from(vec![1; 10_000]))
            .unwrap();
        node_sched
            .try_enqueue(ip_user(2), Bytes::from(vec![2; 10_000]))
            .unwrap();

        let start = Instant::now();
        let mut total = 0usize;
        while total < 20_000 {
            let (_, chunk) = node_sched.dequeue().await.unwrap();
            total += chunk.len();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(650),
            "expected node rate pacing >= 650ms, got {elapsed:?}"
        );
        assert!(node_sched.metrics_snapshot().throttled_events > 0);
    }

    #[tokio::test]
    async fn backpressure_enforces_max_queued_bytes_per_user() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 1024,
            interactive_threshold_bytes: 256,
            per_user_rate_bps: 0,
            node_rate_bps: 0,
            max_queued_bytes_per_user: 4096,
        }));

        let user = ip_user(7);
        let mut handle = sched.queue_handle(user.clone());

        // Fill up to 4096 bytes.
        handle.try_enqueue(Bytes::from(vec![1; 3072])).unwrap();
        handle.try_enqueue(Bytes::from(vec![2; 1024])).unwrap();
        assert_eq!(handle.queued_bytes(), 4096);

        // Next try_enqueue fails with Full.
        assert!(matches!(
            handle.try_enqueue(Bytes::from_static(b"x")),
            Err(DrrTryEnqueueError::Full {
                queued: 4096,
                incoming: 1,
                limit: 4096
            })
        ));

        // AsyncWrite / async enqueue blocks until dequeue drains space.
        let writer_task = tokio::spawn(async move {
            handle.write_all(&[3u8; 2048]).await.unwrap();
            handle.shutdown().await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            !writer_task.is_finished(),
            "writer must block under backpressure"
        );

        let mut drained = 0usize;
        while drained < 4096 + 2048 {
            let (_, chunk) = sched.dequeue().await.unwrap();
            drained += chunk.len();
        }
        writer_task.await.unwrap();
        assert_eq!(drained, 6144);
        assert_eq!(sched.user_queued_bytes(&user), 0);
    }

    #[tokio::test]
    async fn disabled_scheduler_passes_body_through_and_renders_prometheus() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig::default()));
        let mut passthrough =
            sched.pace_body(ip_user(9), Empty::<Bytes>::new().map_err(BoxError::from));
        assert!(passthrough.frame().await.is_none());

        let enabled = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            ..Default::default()
        }));
        enabled
            .try_enqueue(ip_user(1), Bytes::from_static(b"abc"))
            .unwrap();
        assert_eq!(enabled.metrics_snapshot().active_users, 1);
        let _ = enabled.dequeue().await.unwrap();
        enabled.close();
        assert!(enabled.dequeue().await.is_none());

        let mut prom = String::new();
        enabled.render_prometheus(&mut prom);
        assert!(prom.contains("raddy_drr_active_users 0\n"));
        assert!(prom.contains("raddy_drr_bytes_scheduled_total{tier=\"interactive\"} 3\n"));
        assert!(prom.contains("raddy_drr_bytes_scheduled_total{tier=\"bulk\"} 0\n"));
        assert!(prom.contains("raddy_drr_throttled_events_total 0\n"));
    }

    #[tokio::test]
    async fn stalled_slow_reader_does_not_deadlock_other_users() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 16_384,
            interactive_threshold_bytes: 4_096,
            per_user_rate_bps: 0,
            node_rate_bps: 0,
            max_queued_bytes_per_user: 1024 * 1024,
        }));

        // Stalled stream takes 1 partial frame (16 KiB out of a 64 KiB frame) and stops polling.
        let stalled_chunks = vec![Ok::<_, BoxError>(Frame::data(Bytes::from(vec![
            0x11;
            64 * 1024
        ])))];
        let mut stalled_body = sched.pace_body(
            ip_user(1),
            StreamBody::new(futures_util::stream::iter(stalled_chunks)),
        );
        let first = stalled_body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(first.len(), 16_384);
        // Keep `stalled_body` alive without ever polling it again (simulating stalled TCP/H2 window).

        // Other bulk & interactive users must finish cleanly without HoL deadlock.
        let other_chunks = vec![Ok::<_, BoxError>(Frame::data(Bytes::from(vec![
            0x22;
            64 * 1024
        ])))];
        let mut other_body = sched.pace_body(
            ip_user(2),
            StreamBody::new(futures_util::stream::iter(other_chunks)),
        );
        let mut other_bytes = 0usize;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), other_body.frame())
            .await
            .expect("other bulk stream must not HoL deadlock behind stalled reader")
        {
            other_bytes += frame.unwrap().into_data().unwrap().len();
        }
        assert_eq!(other_bytes, 64 * 1024);

        let mut int_body = sched.pace_body(
            UserKey::Session("int-ok".to_owned()),
            Full::new(Bytes::from_static(b"ok")).map_err(BoxError::from),
        );
        let int_frame = tokio::time::timeout(Duration::from_secs(1), int_body.frame())
            .await
            .expect("interactive stream must not deadlock")
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(&int_frame[..], b"ok");
        drop(stalled_body);
    }

    #[tokio::test]
    async fn interactive_latency_stays_low_under_10_stream_node_rate_saturation() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 16_384,
            interactive_threshold_bytes: 4_096,
            per_user_rate_bps: 0,
            node_rate_bps: 8_000_000, // 1 MB/s
            max_queued_bytes_per_user: 1024 * 1024,
        }));

        // Spawn 10 heavy bulk streams saturating node_bucket, plus 1 stalled slow reader.
        let stalled_chunks = vec![Ok::<_, BoxError>(Frame::data(Bytes::from(vec![
            0x55;
            64 * 1024
        ])))];
        let mut stalled = sched.pace_body(
            ip_user(250),
            StreamBody::new(futures_util::stream::iter(stalled_chunks)),
        );
        let _ = stalled.frame().await;

        let mut bulk_handles = Vec::new();
        for i in 1..=10u8 {
            let s = Arc::clone(&sched);
            let chunks: Vec<Result<Frame<Bytes>, BoxError>> = (0..8)
                .map(|_| Ok(Frame::data(Bytes::from(vec![i; 32 * 1024]))))
                .collect();
            let mut paced = s.pace_body(
                ip_user(i),
                StreamBody::new(futures_util::stream::iter(chunks)),
            );
            bulk_handles.push(tokio::spawn(async move {
                let mut total = 0usize;
                while let Some(frame) = paced.frame().await {
                    total += frame.unwrap().into_data().unwrap().len();
                }
                total
            }));
        }

        // Let bulk streams actively drain node_bucket into throttling.
        tokio::time::sleep(Duration::from_millis(40)).await;

        let mut latencies = Vec::with_capacity(20);
        for idx in 0..20usize {
            let start = Instant::now();
            let mut int_body = sched.pace_body(
                UserKey::Session(format!("int-{idx}")),
                Full::new(Bytes::from(vec![0x42; 512])).map_err(BoxError::from),
            );
            let mut got = 0usize;
            while let Some(frame) = int_body.frame().await {
                got += frame.unwrap().into_data().unwrap().len();
            }
            assert_eq!(got, 512);
            latencies.push(start.elapsed());
        }
        latencies.sort();
        let p95 = latencies[18];
        assert!(
            p95 < Duration::from_millis(15),
            "expected interactive p95 under 10-stream saturation < 15ms, got {p95:?}"
        );

        drop(stalled);
        for h in bulk_handles {
            assert_eq!(h.await.unwrap(), 256 * 1024);
        }
    }

    #[tokio::test]
    async fn gc_reclaims_idle_users_even_with_per_user_rate_limit() {
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 1024,
            interactive_threshold_bytes: 256,
            per_user_rate_bps: 800_000, // 100 KB/s
            node_rate_bps: 0,
            max_queued_bytes_per_user: 64 * 1024,
        }));

        for i in 0..50usize {
            sched
                .try_enqueue(
                    UserKey::Session(format!("u-{i}")),
                    Bytes::from_static(b"hi"),
                )
                .unwrap();
        }
        for _ in 0..50 {
            let _ = sched.dequeue().await.unwrap();
        }
        // Wait for tiny buckets to refill to full capacity, then check GC.
        tokio::time::sleep(Duration::from_millis(50)).await;
        for i in 0..50usize {
            let mut st = sched.state.lock().unwrap();
            st.maybe_gc_user(&UserKey::Session(format!("u-{i}")), Instant::now());
        }
        assert_eq!(sched.tracked_user_entries(), 0);
    }

    #[tokio::test]
    async fn poll_paced_grant_does_not_deadlock_when_middle_stream_unregisters() {
        // HIGH-07 regression: quantum=16384; Stream 1 (10000B) granted leaving deficit=6384 while
        // Stream 2 (100B) keeps paced_turn_active=true; Stream 2 drops exposing Stream 3 (10000B).
        // Stream 3 must receive a grant cleanly instead of returning Pending with no waker.
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 16_384,
            interactive_threshold_bytes: 64,
            per_user_rate_bps: 0,
            node_rate_bps: 0,
            max_queued_bytes_per_user: 64 * 1024,
        }));
        let user = ip_user(77);
        let noop_waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(noop_waker);

        // Register Stream 1 (10000B), Stream 2 (100B), Stream 3 (10000B) on the same user.
        {
            let mut st = sched.state.lock().unwrap();
            let now = Instant::now();
            let u = st
                .users
                .entry(user.clone())
                .or_insert_with(|| UserQueueState::new(0, 16_384, now));
            u.paced_demands.push_back(PacedDemand {
                stream_id: 1,
                next_chunk_len: 10_000,
                pending_hint: 10_000,
                waker: Some(noop_waker.clone()),
            });
            u.paced_demands.push_back(PacedDemand {
                stream_id: 2,
                next_chunk_len: 100,
                pending_hint: 100,
                waker: Some(noop_waker.clone()),
            });
            u.paced_demands.push_back(PacedDemand {
                stream_id: 3,
                next_chunk_len: 10_000,
                pending_hint: 10_000,
                waker: Some(noop_waker.clone()),
            });
            st.sync_paced_ring(&user, sched.config.interactive_threshold_bytes);
        }

        // Grant Stream 1 (deficit becomes 16384 - 10000 = 6384; Stream 2 (100B) keeps turn active).
        let g1 = sched.poll_paced_grant(&user, 1, 10_000, 10_000, &mut cx);
        assert!(matches!(g1, PacedGrantPoll::Granted(10_000)));

        // Unregister Stream 2, exposing Stream 3 (10000B > 6384 remaining deficit).
        sched.unregister_paced_stream(&user, 2);

        // Stream 3 MUST be granted immediately without lost-waker deadlock.
        let g3 = sched.poll_paced_grant(&user, 3, 10_000, 10_000, &mut cx);
        assert!(
            matches!(g3, PacedGrantPoll::Granted(10_000)),
            "Stream 3 must be granted without lost-waker deadlock"
        );
    }

    #[tokio::test]
    async fn per_user_rate_limited_neighbor_does_not_abort_second_pass_deficit_rotation() {
        // L-13 regression: User A is blocked on its per-user token bucket (sets earliest_wait),
        // while User B has remaining deficit < next_chunk_len <= quantum (needs Pass 1 rotation)
        // and still has full per-user & node quota available. User B must receive Granted
        // immediately in Pass 1 rather than sleeping on User A's per-user wait!
        let sched = Arc::new(DrrScheduler::new(DrrConfig {
            enabled: true,
            quantum_bytes: 4_096,
            interactive_threshold_bytes: 128,
            per_user_rate_bps: 80_000, // 10,000 B/s -> capacity_bytes = 2,500 B
            node_rate_bps: 0,
            max_queued_bytes_per_user: 64 * 1024,
        }));
        let user_a = ip_user(10);
        let user_b = ip_user(11);
        let noop_waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(noop_waker);

        // Drain User A's 2,500-byte per-user burst completely and keep User A registered in the ring.
        assert!(matches!(
            sched.poll_paced_grant(&user_a, 1, 2_500, 10_000, &mut cx),
            PacedGrantPoll::Granted(2_500)
        ));
        {
            let mut st = sched.state.lock().unwrap();
            let ua = st.users.get_mut(&user_a).unwrap();
            ua.paced_demands.push_back(PacedDemand {
                stream_id: 1,
                next_chunk_len: 2_000,
                pending_hint: 8_000,
                waker: Some(noop_waker.clone()),
            });
            st.sync_paced_ring(&user_a, sched.config.interactive_threshold_bytes);

            // Put User B in mid-turn state where remaining deficit (500) < next_chunk_len (1_500) <= quantum (4_096),
            // so Pass 0 rotates User B (`rotated_for_deficit = true`) and Pass 1 must add +quantum and grant!
            let now = Instant::now();
            let ub = st
                .users
                .entry(user_b.clone())
                .or_insert_with(|| UserQueueState::new(80_000, 4_096, now));
            ub.paced_turn_active = true;
            ub.paced_deficit = 500;
        }

        let grant_b = sched.poll_paced_grant(&user_b, 2, 1_500, 6_000, &mut cx);
        assert!(
            matches!(grant_b, PacedGrantPoll::Granted(1_500)),
            "ready User B must be granted in Pass 1 despite User A being per-user rate-limited, got {grant_b:?}"
        );
    }
}
