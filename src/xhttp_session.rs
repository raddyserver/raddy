use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fmt::Write as _,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use hyper::body::{Body as HyperBody, Frame, SizeHint};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub const HEADER_SESSION: &str = "x-raddy-session";
pub const HEADER_OFFSET: &str = "x-raddy-offset";
pub const HEADER_ACK: &str = "x-raddy-ack";
pub const HEADER_RECONNECT: &str = "x-raddy-reconnect";

const DEFAULT_PATH_PREFIX: &str = "/xhttp";
const DEFAULT_SESSION_IDLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_PER_SESSION_RING_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_RING_BYTES: usize = 256 * 1024 * 1024;
const DEFAULT_MAX_SESSIONS: usize = 16_384;
const DEFAULT_STALL_RECONNECT_SECS: u64 = 4;
const DEFAULT_UPLINK_CHANNEL_CAPACITY: usize = 64;
const MAX_PACKET_UP_REORDER_GAP: u64 = 4096;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpResumptionConfig {
    pub enabled: bool,
    pub path_prefix: String,
    pub session_idle_timeout_secs: u64,
    pub per_session_ring_bytes: usize,
    pub max_total_ring_bytes: usize,
    pub max_sessions: usize,
    pub stall_reconnect_secs: u64,
}

impl Default for XhttpResumptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path_prefix: DEFAULT_PATH_PREFIX.to_owned(),
            session_idle_timeout_secs: DEFAULT_SESSION_IDLE_TIMEOUT_SECS,
            per_session_ring_bytes: DEFAULT_PER_SESSION_RING_BYTES,
            max_total_ring_bytes: DEFAULT_MAX_TOTAL_RING_BYTES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            stall_reconnect_secs: DEFAULT_STALL_RECONNECT_SECS,
        }
    }
}

impl XhttpResumptionConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let prefix = self.normalized_prefix();
        if !prefix.starts_with('/') || prefix.len() < 2 {
            bail!("xhttp_resumption path_prefix must start with '/' and be non-empty");
        }
        if self.session_idle_timeout_secs == 0 {
            bail!("xhttp_resumption session_idle_timeout_secs must be positive");
        }
        if self.per_session_ring_bytes == 0 {
            bail!("xhttp_resumption per_session_ring_bytes must be positive");
        }
        if self.max_total_ring_bytes == 0 {
            bail!("xhttp_resumption max_total_ring_bytes must be positive");
        }
        if self.max_sessions == 0 {
            bail!("xhttp_resumption max_sessions must be positive");
        }
        Ok(())
    }

    pub fn normalized_prefix(&self) -> &str {
        normalize_prefix(&self.path_prefix)
    }
}

fn normalize_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed == "/" {
        return "/";
    }
    trimmed.trim_end_matches('/')
}

/// Minimum session ID length (16 URL-safe ASCII characters) to prevent trivial guessing/hijacking.
pub const MIN_SESSION_ID_LEN: usize = 16;
/// Maximum session ID length (128 URL-safe ASCII characters).
pub const MAX_SESSION_ID_LEN: usize = 128;

/// Validates that a session ID is 16..=128 ASCII URL-safe characters.
#[inline]
pub fn is_valid_session_id(id: &str) -> bool {
    let len = id.len();
    if !(MIN_SESSION_ID_LEN..=MAX_SESSION_ID_LEN).contains(&len) {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedXhttpTarget {
    pub session_id: String,
    pub seq: Option<u64>,
    pub from_header: bool,
    pub is_control: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeOffset {
    pub offset: u64,
    pub is_range: bool,
}

/// Checks if `path` (without query) matches `path_prefix` on a segment boundary.
pub fn path_matches_prefix(path_prefix: &str, path: &str) -> bool {
    let prefix = normalize_prefix(path_prefix);
    if prefix.is_empty() {
        return false;
    }
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Extracts and validates an XHTTP session ID (and optional `packet-up` sequence number)
/// from `X-Raddy-Session` or URL path `/{path_prefix}/{session_id}[/{seq}]`.
///
/// Returns `Ok(None)` when the request path is outside `path_prefix`, or `Ok(Some(...))`
/// when matched and valid, or `Err(XhttpError)` when an invalid session ID / sequence is supplied.
pub fn extract_session_from_request(
    path_prefix: &str,
    headers: &HeaderMap,
    path_and_query: &str,
) -> std::result::Result<Option<ParsedXhttpTarget>, XhttpError> {
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let prefix = normalize_prefix(path_prefix);
    if !path_matches_prefix(prefix, path) {
        return Ok(None);
    }

    let is_control = query
        .split('&')
        .any(|kv| kv == "ctrl=1" || kv == "ctrl=true");

    let remainder = if prefix == "/" {
        path.trim_start_matches('/')
    } else {
        path.strip_prefix(prefix)
            .unwrap_or("")
            .trim_start_matches('/')
    };

    let mut segments = remainder.split('/').filter(|s| !s.is_empty());
    let path_seg1 = segments.next();
    let path_seg2 = segments.next();
    if segments.next().is_some() {
        return Err(XhttpError::InvalidSessionPath);
    }

    let header_sid = match headers.get(HEADER_SESSION) {
        Some(val) => {
            let s = val.to_str().map_err(|_| XhttpError::InvalidSessionId)?;
            let trimmed = s.trim();
            if !is_valid_session_id(trimmed) {
                return Err(XhttpError::InvalidSessionId);
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let seq = match path_seg2 {
        Some(raw_seq) => {
            let parsed = raw_seq
                .parse::<u64>()
                .map_err(|_| XhttpError::InvalidSequence)?;
            Some(parsed)
        }
        None => None,
    };

    if let Some(sid) = header_sid {
        if let Some(seg1) = path_seg1
            && !is_valid_session_id(seg1)
        {
            return Err(XhttpError::InvalidSessionId);
        }
        return Ok(Some(ParsedXhttpTarget {
            session_id: sid,
            seq,
            from_header: true,
            is_control,
        }));
    }

    let Some(seg1) = path_seg1 else {
        return Err(XhttpError::MissingSessionId);
    };
    if !is_valid_session_id(seg1) {
        return Err(XhttpError::InvalidSessionId);
    }

    Ok(Some(ParsedXhttpTarget {
        session_id: seg1.to_owned(),
        seq,
        from_header: false,
        is_control,
    }))
}

/// Builds the normalized upstream URI path (and optional non-control query string) for an XHTTP
/// session request: `/{normalized_prefix}/{session_id}[/{seq}][?query]`.
///
/// Always includes `{session_id}` in the path so header-only `X-Raddy-Session` requests
/// (`GET /rxh` + `POST /rxh`) map to the Xray/Ferrum upstream session path (`/{prefix}/{id}`).
pub fn build_upstream_session_path(
    path_prefix: &str,
    session_id: &str,
    seq: Option<u64>,
    orig_query: Option<&str>,
) -> String {
    let prefix = normalize_prefix(path_prefix);
    let base = if prefix == "/" { "" } else { prefix };
    let mut out = match seq {
        Some(n) => format!("{base}/{session_id}/{n}"),
        None => format!("{base}/{session_id}"),
    };
    if let Some(q) = orig_query {
        let filtered: Vec<&str> = q
            .split('&')
            .filter(|kv| !kv.is_empty() && *kv != "ctrl=1" && *kv != "ctrl=true")
            .collect();
        if !filtered.is_empty() {
            out.push('?');
            out.push_str(&filtered.join("&"));
        }
    }
    out
}

/// Parses `X-Raddy-Offset: <Y>` or `Range: bytes=<Y>-` from request headers.
pub fn parse_resume_offset(
    headers: &HeaderMap,
) -> std::result::Result<Option<ResumeOffset>, XhttpError> {
    if let Some(val) = headers.get(HEADER_OFFSET) {
        let s = val.to_str().map_err(|_| XhttpError::InvalidOffsetHeader)?;
        let offset = s
            .trim()
            .parse::<u64>()
            .map_err(|_| XhttpError::InvalidOffsetHeader)?;
        return Ok(Some(ResumeOffset {
            offset,
            is_range: false,
        }));
    }
    if let Some(val) = headers.get(http::header::RANGE) {
        let s = val.to_str().map_err(|_| XhttpError::InvalidOffsetHeader)?;
        let trimmed = s.trim();
        let rest = trimmed
            .strip_prefix("bytes=")
            .ok_or(XhttpError::InvalidOffsetHeader)?;
        let (start_str, _end_str) = rest.split_once('-').unwrap_or((rest, ""));
        let offset = start_str
            .trim()
            .parse::<u64>()
            .map_err(|_| XhttpError::InvalidOffsetHeader)?;
        return Ok(Some(ResumeOffset {
            offset,
            is_range: true,
        }));
    }
    Ok(None)
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum XhttpError {
    #[error("missing XHTTP session ID")]
    MissingSessionId,
    #[error("invalid XHTTP session ID")]
    InvalidSessionId,
    #[error("invalid XHTTP session path")]
    InvalidSessionPath,
    #[error("invalid XHTTP packet sequence")]
    InvalidSequence,
    #[error("invalid resume offset header")]
    InvalidOffsetHeader,
    #[error("session not found or expired")]
    SessionExpired { base_offset: u64 },
    #[error("requested resume offset {requested} was evicted (base_offset={base_offset})")]
    OffsetEvicted { requested: u64, base_offset: u64 },
    #[error("requested resume offset {requested} exceeds head_offset {head_offset}")]
    OffsetOutOfBounds { requested: u64, head_offset: u64 },
    #[error("uplink offset {offset} exceeds acked {acked}")]
    UploadOffsetConflict { offset: u64, acked: u64 },
    #[error("packet-up reorder window exceeded (acked={acked})")]
    PacketReorderWindowExceeded { acked: u64 },
    #[error("maximum active XHTTP sessions reached")]
    TooManySessions,
    #[error("upstream session channel closed")]
    UpstreamClosed,
}

impl XhttpError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::MissingSessionId
            | Self::InvalidSessionId
            | Self::InvalidSessionPath
            | Self::InvalidSequence
            | Self::InvalidOffsetHeader => StatusCode::BAD_REQUEST,
            Self::SessionExpired { .. } | Self::OffsetEvicted { .. } => StatusCode::GONE,
            Self::OffsetOutOfBounds { .. } => StatusCode::RANGE_NOT_SATISFIABLE,
            Self::UploadOffsetConflict { .. } => StatusCode::CONFLICT,
            Self::PacketReorderWindowExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::TooManySessions => StatusCode::SERVICE_UNAVAILABLE,
            Self::UpstreamClosed => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Bounded downlink ring buffer tracking `[base_offset .. head_offset]` over zero-copy `Bytes` chunks.
#[derive(Debug)]
pub struct DownlinkRingBuffer {
    capacity_bytes: usize,
    base_offset: u64,
    head_offset: u64,
    buffered_bytes: usize,
    chunks: VecDeque<Bytes>,
}

impl DownlinkRingBuffer {
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes,
            base_offset: 0,
            head_offset: 0,
            buffered_bytes: 0,
            chunks: VecDeque::new(),
        }
    }

    #[inline]
    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    #[inline]
    pub fn head_offset(&self) -> u64 {
        self.head_offset
    }

    #[inline]
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Pushes a chunk into the ring buffer, evicting oldest chunks if needed to stay within
    /// `capacity_bytes`. Returns the number of bytes evicted from the ring.
    pub fn push(&mut self, data: Bytes) -> usize {
        if data.is_empty() {
            return 0;
        }
        let data_len = data.len();
        self.head_offset = self.head_offset.saturating_add(data_len as u64);

        if self.capacity_bytes == 0 {
            let evicted = self.buffered_bytes;
            self.chunks.clear();
            self.buffered_bytes = 0;
            self.base_offset = self.head_offset;
            return evicted;
        }

        if data_len >= self.capacity_bytes {
            let evicted = self.buffered_bytes;
            self.chunks.clear();
            let keep_from = data_len - self.capacity_bytes;
            let kept = data.slice(keep_from..);
            self.buffered_bytes = kept.len();
            self.base_offset = self.head_offset.saturating_sub(kept.len() as u64);
            if !kept.is_empty() {
                self.chunks.push_back(kept);
            }
            return evicted;
        }

        let mut evicted = 0usize;
        while self.buffered_bytes + data_len > self.capacity_bytes {
            let Some(front) = self.chunks.pop_front() else {
                break;
            };
            let flen = front.len();
            self.buffered_bytes = self.buffered_bytes.saturating_sub(flen);
            self.base_offset = self.base_offset.saturating_add(flen as u64);
            evicted = evicted.saturating_add(flen);
        }

        self.buffered_bytes = self.buffered_bytes.saturating_add(data_len);
        self.chunks.push_back(data);
        evicted
    }

    /// Evicts oldest buffered chunks until at least `target_bytes` have been freed (or empty).
    /// Returns the actual number of bytes freed.
    pub fn evict_at_least(&mut self, target_bytes: usize) -> usize {
        let mut freed = 0usize;
        while freed < target_bytes {
            let Some(front) = self.chunks.pop_front() else {
                break;
            };
            let flen = front.len();
            self.buffered_bytes = self.buffered_bytes.saturating_sub(flen);
            self.base_offset = self.base_offset.saturating_add(flen as u64);
            freed = freed.saturating_add(flen);
        }
        freed
    }

    /// Drops all buffered bytes, advancing `base_offset` to `head_offset`.
    pub fn clear(&mut self) -> usize {
        let freed = self.buffered_bytes;
        self.chunks.clear();
        self.buffered_bytes = 0;
        self.base_offset = self.head_offset;
        freed
    }

    /// Reads zero-copy slices covering `[offset .. head_offset]`.
    /// Returns `Err(base_offset)` if `offset < base_offset`.
    pub fn read_from(&self, offset: u64) -> std::result::Result<Vec<Bytes>, u64> {
        if offset < self.base_offset {
            return Err(self.base_offset);
        }
        if offset >= self.head_offset {
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        let mut cursor = self.base_offset;
        for chunk in &self.chunks {
            let chunk_end = cursor.saturating_add(chunk.len() as u64);
            if chunk_end <= offset {
                cursor = chunk_end;
                continue;
            }
            let start = offset.saturating_sub(cursor) as usize;
            if start < chunk.len() {
                out.push(chunk.slice(start..));
            }
            cursor = chunk_end;
        }
        Ok(out)
    }
}

#[derive(Debug)]
struct DownlinkAckTrack {
    monitor: Arc<crate::blocking_telemetry::TcpConnMonitor>,
    attach_offset: u64,
    baseline_acked: u64,
    has_tcp_info: bool,
}

#[derive(Debug)]
struct DownlinkState {
    ring: DownlinkRingBuffer,
    live_tail: VecDeque<(u64, Bytes)>,
    upstream_eof: bool,
    upstream_error: Option<String>,
    waiter: Option<Waker>,
    space_waiter: Option<Waker>,
}

#[derive(Debug)]
struct UplinkState {
    upload_acked_bytes: u64,
    next_expected_seq: u64,
    pending_packets: BTreeMap<u64, Bytes>,
    pending_packet_bytes: usize,
    upstream_tx: Option<mpsc::Sender<Bytes>>,
}

#[derive(Debug)]
pub struct XhttpSession {
    pub id: String,
    created_at: Instant,
    last_activity_ms: AtomicU64,
    last_detached_ms: AtomicU64,
    pub writer_gen: AtomicU64,
    pub reader_gen: AtomicU64,
    downlink_started: AtomicBool,
    downlink_closed: AtomicBool,
    client_cursor: AtomicU64,
    pulled_cursor: AtomicU64,
    has_space_waiter: AtomicBool,
    active_downlink_writers: AtomicUsize,
    active_uplink_readers: AtomicUsize,
    stalled: AtomicBool,
    hold_for_restart: AtomicBool,
    hold_until_ms: AtomicU64,
    downlink: Mutex<DownlinkState>,
    downlink_ack_monitor: Mutex<(u64, Option<DownlinkAckTrack>)>,
    uplink: Mutex<UplinkState>,
    uplink_rx_slot: Mutex<Option<mpsc::Receiver<Bytes>>>,
    pinned_upstream: AtomicUsize,
    packet_flush_lock: AsyncMutex<()>,
    epoch: Instant,
    idle_timeout: Duration,
    per_session_ring_bytes: usize,
    total_ring_bytes: Arc<AtomicUsize>,
    total_pending_packet_bytes: Arc<AtomicUsize>,
    max_total_ring_bytes: usize,
}

impl XhttpSession {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: String,
        per_session_ring_bytes: usize,
        max_total_ring_bytes: usize,
        total_ring_bytes: Arc<AtomicUsize>,
        total_pending_packet_bytes: Arc<AtomicUsize>,
        uplink_tx: Option<mpsc::Sender<Bytes>>,
        idle_timeout: Duration,
        epoch: Instant,
    ) -> Self {
        let now = Instant::now();
        let now_ms = now.saturating_duration_since(epoch).as_millis() as u64;
        Self {
            id,
            created_at: now,
            last_activity_ms: AtomicU64::new(now_ms),
            last_detached_ms: AtomicU64::new(now_ms),
            writer_gen: AtomicU64::new(0),
            reader_gen: AtomicU64::new(0),
            downlink_started: AtomicBool::new(false),
            downlink_closed: AtomicBool::new(false),
            client_cursor: AtomicU64::new(0),
            pulled_cursor: AtomicU64::new(0),
            has_space_waiter: AtomicBool::new(false),
            active_downlink_writers: AtomicUsize::new(0),
            active_uplink_readers: AtomicUsize::new(0),
            stalled: AtomicBool::new(false),
            hold_for_restart: AtomicBool::new(false),
            hold_until_ms: AtomicU64::new(0),
            downlink: Mutex::new(DownlinkState {
                ring: DownlinkRingBuffer::new(per_session_ring_bytes),
                live_tail: VecDeque::new(),
                upstream_eof: false,
                upstream_error: None,
                waiter: None,
                space_waiter: None,
            }),
            downlink_ack_monitor: Mutex::new((0, None)),
            uplink: Mutex::new(UplinkState {
                upload_acked_bytes: 0,
                next_expected_seq: 0,
                pending_packets: BTreeMap::new(),
                pending_packet_bytes: 0,
                upstream_tx: uplink_tx,
            }),
            uplink_rx_slot: Mutex::new(None),
            pinned_upstream: AtomicUsize::new(usize::MAX),
            packet_flush_lock: AsyncMutex::new(()),
            epoch,
            idle_timeout,
            per_session_ring_bytes,
            total_ring_bytes,
            total_pending_packet_bytes,
            max_total_ring_bytes,
        }
    }

    #[inline]
    fn touch_at(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        self.last_activity_ms.store(ms, Ordering::Release);
    }

    #[inline]
    fn touch(&self) {
        self.touch_at(Instant::now());
    }

    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    pub fn is_stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }

    /// Atomically claims the one-time upstream `GET` downlink start for this session.
    /// Returns `true` for the first caller (even if `POST` created the session earlier)
    /// and `false` for any duplicate/concurrent callers.
    pub fn try_claim_downlink_start(&self) -> bool {
        self.downlink_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn is_downlink_started(&self) -> bool {
        self.downlink_started.load(Ordering::Acquire)
    }

    pub fn reset_downlink_start(&self) {
        self.downlink_started.store(false, Ordering::Release);
    }

    pub fn client_cursor(&self) -> u64 {
        self.client_cursor.load(Ordering::Acquire)
    }

    pub fn pulled_cursor(&self) -> u64 {
        self.pulled_cursor.load(Ordering::Acquire)
    }

    pub fn refresh_client_cursor_from_monitor(&self) -> u64 {
        let cur_gen = self.writer_gen.load(Ordering::Acquire);
        let snapshot = {
            let guard = self
                .downlink_ack_monitor
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (guard.0 == cur_gen)
                .then_some(guard.1.as_ref())
                .flatten()
                .filter(|t| t.has_tcp_info)
                .map(|t| {
                    let (acked, _, outq, _) = t.monitor.socket_counters_with_source();
                    (t.attach_offset, t.baseline_acked, acked, outq)
                })
        };
        let Some((attach_offset, baseline_acked, acked, outq)) = snapshot else {
            return self.client_cursor.load(Ordering::Acquire);
        };

        let pulled = self.pulled_cursor.load(Ordering::Acquire);
        let wire_acked = acked.saturating_sub(baseline_acked);
        let safe_floor = compute_safe_client_cursor_floor(
            self.per_session_ring_bytes,
            attach_offset,
            pulled,
            wire_acked,
            outq,
        );

        let prev = self.client_cursor.fetch_max(safe_floor, Ordering::SeqCst);
        if safe_floor > prev && self.has_space_waiter.swap(false, Ordering::SeqCst) {
            let waker = {
                let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
                dl.space_waiter.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
        prev.max(safe_floor)
    }

    fn advance_pulled_cursor(&self, my_gen: u64, new_cursor: u64) {
        if self.writer_gen.load(Ordering::Acquire) != my_gen {
            return;
        }
        self.pulled_cursor.fetch_max(new_cursor, Ordering::SeqCst);
        let has_tcp_info = {
            let guard = self
                .downlink_ack_monitor
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.0 == my_gen && guard.1.as_ref().is_some_and(|t| t.has_tcp_info)
        };
        if has_tcp_info {
            self.refresh_client_cursor_from_monitor();
        } else {
            self.client_cursor.fetch_max(new_cursor, Ordering::SeqCst);
            if self.has_space_waiter.swap(false, Ordering::SeqCst) {
                let waker = {
                    let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
                    dl.space_waiter.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            }
        }
    }

    fn wake_space_waiter(&self) {
        self.has_space_waiter.store(false, Ordering::SeqCst);
        let waker = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            dl.space_waiter.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Waits with backpressure until the session ring has room for `next_chunk_len` bytes
    /// ahead of `client_cursor` without evicting unread bytes.
    ///
    /// Returns `true` when space is available, or `false` if the session was closed or timed out
    /// while unattached without client progress.
    pub async fn wait_for_ring_space(&self, next_chunk_len: usize) -> bool {
        if next_chunk_len == 0 || self.per_session_ring_bytes == 0 {
            return !self.downlink_closed.load(Ordering::Acquire);
        }
        let raw_needed = next_chunk_len.min(self.per_session_ring_bytes) as u64;

        loop {
            let has_tcp_info = {
                let cur_gen = self.writer_gen.load(Ordering::Acquire);
                let guard = self
                    .downlink_ack_monitor
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                guard.0 == cur_gen && guard.1.as_ref().is_some_and(|t| t.has_tcp_info)
            };
            // Under Linux TCP_INFO, compute_safe_client_cursor_floor holds up to 5/8 of the ring
            // as RX/framing slack; cap effective needed wait threshold to 1/4 of the ring so
            // large chunks cannot permanently deadlock when outq == 0.
            let needed = if has_tcp_info && self.is_attached() {
                raw_needed.min(((self.per_session_ring_bytes / 4).max(1)) as u64)
            } else {
                raw_needed
            };
            let slice_wait = if has_tcp_info && self.is_attached() {
                Duration::from_millis(20)
            } else {
                self.idle_timeout.max(Duration::from_millis(50))
            };

            let wait_fut = std::future::poll_fn(|cx| {
                if self.downlink_closed.load(Ordering::Acquire) {
                    return Poll::Ready(false);
                }
                self.refresh_client_cursor_from_monitor();
                let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
                if self.downlink_closed.load(Ordering::Acquire) {
                    return Poll::Ready(false);
                }
                let head = dl.ring.head_offset();
                let cur = self.client_cursor.load(Ordering::SeqCst).min(head);
                let unread = head.saturating_sub(cur);
                if unread.saturating_add(needed) <= self.per_session_ring_bytes as u64 {
                    return Poll::Ready(true);
                }
                dl.space_waiter = Some(cx.waker().clone());
                self.has_space_waiter.store(true, Ordering::SeqCst);
                // Re-check client_cursor after publishing has_space_waiter to prevent missed wakeups.
                let cur2 = self.client_cursor.load(Ordering::SeqCst).min(head);
                if head.saturating_sub(cur2).saturating_add(needed)
                    <= self.per_session_ring_bytes as u64
                {
                    dl.space_waiter = None;
                    self.has_space_waiter.store(false, Ordering::SeqCst);
                    return Poll::Ready(true);
                }
                Poll::Pending
            });

            match tokio::time::timeout(slice_wait, wait_fut).await {
                Ok(ready) => return ready,
                Err(_) => {
                    self.refresh_client_cursor_from_monitor();
                    if self.downlink_closed.load(Ordering::Acquire) {
                        return false;
                    }
                    {
                        let dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
                        let head = dl.ring.head_offset();
                        let cur = self.client_cursor.load(Ordering::SeqCst).min(head);
                        if head.saturating_sub(cur).saturating_add(needed)
                            <= self.per_session_ring_bytes as u64
                        {
                            return true;
                        }
                    }
                    let now = Instant::now();
                    if self.is_attached() || self.is_held_for_restart_at(now) {
                        continue;
                    }
                    let last_ms = self
                        .last_activity_ms
                        .load(Ordering::Acquire)
                        .max(self.last_detached_ms.load(Ordering::Acquire));
                    let now_ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
                    if now_ms.saturating_sub(last_ms) >= self.idle_timeout.as_millis() as u64 {
                        return false;
                    }
                }
            }
        }
    }

    pub fn is_attached(&self) -> bool {
        self.active_downlink_writers.load(Ordering::Acquire) > 0
            || self.active_uplink_readers.load(Ordering::Acquire) > 0
    }

    pub fn upload_acked_bytes(&self) -> u64 {
        self.uplink
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .upload_acked_bytes
    }

    pub fn downlink_offsets(&self) -> (u64, u64) {
        let dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
        (dl.ring.base_offset(), dl.ring.head_offset())
    }

    pub fn buffered_ring_bytes(&self) -> usize {
        self.downlink
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ring
            .buffered_bytes()
    }

    pub fn set_hold_for_restart(&self, hold: bool, grace: Duration) {
        if hold {
            let until = Instant::now()
                .checked_add(grace)
                .unwrap_or_else(Instant::now)
                .saturating_duration_since(self.epoch)
                .as_millis() as u64;
            self.hold_until_ms.store(until, Ordering::Release);
            self.hold_for_restart.store(true, Ordering::Release);
        } else {
            self.hold_for_restart.store(false, Ordering::Release);
            self.hold_until_ms.store(0, Ordering::Release);
        }
    }

    pub fn is_held_for_restart_at(&self, now: Instant) -> bool {
        if !self.hold_for_restart.load(Ordering::Acquire) {
            return false;
        }
        let until_ms = self.hold_until_ms.load(Ordering::Acquire);
        let now_ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        if until_ms > 0 && now_ms >= until_ms {
            self.hold_for_restart.store(false, Ordering::Release);
            return false;
        }
        true
    }

    pub fn set_uplink_sender(&self, tx: mpsc::Sender<Bytes>) {
        let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
        ul.upstream_tx = Some(tx);
    }

    /// Stashes the session's `stream-up` receiver until a sequence-less `stream-up` `POST`
    /// actually arrives, avoiding a premature sequence-less upstream `POST` when the client
    /// opens `GET` first in `packet-up` mode.
    pub fn stash_uplink_receiver(&self, rx: mpsc::Receiver<Bytes>) {
        let mut slot = self
            .uplink_rx_slot
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *slot = Some(rx);
    }

    /// Claims the stashed `stream-up` receiver once a `stream-up` `POST` arrives.
    pub fn take_stashed_uplink_receiver(&self) -> Option<mpsc::Receiver<Bytes>> {
        self.uplink_rx_slot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }

    /// Atomically returns the session's pinned upstream index (if `< upstreams_len`), or
    /// initializes it once using `choose` so concurrent `GET` and `POST` hit the same backend.
    pub fn choose_or_get_pinned_upstream(
        &self,
        upstreams_len: usize,
        choose: impl FnOnce() -> usize,
    ) -> usize {
        if upstreams_len <= 1 {
            return 0;
        }
        let cur = self.pinned_upstream.load(Ordering::Acquire);
        if cur < upstreams_len {
            return cur;
        }
        let candidate = choose() % upstreams_len;
        match self.pinned_upstream.compare_exchange(
            cur,
            candidate,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => candidate,
            Err(existing) if existing < upstreams_len => existing,
            Err(_) => candidate,
        }
    }

    pub fn set_pinned_upstream(&self, idx: usize) {
        self.pinned_upstream.store(idx, Ordering::Release);
    }

    pub fn close_uplink_sender(&self) {
        let _ = self
            .uplink_rx_slot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let freed = {
            let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            ul.upstream_tx.take();
            ul.pending_packets.clear();
            std::mem::take(&mut ul.pending_packet_bytes)
        };
        if freed > 0 {
            self.total_pending_packet_bytes
                .fetch_sub(freed, Ordering::AcqRel);
        }
    }

    fn clear_pending_packets(&self) -> usize {
        let freed = {
            let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            ul.pending_packets.clear();
            std::mem::take(&mut ul.pending_packet_bytes)
        };
        if freed > 0 {
            self.total_pending_packet_bytes
                .fetch_sub(freed, Ordering::AcqRel);
        }
        freed
    }

    /// Marks the session as stalled and supersedes the active downlink writer without
    /// closing the upstream core stream.
    pub fn mark_stalled(&self) {
        self.stalled.store(true, Ordering::Release);
        self.writer_gen.fetch_add(1, Ordering::AcqRel);
        let waker = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            dl.waiter.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Marks the session stalled only if `writer_gen` still equals `expected_gen`.
    /// Prevents a delayed stall callback from a superseded socket from disrupting a new connection.
    pub fn mark_stalled_if_gen(&self, expected_gen: u64) -> bool {
        if self
            .writer_gen
            .compare_exchange(
                expected_gen,
                expected_gen.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        self.stalled.store(true, Ordering::Release);
        let waker = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            dl.waiter.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        true
    }

    /// Pushes an upstream downlink chunk into this session's ring buffer, waking any live tailer.
    /// Enforces `max_total_ring_bytes` atomically so concurrent sessions cannot overshoot the cap.
    /// Note: caller should prefer `XhttpSessionManager::push_downlink_chunk` so global ring eviction
    /// can reclaim space from other sessions first before trimming this session's own ring.
    pub fn push_downlink_chunk_local(&self, chunk: Bytes) {
        if chunk.is_empty() {
            return;
        }
        let waker = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            if self.downlink_closed.load(Ordering::Acquire) {
                return;
            }
            let before = dl.ring.buffered_bytes();
            let chunk_start = dl.ring.head_offset();
            dl.ring.push(chunk.clone());
            let after = dl.ring.buffered_bytes();

            if after > before {
                let delta = after - before;
                let reserved = reserve_up_to_global_bytes(
                    &self.total_ring_bytes,
                    self.max_total_ring_bytes,
                    delta,
                );
                if reserved < delta {
                    let excess = delta - reserved;
                    dl.ring.evict_at_least(excess);
                    let new_after = dl.ring.buffered_bytes();
                    let actual_net = new_after as isize - before as isize;
                    let refund = reserved as isize - actual_net;
                    if refund > 0 {
                        self.total_ring_bytes
                            .fetch_sub(refund as usize, Ordering::AcqRel);
                    }
                }
            } else if before > after {
                self.total_ring_bytes
                    .fetch_sub(before - after, Ordering::AcqRel);
            }

            if self.active_downlink_writers.load(Ordering::Acquire) > 0
                && dl.ring.base_offset() > chunk_start
            {
                while dl.live_tail.len() >= 16 {
                    dl.live_tail.pop_front();
                }
                dl.live_tail.push_back((chunk_start, chunk));
            }
            dl.waiter.take()
        };
        if self.is_attached() {
            self.touch();
        }
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub fn finish_downlink(&self) {
        let (waker, space_waker) = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            dl.upstream_eof = true;
            (dl.waiter.take(), dl.space_waiter.take())
        };
        self.touch();
        if let Some(w) = waker {
            w.wake();
        }
        if let Some(w) = space_waker {
            w.wake();
        }
    }

    pub fn fail_downlink(&self, message: impl Into<String>) {
        let msg = message.into();
        let (waker, space_waker) = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            dl.upstream_error = Some(msg);
            dl.upstream_eof = true;
            (dl.waiter.take(), dl.space_waiter.take())
        };
        self.touch();
        if let Some(w) = waker {
            w.wake();
        }
        if let Some(w) = space_waker {
            w.wake();
        }
    }

    fn close_downlink_session(&self) {
        let (waker, space_waker) = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            self.downlink_closed.store(true, Ordering::Release);
            let before = dl.ring.buffered_bytes();
            let _ = dl.ring.clear();
            let after = dl.ring.buffered_bytes();
            adjust_atomic_bytes(&self.total_ring_bytes, before, after);
            dl.live_tail.clear();
            dl.upstream_eof = true;
            self.has_space_waiter.store(false, Ordering::SeqCst);
            (dl.waiter.take(), dl.space_waiter.take())
        };
        self.close_uplink_sender();
        if let Some(w) = waker {
            w.wake();
        }
        if let Some(w) = space_waker {
            w.wake();
        }
    }

    fn evict_ring_at_least(&self, target_bytes: usize) -> usize {
        let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
        let before = dl.ring.buffered_bytes();
        let freed = dl.ring.evict_at_least(target_bytes);
        let after = dl.ring.buffered_bytes();
        adjust_atomic_bytes(&self.total_ring_bytes, before, after);
        freed
    }

    fn clear_ring(&self) -> usize {
        let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
        let before = dl.ring.buffered_bytes();
        let freed = dl.ring.clear();
        let after = dl.ring.buffered_bytes();
        dl.live_tail.clear();
        adjust_atomic_bytes(&self.total_ring_bytes, before, after);
        freed
    }

    /// Attaches a downlink consumer starting at `offset`.
    /// Atomically supersedes any prior wedged downlink writer via `writer_gen`.
    pub fn attach_downlink(
        self: &Arc<Self>,
        offset: u64,
        is_range: bool,
    ) -> std::result::Result<DownlinkResponse, XhttpError> {
        let mut resp = self.attach_downlink_with_monitor(offset, None)?;
        if is_range {
            resp.status = StatusCode::PARTIAL_CONTENT;
        }
        Ok(resp)
    }

    /// Attaches a downlink consumer starting at `start_offset` with an optional socket telemetry
    /// monitor so Linux `TCP_INFO` `tcpi_bytes_acked` / `TIOCOUTQ` bounds ring eviction.
    pub fn attach_downlink_with_monitor(
        self: &Arc<Self>,
        start_offset: u64,
        monitor: Option<Arc<crate::blocking_telemetry::TcpConnMonitor>>,
    ) -> std::result::Result<DownlinkResponse, XhttpError> {
        let track = monitor.map(|m| {
            let (baseline_acked, _, _, has_tcp_info) = m.socket_counters_with_source();
            DownlinkAckTrack {
                monitor: m,
                attach_offset: start_offset,
                baseline_acked,
                has_tcp_info,
            }
        });

        let (initial_chunks, my_gen, prev_waker) = {
            let mut dl = self.downlink.lock().unwrap_or_else(|p| p.into_inner());
            if self.downlink_closed.load(Ordering::Acquire) {
                return Err(XhttpError::SessionExpired {
                    base_offset: dl.ring.base_offset(),
                });
            }
            let base = dl.ring.base_offset();
            let head = dl.ring.head_offset();
            if start_offset < base {
                return Err(XhttpError::OffsetEvicted {
                    requested: start_offset,
                    base_offset: base,
                });
            }
            if start_offset > head {
                return Err(XhttpError::OffsetOutOfBounds {
                    requested: start_offset,
                    head_offset: head,
                });
            }
            let chunks =
                dl.ring
                    .read_from(start_offset)
                    .map_err(|b| XhttpError::OffsetEvicted {
                        requested: start_offset,
                        base_offset: b,
                    })?;

            let my_gen = self.writer_gen.fetch_add(1, Ordering::AcqRel) + 1;
            self.stalled.store(false, Ordering::Release);
            self.active_downlink_writers.fetch_add(1, Ordering::AcqRel);
            self.client_cursor.store(start_offset, Ordering::SeqCst);
            self.pulled_cursor.store(start_offset, Ordering::SeqCst);
            dl.live_tail.clear();
            let prev_waker = dl.waiter.take();
            (chunks, my_gen, prev_waker)
        };

        {
            let mut ack_guard = self
                .downlink_ack_monitor
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if my_gen >= ack_guard.0 {
                *ack_guard = (my_gen, track);
            }
        }
        self.touch();

        // Wake any previous wedged writer so it observes writer_gen != my_gen and exits cleanly.
        if let Some(w) = prev_waker {
            w.wake();
        }
        self.wake_space_waiter();

        let cursor = start_offset + initial_chunks.iter().map(|c| c.len() as u64).sum::<u64>();
        let stream = DownlinkStream {
            session: Arc::clone(self),
            my_gen,
            cursor,
            delivered_cursor: start_offset,
            pending: initial_chunks.into(),
            finished: false,
            active_counted: true,
        };

        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.id) {
            headers.insert(HeaderName::from_static(HEADER_SESSION), v);
        }
        if let Ok(v) = HeaderValue::from_str(&start_offset.to_string()) {
            headers.insert(HeaderName::from_static(HEADER_OFFSET), v);
        }

        Ok(DownlinkResponse {
            status: StatusCode::OK,
            headers,
            body: stream,
        })
    }

    /// Begins a `stream-up` uplink transfer starting at `offset` (`None` defaults to `0`).
    /// Rejects gaps (`offset > upload_acked_bytes`) with `XhttpError::UploadOffsetConflict` (`409`).
    pub fn begin_stream_up(
        self: &Arc<Self>,
        offset: Option<u64>,
    ) -> std::result::Result<UplinkWriterGuard, XhttpError> {
        let start_offset = offset.unwrap_or(0);
        let acked = {
            let ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            if ul.upstream_tx.is_none() {
                return Err(XhttpError::UpstreamClosed);
            }
            if start_offset > ul.upload_acked_bytes {
                return Err(XhttpError::UploadOffsetConflict {
                    offset: start_offset,
                    acked: ul.upload_acked_bytes,
                });
            }
            ul.upload_acked_bytes
        };

        let my_gen = self.reader_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.active_uplink_readers.fetch_add(1, Ordering::AcqRel);
        self.touch();

        Ok(UplinkWriterGuard {
            session: Arc::clone(self),
            my_gen,
            cursor: start_offset,
            initial_acked: acked,
            resumed: start_offset < acked,
            active_counted: true,
        })
    }

    /// Handles a `packet-up` (`POST /{prefix}/{session_id}/{seq}`) packet, deduplicating
    /// and reordering out-of-order packets by `seq` before forwarding into the upstream pipe.
    pub async fn push_packet_up(
        &self,
        seq: u64,
        payload: Bytes,
        max_pending_bytes: usize,
    ) -> std::result::Result<PacketUpOutcome, XhttpError> {
        let _flush_guard = self.packet_flush_lock.lock().await;
        self.touch();

        let (tx, mut ready_to_send, duplicate, acked_snapshot) = {
            let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            let Some(tx) = ul.upstream_tx.clone() else {
                return Err(XhttpError::UpstreamClosed);
            };
            if seq < ul.next_expected_seq {
                (tx, Vec::new(), true, ul.upload_acked_bytes)
            } else if seq > ul.next_expected_seq {
                if seq.saturating_sub(ul.next_expected_seq) > MAX_PACKET_UP_REORDER_GAP {
                    return Err(XhttpError::PacketReorderWindowExceeded {
                        acked: ul.upload_acked_bytes,
                    });
                }
                if ul.pending_packets.contains_key(&seq) {
                    (tx, Vec::new(), true, ul.upload_acked_bytes)
                } else {
                    if ul.pending_packet_bytes.saturating_add(payload.len()) > max_pending_bytes {
                        return Err(XhttpError::PacketReorderWindowExceeded {
                            acked: ul.upload_acked_bytes,
                        });
                    }
                    if !try_reserve_exact_global_bytes(
                        &self.total_pending_packet_bytes,
                        self.max_total_ring_bytes,
                        payload.len(),
                    ) {
                        return Err(XhttpError::PacketReorderWindowExceeded {
                            acked: ul.upload_acked_bytes,
                        });
                    }
                    ul.pending_packet_bytes = ul.pending_packet_bytes.saturating_add(payload.len());
                    ul.pending_packets.insert(seq, payload);
                    (tx, Vec::new(), false, ul.upload_acked_bytes)
                }
            } else {
                let mut ready = Vec::new();
                ready.push(payload);
                let mut next_seq = ul.next_expected_seq.saturating_add(1);
                let mut flushed_pending_bytes = 0usize;
                while let Some(next_payload) = ul.pending_packets.remove(&next_seq) {
                    let nlen = next_payload.len();
                    ul.pending_packet_bytes = ul.pending_packet_bytes.saturating_sub(nlen);
                    flushed_pending_bytes = flushed_pending_bytes.saturating_add(nlen);
                    next_seq = next_seq.saturating_add(1);
                    ready.push(next_payload);
                }
                if flushed_pending_bytes > 0 {
                    self.total_pending_packet_bytes
                        .fetch_sub(flushed_pending_bytes, Ordering::AcqRel);
                }
                ul.next_expected_seq = next_seq;
                (tx, ready, false, ul.upload_acked_bytes)
            }
        };

        let mut acked = acked_snapshot;
        for chunk in ready_to_send.drain(..) {
            let len = chunk.len() as u64;
            if !chunk.is_empty() {
                tx.send(chunk)
                    .await
                    .map_err(|_| XhttpError::UpstreamClosed)?;
            }
            let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            ul.upload_acked_bytes = ul.upload_acked_bytes.saturating_add(len);
            acked = ul.upload_acked_bytes;
        }

        Ok(PacketUpOutcome {
            ack_bytes: acked,
            duplicate,
            stalled: self.is_stalled(),
        })
    }

    /// Reorders and deduplicates `packet-up` (`POST /{prefix}/{session_id}/{seq}`) packets and
    /// invokes `send_packet(pkt_seq, pkt_bytes)` in strict sequence order (`0, 1, 2, ...`).
    ///
    /// Used by the HTTP proxy path so each ready packet is forwarded to Xray/Ferrum as its own
    /// `POST /{prefix}/{session_id}/{pkt_seq}` request rather than collapsed into a sequence-less
    /// `stream-up` request.
    pub async fn forward_packet_up_ordered<F, Fut>(
        &self,
        seq: u64,
        payload: Bytes,
        max_pending_bytes: usize,
        mut send_packet: F,
    ) -> std::result::Result<PacketUpOutcome, XhttpError>
    where
        F: FnMut(u64, Bytes) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<(), XhttpError>>,
    {
        let _flush_guard = self.packet_flush_lock.lock().await;
        self.touch();

        let (ready_to_send, duplicate, acked_snapshot) = {
            if self.downlink_closed.load(Ordering::Acquire) {
                return Err(XhttpError::UpstreamClosed);
            }
            let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            if ul.upstream_tx.is_none() {
                return Err(XhttpError::UpstreamClosed);
            }
            let mut ready = Vec::new();
            let mut flushed_pending_bytes = 0usize;
            let duplicate = if seq < ul.next_expected_seq {
                true
            } else if seq > ul.next_expected_seq {
                if seq.saturating_sub(ul.next_expected_seq) > MAX_PACKET_UP_REORDER_GAP {
                    return Err(XhttpError::PacketReorderWindowExceeded {
                        acked: ul.upload_acked_bytes,
                    });
                }
                if ul.pending_packets.contains_key(&seq) {
                    true
                } else {
                    if ul.pending_packet_bytes.saturating_add(payload.len()) > max_pending_bytes {
                        return Err(XhttpError::PacketReorderWindowExceeded {
                            acked: ul.upload_acked_bytes,
                        });
                    }
                    if !try_reserve_exact_global_bytes(
                        &self.total_pending_packet_bytes,
                        self.max_total_ring_bytes,
                        payload.len(),
                    ) {
                        return Err(XhttpError::PacketReorderWindowExceeded {
                            acked: ul.upload_acked_bytes,
                        });
                    }
                    ul.pending_packet_bytes = ul.pending_packet_bytes.saturating_add(payload.len());
                    ul.pending_packets.insert(seq, payload);
                    false
                }
            } else {
                if let Some(prev) = ul.pending_packets.remove(&seq) {
                    let plen = prev.len();
                    ul.pending_packet_bytes = ul.pending_packet_bytes.saturating_sub(plen);
                    flushed_pending_bytes = flushed_pending_bytes.saturating_add(plen);
                }
                ready.push((seq, payload));
                ul.next_expected_seq = ul.next_expected_seq.saturating_add(1);
                false
            };

            while let Some(next_payload) = {
                let next_seq = ul.next_expected_seq;
                ul.pending_packets.remove(&next_seq)
            } {
                let nlen = next_payload.len();
                ul.pending_packet_bytes = ul.pending_packet_bytes.saturating_sub(nlen);
                flushed_pending_bytes = flushed_pending_bytes.saturating_add(nlen);
                let cur_seq = ul.next_expected_seq;
                ul.next_expected_seq = ul.next_expected_seq.saturating_add(1);
                ready.push((cur_seq, next_payload));
            }
            if flushed_pending_bytes > 0 {
                self.total_pending_packet_bytes
                    .fetch_sub(flushed_pending_bytes, Ordering::AcqRel);
            }
            (ready, duplicate, ul.upload_acked_bytes)
        };

        let mut acked = acked_snapshot;
        let mut iter = ready_to_send.into_iter();
        while let Some((pkt_seq, chunk)) = iter.next() {
            let len = chunk.len() as u64;
            if let Err(err) = send_packet(pkt_seq, chunk.clone()).await {
                // Re-stash the failed packet AND all remaining unsent packets without advancing
                // `next_expected_seq` past `pkt_seq`, so subsequent retries recover seamlessly.
                let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
                ul.next_expected_seq = pkt_seq;
                for (rem_seq, rem_chunk) in std::iter::once((pkt_seq, chunk)).chain(iter) {
                    if ul.pending_packets.contains_key(&rem_seq) {
                        continue;
                    }
                    if try_reserve_exact_global_bytes(
                        &self.total_pending_packet_bytes,
                        self.max_total_ring_bytes,
                        rem_chunk.len(),
                    ) {
                        ul.pending_packet_bytes =
                            ul.pending_packet_bytes.saturating_add(rem_chunk.len());
                        ul.pending_packets.insert(rem_seq, rem_chunk);
                    }
                }
                return Err(err);
            }
            let mut ul = self.uplink.lock().unwrap_or_else(|p| p.into_inner());
            ul.upload_acked_bytes = ul.upload_acked_bytes.saturating_add(len);
            acked = ul.upload_acked_bytes;
        }

        Ok(PacketUpOutcome {
            ack_bytes: acked,
            duplicate,
            stalled: self.is_stalled(),
        })
    }

    pub fn control_headers(&self) -> HeaderMap {
        let (base, head) = self.downlink_offsets();
        let ack = self.upload_acked_bytes();
        let _ = base;
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.id) {
            headers.insert(HeaderName::from_static(HEADER_SESSION), v);
        }
        if let Ok(v) = HeaderValue::from_str(&head.to_string()) {
            headers.insert(HeaderName::from_static(HEADER_OFFSET), v);
        }
        if let Ok(v) = HeaderValue::from_str(&ack.to_string()) {
            headers.insert(HeaderName::from_static(HEADER_ACK), v);
        }
        if self.is_stalled() {
            headers.insert(
                HeaderName::from_static(HEADER_RECONNECT),
                HeaderValue::from_static("1"),
            );
        }
        headers
    }
}

impl Drop for XhttpSession {
    fn drop(&mut self) {
        self.downlink_closed.store(true, Ordering::Release);
        self.clear_ring();
        self.clear_pending_packets();
    }
}

#[inline]
fn compute_safe_client_cursor_floor(
    per_session_ring_bytes: usize,
    attach_offset: u64,
    pulled: u64,
    wire_acked: u64,
    outq: u32,
) -> u64 {
    let rx_safety_slack = ((per_session_ring_bytes / 2) as u64).min(1024 * 1024);
    let framing_margin =
        (wire_acked / 20).min(((per_session_ring_bytes / 8) as u64).min(256 * 1024));
    let total_slack = rx_safety_slack.saturating_add(framing_margin);
    let outq_slack = ((per_session_ring_bytes / 16) as u64).min(32 * 1024);
    let est_payload_acked = attach_offset.saturating_add(wire_acked.saturating_sub(total_slack));
    let max_sent_less_outq = pulled
        .saturating_sub(outq as u64)
        .saturating_sub(outq_slack);
    est_payload_acked.min(max_sent_less_outq).min(pulled)
}

#[inline]
fn adjust_atomic_bytes(total: &AtomicUsize, before: usize, after: usize) {
    if after > before {
        total.fetch_add(after - before, Ordering::AcqRel);
    } else if before > after {
        total.fetch_sub(before - after, Ordering::AcqRel);
    }
}

/// Atomically reserves exactly `want` bytes in `total` without exceeding `cap`.
#[inline]
fn try_reserve_exact_global_bytes(total: &AtomicUsize, cap: usize, want: usize) -> bool {
    if want == 0 {
        return true;
    }
    if want > cap {
        return false;
    }
    let mut cur = total.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(want) else {
            return false;
        };
        if next > cap {
            return false;
        }
        match total.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

/// Atomically reserves up to `want` bytes in `total` without exceeding `cap`.
#[inline]
fn reserve_up_to_global_bytes(total: &AtomicUsize, cap: usize, want: usize) -> usize {
    if want == 0 || cap == 0 {
        return 0;
    }
    let mut cur = total.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return 0;
        }
        let avail = cap - cur;
        let take = want.min(avail);
        match total.compare_exchange_weak(cur, cur + take, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return take,
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketUpOutcome {
    pub ack_bytes: u64,
    pub duplicate: bool,
    pub stalled: bool,
}

#[derive(Debug)]
pub struct DownlinkResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: DownlinkStream,
}

/// Live-tailing `hyper::body::Body` over a resumable XHTTP session downlink.
///
/// Replays buffered chunks `[Y .. head_offset]` and then live-tails upstream.
/// If a newer client reconnect increments `session.writer_gen`, this stream exits cleanly
/// without closing the upstream core stream.
#[derive(Debug)]
pub struct DownlinkStream {
    session: Arc<XhttpSession>,
    my_gen: u64,
    cursor: u64,
    delivered_cursor: u64,
    pending: VecDeque<Bytes>,
    finished: bool,
    active_counted: bool,
}

impl DownlinkStream {
    pub fn session_id(&self) -> &str {
        &self.session.id
    }

    pub fn generation(&self) -> u64 {
        self.my_gen
    }

    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    fn release_active_count(&mut self) {
        if self.active_counted {
            self.active_counted = false;
            self.session
                .active_downlink_writers
                .fetch_sub(1, Ordering::AcqRel);
            let now_ms = Instant::now()
                .saturating_duration_since(self.session.epoch)
                .as_millis() as u64;
            self.session
                .last_detached_ms
                .store(now_ms, Ordering::Release);
            self.session.touch();
        }
    }
}

impl Drop for DownlinkStream {
    fn drop(&mut self) {
        self.release_active_count();
    }
}

impl HyperBody for DownlinkStream {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        if this.session.writer_gen.load(Ordering::Acquire) != this.my_gen {
            this.finished = true;
            this.release_active_count();
            return Poll::Ready(None);
        }

        if let Some(chunk) = this.pending.pop_front() {
            this.delivered_cursor = this.delivered_cursor.saturating_add(chunk.len() as u64);
            this.session
                .advance_pulled_cursor(this.my_gen, this.delivered_cursor);
            this.session.touch();
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }

        let mut dl = this
            .session
            .downlink
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if this.session.writer_gen.load(Ordering::Acquire) != this.my_gen {
            this.finished = true;
            drop(dl);
            this.release_active_count();
            return Poll::Ready(None);
        }

        let head = dl.ring.head_offset();
        if this.cursor < head {
            match dl.ring.read_from(this.cursor) {
                Ok(chunks) => {
                    let read_bytes: u64 = chunks.iter().map(|c| c.len() as u64).sum();
                    this.cursor = this.cursor.saturating_add(read_bytes);
                    this.pending.extend(chunks);
                    if let Some(chunk) = this.pending.pop_front() {
                        drop(dl);
                        this.delivered_cursor =
                            this.delivered_cursor.saturating_add(chunk.len() as u64);
                        this.session
                            .advance_pulled_cursor(this.my_gen, this.delivered_cursor);
                        this.session.touch();
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                }
                Err(base) => {
                    // Check if live_tail covers [this.cursor .. base) when global ring cap prevented buffering.
                    let mut covered = false;
                    while let Some((start, tail_chunk)) = dl.live_tail.front() {
                        let end = start.saturating_add(tail_chunk.len() as u64);
                        if end <= this.cursor {
                            dl.live_tail.pop_front();
                            continue;
                        }
                        if *start <= this.cursor {
                            let (start_val, tail_chunk) =
                                dl.live_tail.pop_front().expect("checked front");
                            let off = (this.cursor - start_val) as usize;
                            let slice = tail_chunk.slice(off..);
                            this.cursor = this.cursor.saturating_add(slice.len() as u64);
                            this.pending.push_back(slice);
                            covered = true;
                        }
                        break;
                    }
                    if covered && let Some(chunk) = this.pending.pop_front() {
                        drop(dl);
                        this.delivered_cursor =
                            this.delivered_cursor.saturating_add(chunk.len() as u64);
                        this.session
                            .advance_pulled_cursor(this.my_gen, this.delivered_cursor);
                        this.session.touch();
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    this.finished = true;
                    drop(dl);
                    this.release_active_count();
                    return Poll::Ready(Some(Err(Box::new(XhttpError::OffsetEvicted {
                        requested: this.cursor,
                        base_offset: base,
                    }))));
                }
            }
        }

        if let Some(err) = dl.upstream_error.clone() {
            this.finished = true;
            drop(dl);
            this.release_active_count();
            return Poll::Ready(Some(Err(Box::new(std::io::Error::other(err)))));
        }

        if dl.upstream_eof {
            this.finished = true;
            drop(dl);
            this.release_active_count();
            return Poll::Ready(None);
        }

        dl.waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// Guard for an attached `stream-up` uplink reader.
///
/// Deduplicates any prefix `< upload_acked_bytes` and exits cleanly if superseded by a newer
/// `reader_gen` without closing the upstream `mpsc::Sender<Bytes>`.
pub struct UplinkWriterGuard {
    session: Arc<XhttpSession>,
    my_gen: u64,
    cursor: u64,
    initial_acked: u64,
    resumed: bool,
    active_counted: bool,
}

impl UplinkWriterGuard {
    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    pub fn initial_acked_bytes(&self) -> u64 {
        self.initial_acked
    }

    pub fn current_acked_bytes(&self) -> u64 {
        self.session.upload_acked_bytes()
    }

    pub fn generation(&self) -> u64 {
        self.my_gen
    }

    pub fn is_superseded(&self) -> bool {
        self.session.reader_gen.load(Ordering::Acquire) != self.my_gen
    }

    /// Forwards a body chunk into the upstream pipe, skipping any already-acked prefix bytes.
    /// Returns `Ok(true)` if still active, `Ok(false)` if cleanly superseded by a newer reader.
    pub async fn write_chunk(&mut self, chunk: Bytes) -> std::result::Result<bool, XhttpError> {
        if self.is_superseded() {
            return Ok(false);
        }
        if chunk.is_empty() {
            return Ok(true);
        }
        let tx = {
            let ul = self
                .session
                .uplink
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            ul.upstream_tx.clone().ok_or(XhttpError::UpstreamClosed)?
        };
        let permit = tx.reserve().await.map_err(|_| XhttpError::UpstreamClosed)?;
        if self.is_superseded() {
            drop(permit);
            return Ok(false);
        }

        let chunk_len = chunk.len() as u64;
        {
            let mut ul = self
                .session
                .uplink
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if self.is_superseded() {
                drop(permit);
                return Ok(false);
            }
            let current_ack = ul.upload_acked_bytes;
            let chunk_end = self.cursor.saturating_add(chunk_len);
            if chunk_end <= current_ack {
                self.cursor = chunk_end;
                drop(permit);
            } else {
                let skip = current_ack.saturating_sub(self.cursor) as usize;
                let slice = if skip > 0 { chunk.slice(skip..) } else { chunk };
                ul.upload_acked_bytes = ul.upload_acked_bytes.saturating_add(slice.len() as u64);
                self.cursor = chunk_end;
                // Send under `self.uplink` mutex (O(1), non-blocking on pre-reserved permit)
                // so a concurrent stream-up generation handover cannot reorder channel writes.
                permit.send(slice);
            }
        }
        self.session.touch();
        Ok(true)
    }

    pub fn ack_headers(&self) -> HeaderMap {
        let ack = self.current_acked_bytes();
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.session.id) {
            headers.insert(HeaderName::from_static(HEADER_SESSION), v);
        }
        if let Ok(v) = HeaderValue::from_str(&ack.to_string()) {
            headers.insert(HeaderName::from_static(HEADER_ACK), v);
        }
        if self.session.is_stalled() {
            headers.insert(
                HeaderName::from_static(HEADER_RECONNECT),
                HeaderValue::from_static("1"),
            );
        }
        headers
    }

    fn release(&mut self) {
        if self.active_counted {
            self.active_counted = false;
            self.session
                .active_uplink_readers
                .fetch_sub(1, Ordering::AcqRel);
            let now_ms = Instant::now()
                .saturating_duration_since(self.session.epoch)
                .as_millis() as u64;
            self.session
                .last_detached_ms
                .store(now_ms, Ordering::Release);
            self.session.touch();
        }
    }
}

impl Drop for UplinkWriterGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XhttpMetricsSnapshot {
    pub sessions_active: usize,
    pub sessions_resumed_down: u64,
    pub sessions_resumed_up: u64,
    pub sessions_expired_idle: u64,
    pub sessions_expired_evicted: u64,
    pub sessions_expired_upstream_closed: u64,
    pub ring_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpireReason {
    Idle,
    Evicted,
    UpstreamClosed,
}

/// Manages resumable XHTTP sessions, bounded ring buffers, concurrent reconnect handovers,
/// stall reconnect signaling, idle reaping, and Prometheus metrics.
pub struct XhttpSessionManager {
    config: XhttpResumptionConfig,
    sessions: Mutex<HashMap<String, Arc<XhttpSession>>>,
    total_ring_bytes: Arc<AtomicUsize>,
    total_pending_packet_bytes: Arc<AtomicUsize>,
    epoch: Instant,
    resumed_down_total: AtomicU64,
    resumed_up_total: AtomicU64,
    expired_idle_total: AtomicU64,
    expired_evicted_total: AtomicU64,
    expired_upstream_closed_total: AtomicU64,
}

impl XhttpSessionManager {
    pub fn new(config: XhttpResumptionConfig) -> Self {
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
            total_ring_bytes: Arc::new(AtomicUsize::new(0)),
            total_pending_packet_bytes: Arc::new(AtomicUsize::new(0)),
            epoch: Instant::now(),
            resumed_down_total: AtomicU64::new(0),
            resumed_up_total: AtomicU64::new(0),
            expired_idle_total: AtomicU64::new(0),
            expired_evicted_total: AtomicU64::new(0),
            expired_upstream_closed_total: AtomicU64::new(0),
        }
    }

    pub fn total_pending_packet_bytes(&self) -> usize {
        self.total_pending_packet_bytes.load(Ordering::Acquire)
    }

    pub fn config(&self) -> &XhttpResumptionConfig {
        &self.config
    }

    pub fn extract_session(
        &self,
        headers: &HeaderMap,
        path_and_query: &str,
    ) -> std::result::Result<Option<ParsedXhttpTarget>, XhttpError> {
        extract_session_from_request(&self.config.path_prefix, headers, path_and_query)
    }

    pub fn get_session(&self, session_id: &str) -> Option<Arc<XhttpSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(session_id)
            .cloned()
    }

    /// Creates a new session (with an internal bounded uplink channel) or returns the existing one.
    /// Returns `(session, Option<uplink_rx>)` where `Some(rx)` is returned only when newly created.
    pub fn get_or_create_session(
        &self,
        session_id: &str,
    ) -> std::result::Result<(Arc<XhttpSession>, Option<mpsc::Receiver<Bytes>>), XhttpError> {
        if !is_valid_session_id(session_id) {
            return Err(XhttpError::InvalidSessionId);
        }

        if let Some(existing) = self.get_session(session_id) {
            return Ok((existing, None));
        }

        self.create_session_internal(session_id, true)
    }

    /// Explicitly creates a new session with a fresh uplink channel.
    pub fn create_session(
        &self,
        session_id: &str,
    ) -> std::result::Result<(Arc<XhttpSession>, mpsc::Receiver<Bytes>), XhttpError> {
        if !is_valid_session_id(session_id) {
            return Err(XhttpError::InvalidSessionId);
        }
        let (sess, rx) = self.create_session_internal(session_id, false)?;
        Ok((
            sess,
            rx.expect("new session always creates uplink receiver"),
        ))
    }

    fn create_session_internal(
        &self,
        session_id: &str,
        allow_existing: bool,
    ) -> std::result::Result<(Arc<XhttpSession>, Option<mpsc::Receiver<Bytes>>), XhttpError> {
        let now = Instant::now();
        let (tx, rx) = mpsc::channel::<Bytes>(DEFAULT_UPLINK_CHANNEL_CAPACITY);
        let new_session = Arc::new(XhttpSession::new(
            session_id.to_owned(),
            self.config.per_session_ring_bytes,
            self.config.max_total_ring_bytes,
            Arc::clone(&self.total_ring_bytes),
            Arc::clone(&self.total_pending_packet_bytes),
            Some(tx),
            Duration::from_secs(self.config.session_idle_timeout_secs),
            self.epoch,
        ));

        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if allow_existing && let Some(existing) = map.get(session_id) {
            return Ok((Arc::clone(existing), None));
        }

        if map.len() >= self.config.max_sessions {
            // First reap idle expired sessions, then evict oldest unattached session.
            self.reap_map_at(&mut map, now);
            if map.len() >= self.config.max_sessions {
                let oldest_idle = map
                    .iter()
                    .filter(|(_, s)| !s.is_attached() && !s.is_held_for_restart_at(now))
                    .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Acquire))
                    .map(|(k, _)| k.clone());
                if let Some(evict_id) = oldest_idle
                    && let Some(evicted) = map.remove(&evict_id)
                {
                    evicted.close_downlink_session();
                    self.expired_evicted_total.fetch_add(1, Ordering::Relaxed);
                } else {
                    return Err(XhttpError::TooManySessions);
                }
            }
        }

        if let Some(old) = map.insert(session_id.to_owned(), Arc::clone(&new_session)) {
            old.close_downlink_session();
        }
        Ok((new_session, Some(rx)))
    }

    /// Pushes a downlink chunk to `session_id` while strictly enforcing global
    /// `max_total_ring_bytes` by evicting oldest idle/other sessions' ring chunks first.
    pub fn push_downlink_chunk(&self, session_id: &str, chunk: Bytes) -> bool {
        if chunk.is_empty() {
            return self.get_session(session_id).is_some();
        }
        let Some(target) = self.get_session(session_id) else {
            return false;
        };

        let needed = chunk.len().min(self.config.per_session_ring_bytes);
        let cur_total = self.total_ring_bytes.load(Ordering::Acquire);
        if cur_total.saturating_add(needed) > self.config.max_total_ring_bytes {
            let excess = cur_total
                .saturating_add(needed)
                .saturating_sub(self.config.max_total_ring_bytes);
            self.evict_global_ring_bytes(excess, session_id);
        }

        target.push_downlink_chunk_local(chunk);
        true
    }

    fn evict_global_ring_bytes(&self, target_bytes: usize, skip_session_id: &str) {
        let mut candidates: Vec<(bool, u64, Arc<XhttpSession>)> = {
            let map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            map.values()
                .filter(|s| s.id != skip_session_id && s.buffered_ring_bytes() > 0)
                .map(|s| {
                    (
                        s.is_attached(),
                        s.last_activity_ms.load(Ordering::Acquire),
                        Arc::clone(s),
                    )
                })
                .collect()
        };
        // Prefer unattached sessions first, then oldest activity.
        candidates.sort_by_key(|(attached, last_ms, _)| (*attached, *last_ms));

        let mut freed = 0usize;
        for (_, _, sess) in candidates {
            if freed >= target_bytes {
                break;
            }
            freed = freed.saturating_add(sess.evict_ring_at_least(target_bytes - freed));
        }
    }

    /// Attaches a downlink `GET` (initial or resume).
    pub fn open_downlink(
        &self,
        session_id: &str,
        resume: Option<ResumeOffset>,
    ) -> std::result::Result<DownlinkResponse, XhttpError> {
        let (offset, is_range) = match resume {
            Some(r) => (r.offset, r.is_range),
            None => (0, false),
        };
        let mut resp = self.open_downlink_with_monitor(session_id, offset, None)?;
        if is_range {
            resp.status = StatusCode::PARTIAL_CONTENT;
        }
        Ok(resp)
    }

    /// Attaches a downlink `GET` at `start_offset` with an optional `TcpConnMonitor` for
    /// kernel-ACK-aware ring-buffer eviction on Linux.
    pub fn open_downlink_with_monitor(
        &self,
        session_id: &str,
        start_offset: u64,
        monitor: Option<Arc<crate::blocking_telemetry::TcpConnMonitor>>,
    ) -> std::result::Result<DownlinkResponse, XhttpError> {
        let Some(session) = self.get_session(session_id) else {
            return Err(XhttpError::SessionExpired { base_offset: 0 });
        };
        let resp = session.attach_downlink_with_monitor(start_offset, monitor)?;
        if start_offset > 0 {
            self.resumed_down_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(resp)
    }

    /// Attaches an uplink `stream-up` `POST`.
    pub fn open_stream_up(
        &self,
        session_id: &str,
        offset: Option<u64>,
    ) -> std::result::Result<UplinkWriterGuard, XhttpError> {
        let Some(session) = self.get_session(session_id) else {
            return Err(XhttpError::SessionExpired { base_offset: 0 });
        };
        let guard = session.begin_stream_up(offset)?;
        if guard.is_resumed() {
            self.resumed_up_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(guard)
    }

    /// Processes a `packet-up` (`POST /{prefix}/{session_id}/{seq}`) packet.
    pub async fn handle_packet_up(
        &self,
        session_id: &str,
        seq: u64,
        payload: Bytes,
    ) -> std::result::Result<PacketUpOutcome, XhttpError> {
        let Some(session) = self.get_session(session_id) else {
            return Err(XhttpError::SessionExpired { base_offset: 0 });
        };
        let outcome = session
            .push_packet_up(seq, payload, self.config.per_session_ring_bytes)
            .await?;
        if outcome.duplicate {
            self.resumed_up_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(outcome)
    }

    pub fn record_resumed_up(&self) {
        self.resumed_up_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Marks `session_id` stalled and detaches its wedged downlink writer so control/polling
    /// requests receive `X-Raddy-Reconnect: 1` and a fresh TCP connection can take over.
    pub fn mark_stalled(&self, session_id: &str) -> bool {
        let Some(session) = self.get_session(session_id) else {
            return false;
        };
        session.mark_stalled();
        true
    }

    /// Marks `session_id` stalled only if its active `writer_gen` still equals `expected_gen`.
    pub fn mark_stalled_if_gen(&self, session_id: &str, expected_gen: u64) -> bool {
        let Some(session) = self.get_session(session_id) else {
            return false;
        };
        session.mark_stalled_if_gen(expected_gen)
    }

    /// Waits with backpressure until `session_id`'s ring buffer can accept `next_chunk_len`
    /// bytes without evicting unread data ahead of `client_cursor`.
    pub async fn wait_for_ring_space(&self, session_id: &str, next_chunk_len: usize) -> bool {
        let Some(session) = self.get_session(session_id) else {
            return false;
        };
        session.wait_for_ring_space(next_chunk_len).await
    }

    pub fn set_hold_for_restart(&self, session_id: &str, hold: bool, grace: Duration) -> bool {
        let Some(session) = self.get_session(session_id) else {
            return false;
        };
        session.set_hold_for_restart(hold, grace);
        true
    }

    pub fn set_all_hold_for_restart(&self, hold: bool, grace: Duration) {
        let sessions: Vec<Arc<XhttpSession>> = {
            let map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            map.values().cloned().collect()
        };
        for s in sessions {
            s.set_hold_for_restart(hold, grace);
        }
    }

    pub fn close_session(&self, session_id: &str, reason: ExpireReason) -> bool {
        let removed = self
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(session_id);
        if let Some(sess) = removed {
            sess.close_downlink_session();
            match reason {
                ExpireReason::Idle => {
                    self.expired_idle_total.fetch_add(1, Ordering::Relaxed);
                }
                ExpireReason::Evicted => {
                    self.expired_evicted_total.fetch_add(1, Ordering::Relaxed);
                }
                ExpireReason::UpstreamClosed => {
                    self.expired_upstream_closed_total
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            true
        } else {
            false
        }
    }

    /// Reaps sessions that have had no attached client for `> session_idle_timeout_secs`
    /// and are not currently held for restart (`B11`).
    pub fn reap_expired(&self) -> usize {
        self.reap_expired_at(Instant::now())
    }

    pub fn reap_expired_at(&self, now: Instant) -> usize {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        self.reap_map_at(&mut map, now)
    }

    fn reap_map_at(&self, map: &mut HashMap<String, Arc<XhttpSession>>, now: Instant) -> usize {
        let now_ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        let timeout_ms = self.config.session_idle_timeout_secs.saturating_mul(1000);

        let expired_ids: Vec<String> = map
            .iter()
            .filter_map(|(id, sess)| {
                if sess.is_attached() || sess.is_held_for_restart_at(now) {
                    return None;
                }
                let last_ms = sess
                    .last_activity_ms
                    .load(Ordering::Acquire)
                    .max(sess.last_detached_ms.load(Ordering::Acquire));
                if now_ms.saturating_sub(last_ms) > timeout_ms {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();

        let count = expired_ids.len();
        for id in expired_ids {
            if let Some(sess) = map.remove(&id) {
                sess.close_downlink_session();
                self.expired_idle_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        count
    }

    pub fn spawn_reaper(self: Arc<Self>, stop: CancellationToken) -> tokio::task::JoinHandle<()> {
        let interval_secs = (self.config.session_idle_timeout_secs / 4).clamp(1, 5);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = tick.tick() => {
                        self.reap_expired();
                    }
                }
            }
        })
    }

    pub fn metrics_snapshot(&self) -> XhttpMetricsSnapshot {
        let active = self
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        XhttpMetricsSnapshot {
            sessions_active: active,
            sessions_resumed_down: self.resumed_down_total.load(Ordering::Relaxed),
            sessions_resumed_up: self.resumed_up_total.load(Ordering::Relaxed),
            sessions_expired_idle: self.expired_idle_total.load(Ordering::Relaxed),
            sessions_expired_evicted: self.expired_evicted_total.load(Ordering::Relaxed),
            sessions_expired_upstream_closed: self
                .expired_upstream_closed_total
                .load(Ordering::Relaxed),
            ring_bytes: self.total_ring_bytes.load(Ordering::Acquire),
        }
    }

    pub fn render_prometheus(&self, out: &mut String) {
        let snap = self.metrics_snapshot();
        render_prometheus_snapshot(&snap, out);
    }
}

impl XhttpMetricsSnapshot {
    pub fn zero() -> Self {
        Self {
            sessions_active: 0,
            sessions_resumed_down: 0,
            sessions_resumed_up: 0,
            sessions_expired_idle: 0,
            sessions_expired_evicted: 0,
            sessions_expired_upstream_closed: 0,
            ring_bytes: 0,
        }
    }

    pub fn accumulate(&mut self, other: &Self) {
        self.sessions_active = self.sessions_active.saturating_add(other.sessions_active);
        self.sessions_resumed_down = self
            .sessions_resumed_down
            .saturating_add(other.sessions_resumed_down);
        self.sessions_resumed_up = self
            .sessions_resumed_up
            .saturating_add(other.sessions_resumed_up);
        self.sessions_expired_idle = self
            .sessions_expired_idle
            .saturating_add(other.sessions_expired_idle);
        self.sessions_expired_evicted = self
            .sessions_expired_evicted
            .saturating_add(other.sessions_expired_evicted);
        self.sessions_expired_upstream_closed = self
            .sessions_expired_upstream_closed
            .saturating_add(other.sessions_expired_upstream_closed);
        self.ring_bytes = self.ring_bytes.saturating_add(other.ring_bytes);
    }
}

pub fn render_prometheus_snapshot(snap: &XhttpMetricsSnapshot, out: &mut String) {
    let _ = writeln!(
        out,
        "# HELP raddy_xhttp_sessions_active Currently active resumable XHTTP sessions."
    );
    let _ = writeln!(out, "# TYPE raddy_xhttp_sessions_active gauge");
    let _ = writeln!(out, "raddy_xhttp_sessions_active {}", snap.sessions_active);

    let _ = writeln!(
        out,
        "# HELP raddy_xhttp_sessions_resumed_total Total XHTTP session resumptions by direction."
    );
    let _ = writeln!(out, "# TYPE raddy_xhttp_sessions_resumed_total counter");
    let _ = writeln!(
        out,
        "raddy_xhttp_sessions_resumed_total{{direction=\"down\"}} {}",
        snap.sessions_resumed_down
    );
    let _ = writeln!(
        out,
        "raddy_xhttp_sessions_resumed_total{{direction=\"up\"}} {}",
        snap.sessions_resumed_up
    );

    let _ = writeln!(
        out,
        "# HELP raddy_xhttp_sessions_expired_total Total expired XHTTP sessions by reason."
    );
    let _ = writeln!(out, "# TYPE raddy_xhttp_sessions_expired_total counter");
    let _ = writeln!(
        out,
        "raddy_xhttp_sessions_expired_total{{reason=\"idle\"}} {}",
        snap.sessions_expired_idle
    );
    let _ = writeln!(
        out,
        "raddy_xhttp_sessions_expired_total{{reason=\"evicted\"}} {}",
        snap.sessions_expired_evicted
    );
    let _ = writeln!(
        out,
        "raddy_xhttp_sessions_expired_total{{reason=\"upstream_closed\"}} {}",
        snap.sessions_expired_upstream_closed
    );

    let _ = writeln!(
        out,
        "# HELP raddy_xhttp_ring_bytes Total bytes currently held across XHTTP downlink ring buffers."
    );
    let _ = writeln!(out, "# TYPE raddy_xhttp_ring_bytes gauge");
    let _ = writeln!(out, "raddy_xhttp_ring_bytes {}", snap.ring_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn collect_body(mut body: DownlinkStream) -> Result<Vec<u8>, BoxError> {
        let mut out = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            if let Ok(data) = frame.into_data() {
                out.extend_from_slice(&data);
            }
        }
        Ok(out)
    }

    #[test]
    fn extracts_and_validates_session_ids_and_offsets() {
        let mut headers = HeaderMap::new();
        // Outside prefix bypasses B6.
        assert_eq!(
            extract_session_from_request("/xhttp", &headers, "/other/abc").unwrap(),
            None
        );
        assert_eq!(
            extract_session_from_request("/xhttp", &headers, "/xhttp2/abc").unwrap(),
            None
        );

        // Path extraction.
        let p =
            extract_session_from_request("/xhttp", &headers, "/xhttp/sess-1_a.b~9-abcdef").unwrap();
        assert_eq!(
            p,
            Some(ParsedXhttpTarget {
                session_id: "sess-1_a.b~9-abcdef".to_owned(),
                seq: None,
                from_header: false,
                is_control: false,
            })
        );

        // Path extraction with packet-up seq and control query.
        let p =
            extract_session_from_request("/xhttp/", &headers, "/xhttp/sess1234567890ab/42?ctrl=1")
                .unwrap();
        assert_eq!(
            p,
            Some(ParsedXhttpTarget {
                session_id: "sess1234567890ab".to_owned(),
                seq: Some(42),
                from_header: false,
                is_control: true,
            })
        );

        // Header precedence.
        headers.insert(HEADER_SESSION, HeaderValue::from_static("hdr-session-7700"));
        let p =
            extract_session_from_request("/xhttp", &headers, "/xhttp/path-id-01234567/7").unwrap();
        assert_eq!(
            p,
            Some(ParsedXhttpTarget {
                session_id: "hdr-session-7700".to_owned(),
                seq: Some(7),
                from_header: true,
                is_control: false,
            })
        );

        // Short / weak session IDs (< MIN_SESSION_ID_LEN) must be rejected (HIGH-05).
        headers.clear();
        for short_id in ["a", "1", "s1", "short-15-chars!"] {
            assert!(!is_valid_session_id(short_id));
        }
        assert_eq!(
            extract_session_from_request("/xhttp", &headers, "/xhttp/s1"),
            Err(XhttpError::InvalidSessionId)
        );
        assert_eq!(
            extract_session_from_request("/xhttp", &headers, "/xhttp/123456789012345"),
            Err(XhttpError::InvalidSessionId)
        );
        assert!(is_valid_session_id("1234567890123456"));
        assert!(is_valid_session_id("550e8400-e29b-41d4-a716-446655440000"));

        // Invalid session IDs (>128 chars or invalid chars).
        let long_id = "a".repeat(129);
        headers.insert(HEADER_SESSION, HeaderValue::from_str(&long_id).unwrap());
        assert_eq!(
            extract_session_from_request("/xhttp", &headers, "/xhttp/valid-session-0001"),
            Err(XhttpError::InvalidSessionId)
        );
        headers.insert(
            HEADER_SESSION,
            HeaderValue::from_static("bad space session-id"),
        );
        assert_eq!(
            extract_session_from_request("/xhttp", &headers, "/xhttp/valid-session-0001"),
            Err(XhttpError::InvalidSessionId)
        );

        // Offset / Range header parsing.
        headers.clear();
        assert_eq!(parse_resume_offset(&headers).unwrap(), None);
        headers.insert(HEADER_OFFSET, HeaderValue::from_static("1024"));
        assert_eq!(
            parse_resume_offset(&headers).unwrap(),
            Some(ResumeOffset {
                offset: 1024,
                is_range: false,
            })
        );
        headers.clear();
        headers.insert(http::header::RANGE, HeaderValue::from_static("bytes=4096-"));
        assert_eq!(
            parse_resume_offset(&headers).unwrap(),
            Some(ResumeOffset {
                offset: 4096,
                is_range: true,
            })
        );
    }

    #[tokio::test]
    async fn downlink_initial_get_and_resume_across_drop() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 1024 * 1024,
            ..Default::default()
        }));

        let sid = "session-test-0001";
        let (sess, _rx) = mgr.create_session(sid).unwrap();
        let mut resp = mgr.open_downlink(sid, None).unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.headers.get(HEADER_SESSION).unwrap(), sid);
        assert_eq!(resp.headers.get(HEADER_OFFSET).unwrap(), "0");

        assert!(mgr.push_downlink_chunk(sid, Bytes::from_static(b"hello-")));
        let first = resp
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(&first[..], b"hello-");

        // Push more data while client TCP drops before reading it.
        drop(resp);
        assert!(mgr.push_downlink_chunk(sid, Bytes::from_static(b"world-")));

        // Resume via Range at offset 6.
        let resume_resp = mgr
            .open_downlink(
                sid,
                Some(ResumeOffset {
                    offset: 6,
                    is_range: true,
                }),
            )
            .unwrap();
        assert_eq!(resume_resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(resume_resp.headers.get(HEADER_OFFSET).unwrap(), "6");

        // Push live tail data after resume attached, then close upstream.
        let mgr2 = Arc::clone(&mgr);
        let sess2 = Arc::clone(&sess);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            mgr2.push_downlink_chunk(sid, Bytes::from_static(b"tail!"));
            sess2.finish_downlink();
        });

        let rest = collect_body(resume_resp.body).await.unwrap();
        assert_eq!(&rest[..], b"world-tail!");

        let snap = mgr.metrics_snapshot();
        assert_eq!(snap.sessions_resumed_down, 1);
    }

    #[tokio::test]
    async fn downlink_ring_eviction_returns_410_and_enforces_global_cap() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 100,
            max_total_ring_bytes: 150,
            ..Default::default()
        }));

        let s1 = "session-ring-0001";
        let s2 = "session-ring-0002";
        mgr.create_session(s1).unwrap();
        mgr.create_session(s2).unwrap();

        // Push 90 bytes into s1, then 90 bytes into s2 (exceeds 150 global cap -> evicts s1).
        mgr.push_downlink_chunk(s1, Bytes::from(vec![b'a'; 90]));
        mgr.push_downlink_chunk(s2, Bytes::from(vec![b'b'; 90]));
        assert!(mgr.metrics_snapshot().ring_bytes <= 150);

        // Requesting offset 0 on s1 must return 410 Gone with base_offset > 0.
        let err = mgr
            .open_downlink(
                s1,
                Some(ResumeOffset {
                    offset: 0,
                    is_range: false,
                }),
            )
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::GONE);
        assert!(matches!(
            err,
            XhttpError::OffsetEvicted {
                requested: 0,
                base_offset
            } if base_offset >= 30
        ));

        // Exceeding per-session cap on s2 evicts front of s2.
        mgr.push_downlink_chunk(s2, Bytes::from(vec![b'c'; 60]));
        let (base, head) = mgr.get_session(s2).unwrap().downlink_offsets();
        assert_eq!(head, 150);
        assert!(base >= 50);
        let err = mgr
            .open_downlink(
                s2,
                Some(ResumeOffset {
                    offset: 10,
                    is_range: false,
                }),
            )
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::GONE);
    }

    #[tokio::test]
    async fn stream_up_dedup_and_409_conflict() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            ..Default::default()
        }));
        let sid = "uplink-session-01";
        let (_sess, mut rx) = mgr.create_session(sid).unwrap();

        // Initial stream-up writes 10 bytes.
        let mut g1 = mgr.open_stream_up(sid, Some(0)).unwrap();
        assert!(!g1.is_resumed());
        assert!(
            g1.write_chunk(Bytes::from_static(b"0123456789"))
                .await
                .unwrap()
        );
        assert_eq!(g1.current_acked_bytes(), 10);
        drop(g1);

        // Gap offset > acked (11 > 10) -> 409 Conflict.
        let err = mgr.open_stream_up(sid, Some(11)).err().unwrap();
        assert_eq!(err.status_code(), StatusCode::CONFLICT);
        assert_eq!(
            err,
            XhttpError::UploadOffsetConflict {
                offset: 11,
                acked: 10
            }
        );

        // Overlapping retry offset < acked (4 < 10) -> skips 6 bytes and forwards "ABCDEF".
        let mut g2 = mgr.open_stream_up(sid, Some(4)).unwrap();
        assert!(g2.is_resumed());
        assert!(g2.write_chunk(Bytes::from_static(b"4567")).await.unwrap());
        assert!(
            g2.write_chunk(Bytes::from_static(b"89ABCDEF"))
                .await
                .unwrap()
        );
        assert_eq!(g2.current_acked_bytes(), 16);
        assert_eq!(g2.ack_headers().get(HEADER_ACK).unwrap(), "16");
        drop(g2);

        mgr.get_session(sid).unwrap().close_uplink_sender();
        let mut collected = Vec::new();
        while let Some(c) = rx.recv().await {
            collected.extend_from_slice(&c);
        }
        assert_eq!(&collected[..], b"0123456789ABCDEF");
        assert_eq!(mgr.metrics_snapshot().sessions_resumed_up, 1);
    }

    #[tokio::test]
    async fn packet_up_reorders_and_deduplicates_sequences() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            ..Default::default()
        }));
        let sid = "packet-session-01";
        let (_sess, mut rx) = mgr.create_session(sid).unwrap();

        // Out-of-order seq 2 then seq 1, duplicate seq 1, then seq 0 flushes all three in order.
        let o2 = mgr
            .handle_packet_up(sid, 2, Bytes::from_static(b"-two"))
            .await
            .unwrap();
        assert_eq!(o2.ack_bytes, 0);

        let o1 = mgr
            .handle_packet_up(sid, 1, Bytes::from_static(b"-one"))
            .await
            .unwrap();
        assert_eq!(o1.ack_bytes, 0);
        assert_eq!(mgr.total_pending_packet_bytes(), 8);

        let o1_dup = mgr
            .handle_packet_up(sid, 1, Bytes::from_static(b"-dup"))
            .await
            .unwrap();
        assert_eq!(o1_dup.ack_bytes, 0);

        let o0 = mgr
            .handle_packet_up(sid, 0, Bytes::from_static(b"zero"))
            .await
            .unwrap();
        assert_eq!(o0.ack_bytes, 12);
        assert_eq!(mgr.total_pending_packet_bytes(), 0);

        // Duplicate seq 0 after flush -> deduplicated, ack stays 12.
        let o0_dup = mgr
            .handle_packet_up(sid, 0, Bytes::from_static(b"again"))
            .await
            .unwrap();
        assert!(o0_dup.duplicate);
        assert_eq!(o0_dup.ack_bytes, 12);

        mgr.get_session(sid).unwrap().close_uplink_sender();
        let mut collected = Vec::new();
        while let Some(c) = rx.recv().await {
            collected.extend_from_slice(&c);
        }
        assert_eq!(&collected[..], b"zero-one-two");
    }

    #[tokio::test]
    async fn generation_handover_and_stall_reconnect_signaling() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            ..Default::default()
        }));
        let sid = "gen-session-00001";
        let (sess, _rx) = mgr.create_session(sid).unwrap();

        let old_resp = mgr.open_downlink(sid, None).unwrap();
        let old_gen = old_resp.body.generation();

        // Simulate TCP_INFO stall detection detaching wedged downlink writer.
        assert!(mgr.mark_stalled(sid));
        assert!(sess.is_stalled());

        // Control request sees X-Raddy-Reconnect: 1.
        let ctrl = sess.control_headers();
        assert_eq!(ctrl.get(HEADER_RECONNECT).unwrap(), "1");

        // Stale writer exits cleanly with None without closing upstream.
        let mut old_body = old_resp.body;
        assert!(old_body.frame().await.is_none());
        assert_ne!(sess.writer_gen.load(Ordering::Acquire), old_gen);

        // New client connection attaches and clears stalled flag, receiving new upstream chunks.
        let mut new_resp = mgr.open_downlink(sid, None).unwrap();
        assert!(!sess.is_stalled());
        assert!(mgr.push_downlink_chunk(sid, Bytes::from_static(b"recovered")));
        let data = new_resp
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(&data[..], b"recovered");

        // Uplink generation handover also supersedes old writer cleanly.
        let mut u1 = mgr.open_stream_up(sid, Some(0)).unwrap();
        let mut u2 = mgr.open_stream_up(sid, Some(0)).unwrap();
        assert!(u1.is_superseded());
        assert!(!u1.write_chunk(Bytes::from_static(b"stale")).await.unwrap());
        assert!(u2.write_chunk(Bytes::from_static(b"fresh")).await.unwrap());
        assert_eq!(u2.current_acked_bytes(), 5);
    }

    #[tokio::test]
    async fn idle_reaper_respects_hold_for_restart() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            session_idle_timeout_secs: 5,
            ..Default::default()
        }));

        let idle_sid = "idle_session_0001";
        let held_sid = "held_session_0001";
        mgr.create_session(idle_sid).unwrap();
        mgr.create_session(held_sid).unwrap();
        mgr.set_hold_for_restart(held_sid, true, Duration::from_secs(15));

        let now = Instant::now();
        // Before timeout -> 0 reaped.
        assert_eq!(mgr.reap_expired_at(now + Duration::from_secs(3)), 0);

        // Past 5s timeout -> idle_sess reaped, held_sess preserved while within 15s grace.
        assert_eq!(mgr.reap_expired_at(now + Duration::from_secs(6)), 1);
        assert!(mgr.get_session(idle_sid).is_none());
        assert!(mgr.get_session(held_sid).is_some());

        // Past 15s grace -> held_sess reaped as idle.
        assert_eq!(mgr.reap_expired_at(now + Duration::from_secs(20)), 1);
        assert!(mgr.get_session(held_sid).is_none());

        let mut prom = String::new();
        mgr.render_prometheus(&mut prom);
        assert!(prom.contains("raddy_xhttp_sessions_active 0\n"));
        assert!(prom.contains("raddy_xhttp_sessions_expired_total{reason=\"idle\"} 2\n"));
        assert!(prom.contains("raddy_xhttp_ring_bytes 0\n"));
    }

    #[tokio::test]
    async fn simulates_12_mb_chunked_transfer_across_multiple_forced_drops() {
        let total_bytes = 12 * 1024 * 1024usize;
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 2 * 1024 * 1024,
            max_total_ring_bytes: 16 * 1024 * 1024,
            ..Default::default()
        }));
        let sid = "big-xfer-session1";
        let (sess, _rx) = mgr.create_session(sid).unwrap();

        let expected: Vec<u8> = (0..total_bytes).map(|i| (i % 251) as u8).collect();
        let expected_clone = expected.clone();
        let mgr_prod = Arc::clone(&mgr);
        let sess_prod = Arc::clone(&sess);
        let producer = tokio::spawn(async move {
            let chunk_size = 32 * 1024;
            for chunk in expected_clone.chunks(chunk_size) {
                assert!(mgr_prod.push_downlink_chunk(sid, Bytes::copy_from_slice(chunk)));
                tokio::task::yield_now().await;
            }
            sess_prod.finish_downlink();
        });

        let mut received = Vec::with_capacity(total_bytes);
        let mut drops = 0usize;
        while received.len() < total_bytes {
            let offset = received.len() as u64;
            let resume = if offset == 0 {
                None
            } else {
                Some(ResumeOffset {
                    offset,
                    is_range: false,
                })
            };
            let mut resp = mgr.open_downlink(sid, resume).unwrap();
            let mut bytes_this_conn = 0usize;
            while let Some(frame) = resp.body.frame().await {
                let data = frame.unwrap().into_data().unwrap();
                received.extend_from_slice(&data);
                bytes_this_conn += data.len();
                // Simulate TCP drop every ~128 KiB until near the end.
                if bytes_this_conn >= 128 * 1024 && received.len() < total_bytes {
                    drops += 1;
                    break;
                }
            }
        }

        producer.await.unwrap();
        assert!(drops >= 10, "expected multiple forced drops, got {drops}");
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        assert!(mgr.metrics_snapshot().sessions_resumed_down >= 10);
    }

    #[tokio::test]
    async fn claim_downlink_start_and_mark_stalled_if_gen_guard_against_races() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            ..Default::default()
        }));

        // POST-before-GET creates session without claiming downlink start.
        let sid = "post-first-sess01";
        let (sess, _rx) = mgr.get_or_create_session(sid).unwrap();
        assert!(!sess.is_downlink_started());
        let mut up = mgr.open_stream_up(sid, Some(0)).unwrap();
        assert!(up.write_chunk(Bytes::from_static(b"hello")).await.unwrap());
        drop(up);

        // Concurrent GETs claim downlink start at most once.
        let s1 = Arc::clone(&sess);
        let s2 = Arc::clone(&sess);
        let (c1, c2) = tokio::join!(
            tokio::spawn(async move { s1.try_claim_downlink_start() }),
            tokio::spawn(async move { s2.try_claim_downlink_start() }),
        );
        assert_ne!(c1.unwrap(), c2.unwrap());
        assert!(sess.is_downlink_started());

        // Generation-guarded stall marking ignores stale socket generation.
        let r1 = mgr.open_downlink(sid, None).unwrap();
        let gen1 = r1.body.generation();
        let mut r2 = mgr.open_downlink(sid, None).unwrap();
        let gen2 = r2.body.generation();
        assert_ne!(gen1, gen2);

        // Stale gen1 must NOT mark the new healthy r2 stalled.
        assert!(!mgr.mark_stalled_if_gen(sid, gen1));
        assert!(!sess.is_stalled());
        assert!(mgr.push_downlink_chunk(sid, Bytes::from_static(b"alive")));
        let data = r2.body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&data[..], b"alive");

        // Matching gen2 marks stalled and detaches r2.
        assert!(mgr.mark_stalled_if_gen(sid, gen2));
        assert!(sess.is_stalled());
        assert!(r2.body.frame().await.is_none());
    }

    #[tokio::test]
    async fn wait_for_ring_space_backpressure_and_atomic_global_cap() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 1024,
            max_total_ring_bytes: 2048,
            session_idle_timeout_secs: 5,
            ..Default::default()
        }));

        let bp_sid = "backpressure-0001";
        let (sess, _rx) = mgr.create_session(bp_sid).unwrap();
        assert!(sess.wait_for_ring_space(1024).await);
        assert!(mgr.push_downlink_chunk(bp_sid, Bytes::from(vec![0xaa; 1024])));

        // Ring is now full ahead of client_cursor (0); wait_for_ring_space must block!
        let sess_wait = Arc::clone(&sess);
        let waiter = tokio::spawn(async move { sess_wait.wait_for_ring_space(512).await });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !waiter.is_finished(),
            "wait_for_ring_space must pause upstream"
        );

        // Client attaches and reads 1024 bytes -> advances client_cursor -> wakes upstream.
        let mut resp = mgr.open_downlink(bp_sid, None).unwrap();
        let frame = resp
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(frame.len(), 1024);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .unwrap()
                .unwrap()
        );

        // Next chunk fits without evicting any unread byte.
        assert!(mgr.push_downlink_chunk(bp_sid, Bytes::from(vec![0xbb; 512])));
        sess.finish_downlink();
        let frame2 = resp
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(frame2.len(), 512);
        assert!(resp.body.frame().await.is_none());

        // Concurrent pushes across 8 sessions never overshoot max_total_ring_bytes (2048).
        let mut pushers = Vec::new();
        for i in 0..8usize {
            let sid = format!("concurrent-sess-{i:02}");
            mgr.create_session(&sid).unwrap();
            let m = Arc::clone(&mgr);
            pushers.push(tokio::spawn(async move {
                for _ in 0..16 {
                    m.push_downlink_chunk(&sid, Bytes::from(vec![i as u8; 512]));
                    assert!(m.metrics_snapshot().ring_bytes <= 2048);
                    tokio::task::yield_now().await;
                }
            }));
        }
        for p in pushers {
            p.await.unwrap();
        }
        assert!(mgr.metrics_snapshot().ring_bytes <= 2048);

        // Closing session wakes any parked wait_for_ring_space with false.
        let close_sid = "close-bp-sess0001";
        let (sess_close, _rx2) = mgr.create_session(close_sid).unwrap();
        mgr.push_downlink_chunk(close_sid, Bytes::from(vec![1u8; 1024]));
        let s_c = Arc::clone(&sess_close);
        let parked = tokio::spawn(async move { s_c.wait_for_ring_space(256).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(mgr.close_session(close_sid, ExpireReason::Idle));
        assert!(!parked.await.unwrap());
    }

    #[tokio::test]
    async fn attach_and_open_downlink_with_monitor_tracks_pulled_cursor_and_ring_space() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 1024,
            max_total_ring_bytes: 4096,
            session_idle_timeout_secs: 5,
            ..Default::default()
        }));

        let mon_sid = "monitor-sess-0001";
        let (sess, _rx) = mgr.create_session(mon_sid).unwrap();
        let monitor = crate::blocking_telemetry::TcpConnMonitor::new_detached(
            "192.0.2.10".parse().unwrap(),
            "127.0.0.1:443".to_owned(),
        );

        // Buffer 1024 bytes (full ring) and wait_for_ring_space blocks until consumer reads.
        assert!(sess.wait_for_ring_space(1024).await);
        assert!(mgr.push_downlink_chunk(mon_sid, Bytes::from(vec![0xab; 1024])));
        let s_wait = Arc::clone(&sess);
        let waiter = tokio::spawn(async move { s_wait.wait_for_ring_space(512).await });

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!waiter.is_finished());

        let mut resp = mgr
            .open_downlink_with_monitor(mon_sid, 0, Some(Arc::clone(&monitor)))
            .unwrap();
        assert_eq!(sess.pulled_cursor(), 0);
        let frame = resp
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(frame.len(), 1024);
        assert_eq!(sess.pulled_cursor(), 1024);
        assert_eq!(sess.refresh_client_cursor_from_monitor(), 1024);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .unwrap()
                .unwrap()
        );

        // Resume at offset 512 using attach_downlink_with_monitor sets cursors to 512+.
        drop(resp);
        let mut resp2 = sess
            .attach_downlink_with_monitor(512, Some(monitor))
            .unwrap();
        assert_eq!(sess.pulled_cursor(), 512);
        sess.finish_downlink();
        let frame2 = resp2
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(frame2.len(), 512);
        assert_eq!(sess.pulled_cursor(), 1024);
    }

    #[tokio::test]
    async fn bounded_slack_prevents_50mb_deadlock_and_1mb_relay_overshoot_410() {
        const RING: usize = 2 * 1024 * 1024;

        // (a) 50 MB cumulative wire_acked on a single connection keeps lag <= 1.25 MiB < 2 MiB (no deadlock).
        let fifty_mb = 50 * 1024 * 1024u64;
        let wire_acked_50mb = fifty_mb + 2 * 1024 * 1024;
        let floor_50mb = compute_safe_client_cursor_floor(RING, 0, fifty_mb, wire_acked_50mb, 0);
        let lag = fifty_mb.saturating_sub(floor_50mb);
        assert!(
            lag <= (1024 + 256) * 1024,
            "expected bounded constant lag <= 1.25 MiB at 50 MB, got {lag}"
        );
        assert!(
            lag < RING as u64,
            "lag {lag} must stay strictly below 2 MiB ring size"
        );

        // (b) < 1 MiB wire_acked relay SO_RCVBUF overshoot keeps client_cursor at attach_offset.
        let attach_offset = 10 * 1024 * 1024u64;
        let pulled = attach_offset + 900 * 1024;
        let overshoot_wire_acked = 900 * 1024u64;
        let floor_overshoot =
            compute_safe_client_cursor_floor(RING, attach_offset, pulled, overshoot_wire_acked, 0);
        assert_eq!(
            floor_overshoot, attach_offset,
            "< 1 MiB relay buffer overshoot must not advance client_cursor past attach_offset"
        );

        // (c) Authoritative start_offset > 0 on attach_downlink_with_monitor resets client_cursor.
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 4096,
            max_total_ring_bytes: 16384,
            ..Default::default()
        }));
        let reset_sid = "resume-reset-0001";
        let (sess, _rx) = mgr.create_session(reset_sid).unwrap();
        assert!(mgr.push_downlink_chunk(reset_sid, Bytes::from(vec![0x33; 2048])));
        let mut r1 = mgr.open_downlink_with_monitor(reset_sid, 0, None).unwrap();
        let _ = r1.body.frame().await.unwrap().unwrap();
        assert_eq!(sess.client_cursor(), 2048);
        drop(r1);

        // Client actually only received 1024 bytes before TCP drop and resumes at 1024.
        let _r2 = sess.attach_downlink_with_monitor(1024, None).unwrap();
        assert_eq!(sess.client_cursor(), 1024);
        // Re-attaching at start_offset == 0 also resets client_cursor to 0.
        let _r3 = sess.attach_downlink_with_monitor(0, None).unwrap();
        assert_eq!(sess.client_cursor(), 0);
    }

    #[tokio::test]
    async fn closed_session_push_does_not_leak_ring_bytes_and_packet_up_enforces_global_cap() {
        // HIGH-03: pushing into an already-closed session must not leak total_ring_bytes.
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            per_session_ring_bytes: 1024,
            max_total_ring_bytes: 2048,
            ..Default::default()
        }));
        let sid_a = "leak-check-sess-01";
        let (sess_a, _rx_a) = mgr.create_session(sid_a).unwrap();
        assert!(mgr.push_downlink_chunk(sid_a, Bytes::from(vec![0x55; 512])));
        assert_eq!(mgr.metrics_snapshot().ring_bytes, 512);

        // Simulate close_session racing between get_session and push_downlink_chunk_local.
        assert!(mgr.close_session(sid_a, ExpireReason::Idle));
        assert_eq!(mgr.metrics_snapshot().ring_bytes, 0);
        sess_a.push_downlink_chunk_local(Bytes::from(vec![0x66; 512]));
        drop(sess_a);
        assert_eq!(
            mgr.metrics_snapshot().ring_bytes,
            0,
            "ring_bytes must stay 0 after closed session push + drop"
        );

        // HIGH-04: pending packet-up reorder buffers are bounded globally by max_total_ring_bytes
        // and refunded cleanly on flush, close, and Drop.
        let sid_b = "packet-cap-sess-01";
        let sid_c = "packet-cap-sess-02";
        let sid_d = "packet-cap-sess-03";
        let (_sb, _rxb) = mgr.create_session(sid_b).unwrap();
        let (_sc, _rxc) = mgr.create_session(sid_c).unwrap();
        let (_sd, _rxd) = mgr.create_session(sid_d).unwrap();

        mgr.handle_packet_up(sid_b, 1, Bytes::from(vec![1u8; 1024]))
            .await
            .unwrap();
        mgr.handle_packet_up(sid_c, 1, Bytes::from(vec![2u8; 1024]))
            .await
            .unwrap();
        assert_eq!(mgr.total_pending_packet_bytes(), 2048);

        // Third session's out-of-order packet exceeds global cap (2048) -> rejected!
        let err = mgr
            .handle_packet_up(sid_d, 1, Bytes::from(vec![3u8; 64]))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            XhttpError::PacketReorderWindowExceeded { .. }
        ));
        assert_eq!(mgr.total_pending_packet_bytes(), 2048);

        // Closing sid_b refunds its 1024 pending bytes so sid_d can now enqueue.
        assert!(mgr.close_session(sid_b, ExpireReason::Idle));
        assert_eq!(mgr.total_pending_packet_bytes(), 1024);
        mgr.handle_packet_up(sid_d, 1, Bytes::from(vec![3u8; 64]))
            .await
            .unwrap();
        assert_eq!(mgr.total_pending_packet_bytes(), 1088);

        // Flushing sid_c refunds its 1024 bytes; closing sid_d refunds the remaining 64.
        mgr.handle_packet_up(sid_c, 0, Bytes::from_static(b"hdr"))
            .await
            .unwrap();
        assert_eq!(mgr.total_pending_packet_bytes(), 64);
        assert!(mgr.close_session(sid_d, ExpireReason::Idle));
        assert_eq!(mgr.total_pending_packet_bytes(), 0);
    }

    #[tokio::test]
    async fn build_upstream_session_path_and_ordered_packet_forwarding() {
        assert_eq!(
            build_upstream_session_path(
                "/rxh/",
                "550e8400-e29b-41d4-a716-446655440000",
                None,
                None
            ),
            "/rxh/550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(
            build_upstream_session_path(
                "/xhttp",
                "550e8400-e29b-41d4-a716-446655440000",
                Some(7),
                Some("x_padding=abc&ctrl=1")
            ),
            "/xhttp/550e8400-e29b-41d4-a716-446655440000/7?x_padding=abc"
        );

        let mgr = XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            ..Default::default()
        });
        let (sess, rx) = mgr.create_session("ordered-pkt-sess-01").unwrap();
        sess.stash_uplink_receiver(rx);
        assert_eq!(sess.choose_or_get_pinned_upstream(3, || 2), 2);
        assert_eq!(sess.choose_or_get_pinned_upstream(3, || 0), 2);

        let delivered = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
        // Out-of-order seq=1 buffers first without calling send_packet.
        let d1 = Arc::clone(&delivered);
        let out1 = sess
            .forward_packet_up_ordered(1, Bytes::from_static(b"world"), 65536, move |s, b| {
                let d1 = Arc::clone(&d1);
                async move {
                    d1.lock().unwrap().push((s, b.to_vec()));
                    Ok(())
                }
            })
            .await
            .unwrap();
        assert_eq!(out1.ack_bytes, 0);
        assert!(!out1.duplicate);
        assert!(delivered.lock().unwrap().is_empty());

        // seq=0 flushes both (0, "hello") and (1, "world") in sequence order!
        let d0 = Arc::clone(&delivered);
        let out0 = sess
            .forward_packet_up_ordered(0, Bytes::from_static(b"hello"), 65536, move |s, b| {
                let d0 = Arc::clone(&d0);
                async move {
                    d0.lock().unwrap().push((s, b.to_vec()));
                    Ok(())
                }
            })
            .await
            .unwrap();
        assert_eq!(out0.ack_bytes, 10);
        assert!(!out0.duplicate);

        // Duplicate seq=0 is suppressed without re-invoking send_packet.
        let d_dup = Arc::clone(&delivered);
        let out_dup = sess
            .forward_packet_up_ordered(0, Bytes::from_static(b"hello"), 65536, move |s, b| {
                let d_dup = Arc::clone(&d_dup);
                async move {
                    d_dup.lock().unwrap().push((s, b.to_vec()));
                    Ok(())
                }
            })
            .await
            .unwrap();
        assert!(out_dup.duplicate);
        assert_eq!(out_dup.ack_bytes, 10);
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(0, b"hello".to_vec()), (1, b"world".to_vec())]
        );
        assert!(sess.take_stashed_uplink_receiver().is_some());
    }

    #[tokio::test]
    async fn forward_packet_up_ordered_preserves_failed_mid_batch_packet_for_retry() {
        let mgr = XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            ..Default::default()
        });
        let (sess, _rx) = mgr.create_session("ordered-retry-sess1").unwrap();

        // Buffer seq=1 and seq=2 out of order.
        sess.forward_packet_up_ordered(1, Bytes::from_static(b"-one"), 65536, |_, _| async {
            Ok(())
        })
        .await
        .unwrap();
        sess.forward_packet_up_ordered(2, Bytes::from_static(b"-two"), 65536, |_, _| async {
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(mgr.total_pending_packet_bytes(), 8);

        // Send seq=0: seq=0 succeeds, seq=1 fails transiently -> neither seq=1 nor seq=2 may be lost!
        let delivered = Arc::new(Mutex::new(Vec::<(u64, Vec<u8>)>::new()));
        let fail_seq1_once = Arc::new(AtomicBool::new(true));
        let d_first = Arc::clone(&delivered);
        let f_first = Arc::clone(&fail_seq1_once);
        let err = sess
            .forward_packet_up_ordered(0, Bytes::from_static(b"zero"), 65536, move |s, b| {
                let d = Arc::clone(&d_first);
                let f = Arc::clone(&f_first);
                async move {
                    if s == 1 && f.swap(false, Ordering::AcqRel) {
                        return Err(XhttpError::UpstreamClosed);
                    }
                    d.lock().unwrap().push((s, b.to_vec()));
                    Ok(())
                }
            })
            .await
            .unwrap_err();
        assert_eq!(err, XhttpError::UpstreamClosed);
        assert_eq!(sess.upload_acked_bytes(), 4);
        assert_eq!(mgr.total_pending_packet_bytes(), 8);

        // Client retries seq=0 (the HTTP request that received 502): seq=0 is deduplicated while
        // stashed seq=1 and seq=2 flush cleanly in strict sequence order.
        let d_retry = Arc::clone(&delivered);
        let outcome = sess
            .forward_packet_up_ordered(0, Bytes::from_static(b"zero"), 65536, move |s, b| {
                let d = Arc::clone(&d_retry);
                async move {
                    d.lock().unwrap().push((s, b.to_vec()));
                    Ok(())
                }
            })
            .await
            .unwrap();
        assert!(outcome.duplicate);
        assert_eq!(outcome.ack_bytes, 12);
        assert_eq!(mgr.total_pending_packet_bytes(), 0);
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![
                (0, b"zero".to_vec()),
                (1, b"-one".to_vec()),
                (2, b"-two".to_vec())
            ]
        );
    }

    #[tokio::test]
    async fn attach_downlink_rejects_closed_session_and_unattached_push_does_not_block_reap() {
        let mgr = Arc::new(XhttpSessionManager::new(XhttpResumptionConfig {
            enabled: true,
            session_idle_timeout_secs: 5,
            ..Default::default()
        }));
        let sid = "abandoned-sess-001";
        let (sess, _rx) = mgr.create_session(sid).unwrap();
        let created = Instant::now();

        // Unattached background upstream pushes must NOT reset last_activity_ms (M-12).
        assert!(!sess.is_attached());
        assert!(mgr.push_downlink_chunk(sid, Bytes::from_static(b"bg-chunk-1")));
        assert_eq!(mgr.reap_expired_at(created + Duration::from_secs(6)), 1);
        assert!(mgr.get_session(sid).is_none());

        // Closed session reference must reject attach_downlink_with_monitor with 410 Gone (M-11).
        let err = match sess.attach_downlink_with_monitor(0, None) {
            Ok(_) => panic!("closed session must reject attach_downlink_with_monitor"),
            Err(e) => e,
        };
        assert_eq!(err.status_code(), StatusCode::GONE);
    }
}
