#[cfg(unix)]
use std::path::Path;
use std::{
    collections::VecDeque,
    future::poll_fn,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use http::{Request, Response, Uri};
use hyper::{
    body::{Frame, Incoming},
    client::conn::http2::{self, SendRequest},
};
use hyper_util::{
    client::legacy::connect::HttpConnector,
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    task::JoinHandle,
};
use tower_service::Service;

use crate::{
    http1_proxy_fast::UpstreamStream,
    server::{Body, BoxError, empty_body},
};

const INITIAL_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
const INITIAL_CONN_WINDOW: u32 = 32 * 1024 * 1024;
const DEFAULT_INBOUND_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
const DEFAULT_INBOUND_CONN_WINDOW: u32 = 16 * 1024 * 1024;
const DEFAULT_INBOUND_MAX_STREAMS: u32 = 512;
const MAX_H2C_CONNS: usize = 1024;
const MAX_IDLE_H2C_CONNS: usize = 256;
pub(crate) const DEFAULT_MAX_STREAMS_PER_CONN: usize = 1;
const INITIAL_MAX_STREAMS: usize = 100;
const DEFAULT_UNBOUNDED_MAX_STREAMS: usize = 256;
const FIRST_SETTINGS_WAIT: Duration = Duration::from_millis(10);
const POOL_WAIT_WARN_THRESHOLD: Duration = Duration::from_secs(5);
const IDLE_EVICT_MS: u64 = 90_000;

fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<tokio::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(tokio::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

const H2_FRAME_SETTINGS: u8 = 0x04;
const H2_FRAME_GOAWAY: u8 = 0x07;
const H2_SETTINGS_ACK: u8 = 0x01;
const H2_SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x0003;

#[derive(Clone, Copy, Debug)]
pub(crate) struct H2Config {
    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) keepalive_timeout: Duration,
    pub(crate) max_frame_size: u32,
    pub(crate) max_concurrent_streams: u32,
    pub(crate) initial_stream_window_size: u32,
    pub(crate) initial_connection_window_size: u32,
    pub(crate) stream_window_limit: u32,
    pub(crate) h2c_initial_stream_window_size: u32,
    pub(crate) h2c_initial_connection_window_size: u32,
    pub(crate) profile: crate::config::H2Profile,
    pub(crate) retry_stale_get: bool,
}

impl Default for H2Config {
    fn default() -> Self {
        Self {
            keepalive_interval: None,
            keepalive_timeout: Duration::from_secs(10),
            max_frame_size: 16_384,
            max_concurrent_streams: DEFAULT_INBOUND_MAX_STREAMS,
            initial_stream_window_size: DEFAULT_INBOUND_STREAM_WINDOW,
            initial_connection_window_size: DEFAULT_INBOUND_CONN_WINDOW,
            stream_window_limit: 4 * 1024 * 1024,
            h2c_initial_stream_window_size: INITIAL_STREAM_WINDOW,
            h2c_initial_connection_window_size: INITIAL_CONN_WINDOW,
            profile: crate::config::H2Profile::Default,
            retry_stale_get: true,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum H2cTarget<'a> {
    Tcp(&'a HttpConnector, &'a Uri),
    #[cfg(unix)]
    Unix(&'a Path, Duration),
}

impl H2cTarget<'_> {
    fn is_unix(&self) -> bool {
        match self {
            Self::Tcp(_, _) => false,
            #[cfg(unix)]
            Self::Unix(_, _) => true,
        }
    }

    async fn dial(&self) -> Result<UpstreamStream, BoxError> {
        match *self {
            Self::Tcp(connector, target) => {
                let socket = connector.clone().call(target.clone()).await?;
                Ok(UpstreamStream::Tcp(socket.into_inner()))
            }
            #[cfg(unix)]
            Self::Unix(path, connect_timeout) => {
                let stream =
                    tokio::time::timeout(connect_timeout, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream Unix socket connect timed out",
                            )
                        })??;
                Ok(UpstreamStream::Unix(stream))
            }
        }
    }
}

fn h2_builder(
    config: H2Config,
    is_unix: bool,
    is_exclusive: bool,
) -> http2::Builder<TokioExecutor> {
    let conn_window = if is_exclusive {
        // Exclusive 1-stream connections only ever run one active stream at a time;
        // bounding the connection window to 2x stream window (8 MiB default) keeps
        // full multi-GB/s throughput while preventing 512 MiB per-connection RSS spikes.
        config
            .h2c_initial_connection_window_size
            .min(config.h2c_initial_stream_window_size.saturating_mul(2))
    } else {
        config.h2c_initial_connection_window_size
    };
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .initial_stream_window_size(config.h2c_initial_stream_window_size)
        .initial_connection_window_size(conn_window)
        .max_frame_size(Some(config.max_frame_size));
    if is_exclusive {
        // Dedicated 1-stream-per-connection mode does not benefit from a 4 KiB per-connection
        // HPACK dynamic decoder table, large reset-stream maps, or a 1 MiB write buffer ceiling;
        // tightening these saves substantial RSS at 1,500+ concurrent tunnels while preserving
        // full multi-GB/s throughput (256 KiB = 16x default 16 KiB frame size).
        builder
            .header_table_size(0)
            .max_concurrent_reset_streams(1)
            .max_pending_accept_reset_streams(Some(1))
            .max_send_buf_size(256 * 1024);
    }
    if !is_unix && let Some(interval) = config.keepalive_interval {
        builder
            .keep_alive_interval(interval)
            .keep_alive_timeout(config.keepalive_timeout)
            .keep_alive_while_idle(true);
    }
    builder
}

struct ConnState {
    in_flight: AtomicUsize,
    max_streams: AtomicUsize,
    configured_max_streams: Option<usize>,
    goaway_received: AtomicBool,
    last_used_ms: AtomicU64,
    waiters: Arc<AtomicUsize>,
    slot_freed: Arc<Notify>,
    first_settings_seen: AtomicBool,
    first_settings_notify: Arc<Notify>,
}

impl ConnState {
    #[inline]
    fn effective_max_streams(&self, peer_limit: usize) -> usize {
        match self.configured_max_streams {
            Some(cap) => peer_limit.min(cap),
            None => peer_limit,
        }
    }
}

struct WaiterGuard<'a> {
    local: &'a AtomicUsize,
    _global: crate::metrics::ActiveGaugeGuard,
}

impl<'a> WaiterGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self {
            local: counter,
            _global: crate::metrics::global().track_pool_waiter(),
        }
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.local.fetch_sub(1, Ordering::SeqCst);
    }
}

fn is_timeout_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::TimedOut
        {
            return true;
        }
        cur = e.source();
    }
    err.to_string().to_ascii_lowercase().contains("timed out")
}

struct ExclusiveConn {
    tx: SendRequest<PermitBody>,
    closed: Arc<AtomicBool>,
}

impl ExclusiveConn {
    #[inline]
    fn is_usable(&self) -> bool {
        !self.tx.is_closed() && self.tx.is_ready() && !self.closed.load(Ordering::Acquire)
    }

    #[inline]
    fn check_ready(&mut self) -> bool {
        if !self.is_usable() {
            return false;
        }
        let mut cx = TaskContext::from_waker(futures_util::task::noop_waker_ref());
        matches!(self.tx.poll_ready(&mut cx), Poll::Ready(Ok(())))
            && !self.closed.load(Ordering::Acquire)
    }
}

struct ExclusiveIdle {
    idle: Mutex<VecDeque<(u64, ExclusiveConn)>>,
    sweeper: OnceLock<JoinHandle<()>>,
}

impl Default for ExclusiveIdle {
    fn default() -> Self {
        Self {
            idle: Mutex::new(VecDeque::new()),
            sweeper: OnceLock::new(),
        }
    }
}

impl Drop for ExclusiveIdle {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.get() {
            task.abort();
        }
    }
}

impl ExclusiveIdle {
    #[inline]
    fn take_ready(&self) -> Option<ExclusiveConn> {
        let mut evicted = Vec::new();
        let picked = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let now_ms = monotonic_ms();
            while idle.front().is_some_and(|(since_ms, conn)| {
                now_ms.saturating_sub(*since_ms) >= IDLE_EVICT_MS || !conn.is_usable()
            }) {
                if let Some((_, conn)) = idle.pop_front() {
                    evicted.push(conn);
                }
            }
            let mut found = None;
            while let Some((since_ms, mut conn)) = idle.pop_back() {
                if now_ms.saturating_sub(since_ms) < IDLE_EVICT_MS && conn.check_ready() {
                    found = Some(conn);
                    break;
                }
                evicted.push(conn);
            }
            found
        };
        drop(evicted);
        picked
    }

    fn put(self: &Arc<Self>, mut conn: ExclusiveConn) {
        if !conn.check_ready() {
            return;
        }
        let now_ms = monotonic_ms();
        let mut evicted = Vec::new();
        {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            while idle.front().is_some_and(|(since_ms, existing)| {
                now_ms.saturating_sub(*since_ms) >= IDLE_EVICT_MS || !existing.is_usable()
            }) {
                if let Some((_, existing)) = idle.pop_front() {
                    evicted.push(existing);
                }
            }
            if idle.len() >= MAX_IDLE_H2C_CONNS {
                let mut kept = VecDeque::with_capacity(idle.len());
                while let Some((since_ms, existing)) = idle.pop_front() {
                    if now_ms.saturating_sub(since_ms) < IDLE_EVICT_MS && existing.is_usable() {
                        kept.push_back((since_ms, existing));
                    } else {
                        evicted.push(existing);
                    }
                }
                *idle = kept;
                if idle.len() >= MAX_IDLE_H2C_CONNS
                    && let Some((_, existing)) = idle.pop_front()
                {
                    evicted.push(existing);
                }
            }
            idle.push_back((now_ms, conn));
        }
        drop(evicted);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            self.sweeper.get_or_init(|| {
                let pool = Arc::downgrade(self);
                handle.spawn(async move {
                    loop {
                        let Some(pool) = pool.upgrade() else { break };
                        let mut evicted = Vec::new();
                        let sleep_ms = {
                            let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                            let now_ms = monotonic_ms();
                            let mut kept = VecDeque::with_capacity(idle.len());
                            while let Some((since_ms, existing)) = idle.pop_front() {
                                if now_ms.saturating_sub(since_ms) < IDLE_EVICT_MS
                                    && existing.is_usable()
                                {
                                    kept.push_back((since_ms, existing));
                                } else {
                                    evicted.push(existing);
                                }
                            }
                            *idle = kept;
                            idle.front().map_or(IDLE_EVICT_MS, |(since_ms, _)| {
                                IDLE_EVICT_MS
                                    .saturating_sub(now_ms.saturating_sub(*since_ms))
                                    .max(1)
                            })
                        };
                        drop(evicted);
                        drop(pool);
                        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    }
                })
            });
        }
    }
}

enum PermitInner {
    Multiplexed {
        state: Arc<ConnState>,
    },
    Exclusive {
        idle: Weak<ExclusiveIdle>,
        conn: Option<ExclusiveConn>,
        discard: Arc<AtomicBool>,
        body_finished: Arc<AtomicBool>,
    },
}

/// RAII stream-slot permit for a single HTTP/2 stream on a pooled h2c connection.
///
/// Held as an `Arc<H2StreamPermit>` by the inbound response body (`UpstreamBody` in `server.rs`),
/// and in `Multiplexed` mode also by the outbound request body (`PermitBody`), so stream lifetime
/// is tracked accurately across bidirectional uploads and streaming responses.
///
/// In `Exclusive` mode (`max_streams_per_conn == 1`), dropping the permit returns a healthy
/// connection whose request AND response streams both completed cleanly to EOF back to the warm
/// idle cache (or discards and tears down the connection immediately if `mark_discard()` was
/// called or the upstream replied early while request body bytes remained unconsumed/unflushed).
pub(crate) struct H2StreamPermit {
    inner: PermitInner,
    _active_stream: crate::metrics::ActiveGaugeGuard,
}

impl H2StreamPermit {
    pub(crate) fn mark_discard(&self) {
        if let PermitInner::Exclusive { discard, .. } = &self.inner {
            discard.store(true, Ordering::Release);
        }
    }
}

impl Drop for H2StreamPermit {
    fn drop(&mut self) {
        match &mut self.inner {
            PermitInner::Multiplexed { state } => {
                state.last_used_ms.store(monotonic_ms(), Ordering::Relaxed);
                let prev = state.in_flight.fetch_sub(1, Ordering::SeqCst);
                if prev >= state.max_streams.load(Ordering::Acquire)
                    || state.waiters.load(Ordering::SeqCst) > 0
                {
                    state.slot_freed.notify_waiters();
                }
            }
            PermitInner::Exclusive {
                idle,
                conn,
                discard,
                body_finished,
            } => {
                if discard.load(Ordering::Acquire) || !body_finished.load(Ordering::Acquire) {
                    let _ = conn.take();
                    return;
                }
                if let Some(mut conn) = conn.take()
                    && conn.check_ready()
                    && let Some(pool) = idle.upgrade()
                {
                    pool.put(conn);
                }
            }
        }
    }
}

enum PermitBodyRef {
    Multiplexed(Arc<H2StreamPermit>),
    Exclusive {
        discard: Arc<AtomicBool>,
        body_finished: Arc<AtomicBool>,
    },
}

const H2_PERMIT_MAX_CHUNK_BYTES: usize = 16_000;

struct PermitBody {
    inner: Option<Body>,
    pending_chunk: Option<bytes::Bytes>,
    pending_trailers: Option<Frame<bytes::Bytes>>,
    permit_ref: PermitBodyRef,
    emitted_bytes: usize,
    inner_eof: bool,
    finished: bool,
}

impl PermitBody {
    fn into_inner(mut self) -> Body {
        self.finished = true;
        let _ = self.pending_chunk.take();
        let _ = self.pending_trailers.take();
        self.inner.take().unwrap_or_else(empty_body)
    }

    #[inline]
    fn mark_discard(&self) {
        match &self.permit_ref {
            PermitBodyRef::Multiplexed(permit) => permit.mark_discard(),
            PermitBodyRef::Exclusive { discard, .. } => {
                discard.store(true, Ordering::Release);
            }
        }
    }

    #[inline]
    fn mark_body_finished(&self) {
        if let PermitBodyRef::Exclusive { body_finished, .. } = &self.permit_ref {
            body_finished.store(true, Ordering::Release);
        }
    }
}

impl Drop for PermitBody {
    fn drop(&mut self) {
        if !self.finished {
            self.mark_discard();
        }
    }
}

impl hyper::body::Body for PermitBody {
    type Data = bytes::Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        loop {
            if let Some(mut rem) = this.pending_chunk.take() {
                let terminal_known = this.inner_eof || this.pending_trailers.is_some();
                if rem.len() > H2_PERMIT_MAX_CHUNK_BYTES {
                    if !terminal_known && rem.len() == H2_PERMIT_MAX_CHUNK_BYTES + 1 {
                        let head = rem.split_to(H2_PERMIT_MAX_CHUNK_BYTES);
                        this.pending_chunk = Some(rem);
                        return Poll::Ready(Some(Ok(Frame::data(head))));
                    }
                    let head = rem.split_to(H2_PERMIT_MAX_CHUNK_BYTES);
                    this.pending_chunk = Some(rem);
                    return Poll::Ready(Some(Ok(Frame::data(head))));
                }
                if this.emitted_bytes > H2_PERMIT_MAX_CHUNK_BYTES && rem.len() > 1 {
                    let head = rem.split_to(rem.len() - 1);
                    this.pending_chunk = Some(rem);
                    return Poll::Ready(Some(Ok(Frame::data(head))));
                }
                if terminal_known || this.emitted_bytes <= H2_PERMIT_MAX_CHUNK_BYTES {
                    return Poll::Ready(Some(Ok(Frame::data(rem))));
                }
                // `rem.len() == 1`, `emitted_bytes > 16_000`, and `!terminal_known`:
                // Peek `inner.poll_frame(cx)` before releasing the 1 held-back byte so
                // `StreamBody` / HTTP/1.1 `chunked` / H2-with-trailers bodies in `65_536..=80_000`
                // bytes force `PipeToSendStream` through `poll_capacity` before reaching `None`
                // or `trailers`, while flushing immediately if `inner` returns `Poll::Pending`
                // so live duplex streams never stall.
                let Some(inner) = this.inner.as_mut() else {
                    this.inner_eof = true;
                    return Poll::Ready(Some(Ok(Frame::data(rem))));
                };
                match Pin::new(&mut *inner).poll_frame(cx) {
                    Poll::Pending => {
                        return Poll::Ready(Some(Ok(Frame::data(rem))));
                    }
                    Poll::Ready(None) => {
                        this.inner_eof = true;
                        return Poll::Ready(Some(Ok(Frame::data(rem))));
                    }
                    Poll::Ready(Some(Err(err))) => {
                        this.finished = true;
                        this.mark_discard();
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Some(Ok(next_frame))) => {
                        if next_frame.is_trailers() {
                            this.pending_trailers = Some(next_frame);
                            return Poll::Ready(Some(Ok(Frame::data(rem))));
                        }
                        if next_frame.is_data() {
                            let next_data = next_frame.into_data().unwrap_or_default();
                            if hyper::body::Body::is_end_stream(&*inner) {
                                this.inner_eof = true;
                            }
                            if next_data.is_empty() {
                                this.pending_chunk = Some(rem);
                                continue;
                            }
                            this.emitted_bytes = this.emitted_bytes.saturating_add(next_data.len());
                            this.pending_chunk = Some(next_data);
                            return Poll::Ready(Some(Ok(Frame::data(rem))));
                        }
                        this.pending_chunk = Some(rem);
                        continue;
                    }
                }
            }

            if let Some(trailers) = this.pending_trailers.take() {
                this.finished = true;
                this.mark_body_finished();
                return Poll::Ready(Some(Ok(trailers)));
            }
            if this.inner_eof {
                this.finished = true;
                this.mark_body_finished();
                return Poll::Ready(None);
            }
            let Some(inner) = this.inner.as_mut() else {
                this.finished = true;
                this.mark_body_finished();
                return Poll::Ready(None);
            };
            match Pin::new(&mut *inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if frame.is_data() {
                        let data = frame.into_data().unwrap_or_default();
                        this.emitted_bytes = this.emitted_bytes.saturating_add(data.len());
                        if hyper::body::Body::is_end_stream(&*inner) {
                            this.inner_eof = true;
                        }
                        if data.is_empty() {
                            if this.inner_eof {
                                this.finished = true;
                                this.mark_body_finished();
                                return Poll::Ready(None);
                            }
                            continue;
                        }
                        this.pending_chunk = Some(data);
                        continue;
                    }
                    if frame.is_trailers() {
                        this.finished = true;
                        this.mark_body_finished();
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    this.mark_discard();
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    this.mark_body_finished();
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = self
            .inner
            .as_ref()
            .map_or_else(hyper::body::SizeHint::default, hyper::body::Body::size_hint);
        if let Some(extra) = self.pending_chunk.as_ref().map(|b| b.len() as u64) {
            hint.set_lower(hint.lower().saturating_add(extra));
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(extra));
            }
        }
        hint
    }
}

enum SnoopPhase {
    Header {
        buf: [u8; 9],
        filled: usize,
    },
    SkipPayload {
        remaining: usize,
    },
    SettingsPayload {
        remaining: usize,
        entry_buf: [u8; 6],
        entry_filled: usize,
        saw_max_streams: bool,
    },
}

/// Zero-copy passive HTTP/2 frame snooper for the server -> client byte stream.
///
/// Inspects only stream-0 `SETTINGS` (`SETTINGS_MAX_CONCURRENT_STREAMS`) and `GOAWAY`
/// frames directly in `poll_read` without buffering or copying payloads, fast-skipping
/// all other frames (`DATA`, `HEADERS`, `WINDOW_UPDATE`, etc.) in O(1).
struct H2FrameSnooper<S> {
    inner: S,
    state: Arc<ConnState>,
    last_peer_max_streams: Arc<AtomicUsize>,
    phase: SnoopPhase,
}

impl<S> H2FrameSnooper<S> {
    fn new(inner: S, state: Arc<ConnState>, last_peer_max_streams: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            state,
            last_peer_max_streams,
            phase: SnoopPhase::Header {
                buf: [0; 9],
                filled: 0,
            },
        }
    }

    fn finish_settings(&self, saw_max_streams: bool) {
        let was_first = !self.state.first_settings_seen.swap(true, Ordering::AcqRel);
        if was_first && !saw_max_streams {
            let effective = self
                .state
                .effective_max_streams(DEFAULT_UNBOUNDED_MAX_STREAMS);
            let prev = self.state.max_streams.swap(effective, Ordering::AcqRel);
            self.last_peer_max_streams
                .store(DEFAULT_UNBOUNDED_MAX_STREAMS, Ordering::Release);
            if effective > prev {
                self.state.slot_freed.notify_waiters();
            }
        }
        if was_first {
            self.state.first_settings_notify.notify_waiters();
        }
    }

    #[inline]
    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.phase {
                SnoopPhase::SkipPayload { remaining } => {
                    if bytes.len() < *remaining {
                        *remaining -= bytes.len();
                        return;
                    }
                    bytes = &bytes[*remaining..];
                    self.phase = SnoopPhase::Header {
                        buf: [0; 9],
                        filled: 0,
                    };
                }
                SnoopPhase::Header { buf, filled } => {
                    let take = (9 - *filled).min(bytes.len());
                    buf[*filled..*filled + take].copy_from_slice(&bytes[..take]);
                    *filled += take;
                    bytes = &bytes[take..];
                    if *filled < 9 {
                        return;
                    }
                    let payload_len =
                        ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
                    let frame_type = buf[3];
                    let flags = buf[4];
                    let stream_id = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);

                    if frame_type == H2_FRAME_GOAWAY && stream_id == 0 {
                        self.state.goaway_received.store(true, Ordering::Release);
                        self.state.first_settings_notify.notify_waiters();
                        self.state.slot_freed.notify_waiters();
                        self.phase = if payload_len == 0 {
                            SnoopPhase::Header {
                                buf: [0; 9],
                                filled: 0,
                            }
                        } else {
                            SnoopPhase::SkipPayload {
                                remaining: payload_len,
                            }
                        };
                    } else if frame_type == H2_FRAME_SETTINGS
                        && stream_id == 0
                        && (flags & H2_SETTINGS_ACK) == 0
                    {
                        if payload_len == 0 {
                            self.phase = SnoopPhase::Header {
                                buf: [0; 9],
                                filled: 0,
                            };
                            self.finish_settings(false);
                        } else if payload_len.is_multiple_of(6) {
                            self.phase = SnoopPhase::SettingsPayload {
                                remaining: payload_len,
                                entry_buf: [0; 6],
                                entry_filled: 0,
                                saw_max_streams: false,
                            };
                        } else {
                            self.phase = SnoopPhase::SkipPayload {
                                remaining: payload_len,
                            };
                        }
                    } else if payload_len == 0 {
                        self.phase = SnoopPhase::Header {
                            buf: [0; 9],
                            filled: 0,
                        };
                    } else {
                        self.phase = SnoopPhase::SkipPayload {
                            remaining: payload_len,
                        };
                    }
                }
                SnoopPhase::SettingsPayload {
                    remaining,
                    entry_buf,
                    entry_filled,
                    saw_max_streams,
                } => {
                    while *remaining > 0 && !bytes.is_empty() {
                        let take = (6 - *entry_filled).min(*remaining).min(bytes.len());
                        entry_buf[*entry_filled..*entry_filled + take]
                            .copy_from_slice(&bytes[..take]);
                        *entry_filled += take;
                        *remaining -= take;
                        bytes = &bytes[take..];
                        if *entry_filled == 6 {
                            *entry_filled = 0;
                            let id = u16::from_be_bytes([entry_buf[0], entry_buf[1]]);
                            let val = u32::from_be_bytes([
                                entry_buf[2],
                                entry_buf[3],
                                entry_buf[4],
                                entry_buf[5],
                            ]);
                            if id == H2_SETTING_MAX_CONCURRENT_STREAMS {
                                *saw_max_streams = true;
                                let peer_max = val as usize;
                                let new_max = self.state.effective_max_streams(peer_max);
                                let prev = self.state.max_streams.swap(new_max, Ordering::AcqRel);
                                if peer_max > 0 {
                                    self.last_peer_max_streams
                                        .store(peer_max, Ordering::Release);
                                }
                                if new_max > prev {
                                    self.state.slot_freed.notify_waiters();
                                }
                            }
                        }
                    }
                    if *remaining == 0 {
                        let saw = *saw_max_streams;
                        self.phase = SnoopPhase::Header {
                            buf: [0; 9],
                            filled: 0,
                        };
                        self.finish_settings(saw);
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for H2FrameSnooper<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = buf.filled();
            if filled.len() > before {
                self.feed(&filled[before..]);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2FrameSnooper<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

fn try_acquire_slot(state: &Arc<ConnState>) -> Option<Arc<H2StreamPermit>> {
    let mut cur = state.in_flight.load(Ordering::SeqCst);
    loop {
        if state.goaway_received.load(Ordering::Acquire) {
            return None;
        }
        let limit = state.max_streams.load(Ordering::Acquire);
        if cur >= limit {
            return None;
        }
        match state.in_flight.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                if state.goaway_received.load(Ordering::Acquire) {
                    state.in_flight.fetch_sub(1, Ordering::AcqRel);
                    state.slot_freed.notify_waiters();
                    return None;
                }
                state.last_used_ms.store(monotonic_ms(), Ordering::Relaxed);
                return Some(Arc::new(H2StreamPermit {
                    inner: PermitInner::Multiplexed {
                        state: state.clone(),
                    },
                    _active_stream: crate::metrics::global().track_pool_stream(),
                }));
            }
            Err(actual) => cur = actual,
        }
    }
}

struct Active {
    generation: u64,
    tx: SendRequest<PermitBody>,
    state: Arc<ConnState>,
}

impl Active {
    #[inline]
    fn is_usable(&self) -> bool {
        !self.tx.is_closed() && !self.state.goaway_received.load(Ordering::Acquire)
    }
}

struct MultiplexedPool {
    active: Mutex<Vec<Active>>,
    next_generation: AtomicU64,
    last_peer_max_streams: Arc<AtomicUsize>,
    configured_max_streams: Option<usize>,
    waiters: Arc<AtomicUsize>,
    slot_freed: Arc<Notify>,
    dial: tokio::sync::Mutex<()>,
    sweeper: OnceLock<JoinHandle<()>>,
}

impl Drop for MultiplexedPool {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.get() {
            task.abort();
        }
    }
}

impl MultiplexedPool {
    fn new(configured_max_streams: Option<usize>) -> Self {
        Self {
            active: Mutex::new(Vec::new()),
            next_generation: AtomicU64::new(0),
            last_peer_max_streams: Arc::new(AtomicUsize::new(0)),
            configured_max_streams,
            waiters: Arc::new(AtomicUsize::new(0)),
            slot_freed: Arc::new(Notify::new()),
            dial: tokio::sync::Mutex::new(()),
            sweeper: OnceLock::new(),
        }
    }

    fn ensure_sweeper(self: &Arc<Self>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            self.sweeper.get_or_init(|| {
                let pool = Arc::downgrade(self);
                handle.spawn(async move {
                    loop {
                        let Some(pool) = pool.upgrade() else { break };
                        let mut evicted = Vec::new();
                        let sleep_ms = {
                            let mut guard = pool.active.lock().unwrap_or_else(|e| e.into_inner());
                            let now_ms = monotonic_ms();
                            prune_active(&mut guard, now_ms, &mut evicted);
                            if guard.len() > 1 {
                                guard
                                    .iter()
                                    .filter(|a| a.state.in_flight.load(Ordering::Acquire) == 0)
                                    .map(|a| {
                                        IDLE_EVICT_MS
                                            .saturating_sub(now_ms.saturating_sub(
                                                a.state.last_used_ms.load(Ordering::Relaxed),
                                            ))
                                            .max(1)
                                    })
                                    .min()
                                    .unwrap_or(IDLE_EVICT_MS)
                            } else {
                                IDLE_EVICT_MS
                            }
                        };
                        drop(evicted);
                        drop(pool);
                        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    }
                })
            });
        }
    }
}

enum PoolInner {
    Exclusive { idle: Arc<ExclusiveIdle> },
    Multiplexed(Arc<MultiplexedPool>),
}

/// Per-upstream HTTP/2 cleartext (h2c) connection pool.
///
/// Supports two modes configured via `max_streams_per_conn`:
/// - `1` (`Exclusive`, default): nginx-style isolated 1-active-stream-per-connection
///   keepalive reuse (unbounded active concurrency, up to `MAX_IDLE_H2C_CONNS` warm idle
///   connections with 90s TTL, parallel dials), eliminating HTTP/2 connection-level
///   flow-control head-of-line blocking in both download and upload directions.
/// - `0` (`auto`) or `>= 2` (`Multiplexed`): shares pooled connections across concurrent
///   streams up to `min(configured_cap, peer SETTINGS_MAX_CONCURRENT_STREAMS)` with passive
///   zero-copy `SETTINGS`/`GOAWAY` snooping and automatic scale-out up to `MAX_H2C_CONNS`.
pub(crate) struct Pool {
    inner: PoolInner,
}

impl Drop for Pool {
    fn drop(&mut self) {
        match &self.inner {
            PoolInner::Exclusive { idle, .. } => {
                if let Some(task) = idle.sweeper.get() {
                    task.abort();
                }
            }
            PoolInner::Multiplexed(pool) => {
                if let Some(task) = pool.sweeper.get() {
                    task.abort();
                }
            }
        }
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::with_max_streams_per_conn(DEFAULT_MAX_STREAMS_PER_CONN)
    }
}

impl Pool {
    pub(crate) fn with_max_streams_per_conn(max_streams_per_conn: usize) -> Self {
        match max_streams_per_conn {
            1 => Self {
                inner: PoolInner::Exclusive {
                    idle: Arc::new(ExclusiveIdle::default()),
                },
            },
            0 => Self {
                inner: PoolInner::Multiplexed(Arc::new(MultiplexedPool::new(None))),
            },
            cap => Self {
                inner: PoolInner::Multiplexed(Arc::new(MultiplexedPool::new(Some(cap)))),
            },
        }
    }

    #[cfg(test)]
    fn active_in_flight(&self) -> Vec<(u64, usize, usize)> {
        match &self.inner {
            PoolInner::Multiplexed(pool) => pool.active_in_flight(),
            PoolInner::Exclusive { .. } => Vec::new(),
        }
    }

    #[cfg(test)]
    fn exclusive_idle_len(&self) -> usize {
        match &self.inner {
            PoolInner::Exclusive { idle, .. } => {
                idle.idle.lock().unwrap_or_else(|e| e.into_inner()).len()
            }
            PoolInner::Multiplexed(_) => 0,
        }
    }

    async fn dial_exclusive(
        target: H2cTarget<'_>,
        h2_config: H2Config,
    ) -> Result<ExclusiveConn, BoxError> {
        let is_unix = target.is_unix();
        crate::metrics::global()
            .total_pool_dials
            .fetch_add(1, Ordering::Relaxed);
        let stream = match target.dial().await {
            Ok(stream) => stream,
            Err(error) => {
                crate::metrics::global()
                    .record_pool_acquire_error(is_timeout_error(error.as_ref()));
                return Err(error);
            }
        };
        let (mut tx, conn) = match h2_builder(h2_config, is_unix, true)
            .handshake(TokioIo::new(stream))
            .await
        {
            Ok(pair) => pair,
            Err(error) => {
                crate::metrics::global().record_pool_acquire_error(is_timeout_error(&error));
                return Err(error.into());
            }
        };
        let closed = Arc::new(AtomicBool::new(false));
        let conn_closed = closed.clone();
        let conn_gauge = crate::metrics::global().track_pool_conn();
        tokio::spawn(async move {
            let _conn_gauge = conn_gauge;
            if let Err(error) = conn.await {
                tracing::debug!(%error, "h2c exclusive upstream connection closed");
            }
            conn_closed.store(true, Ordering::Release);
        });
        if let Err(error) = tx.ready().await {
            crate::metrics::global().record_pool_acquire_error(is_timeout_error(&error));
            return Err(error.into());
        }
        Ok(ExclusiveConn { tx, closed })
    }

    pub(crate) async fn request(
        &self,
        target: H2cTarget<'_>,
        request: Request<Body>,
        h2_config: H2Config,
    ) -> Result<(Response<Incoming>, Arc<H2StreamPermit>), BoxError> {
        self.request_recoverable(target, request, h2_config)
            .await
            .map_err(|(err, _)| err)
    }

    #[allow(clippy::result_large_err)]
    pub(crate) async fn request_recoverable(
        &self,
        target: H2cTarget<'_>,
        mut request: Request<Body>,
        h2_config: H2Config,
    ) -> Result<(Response<Incoming>, Arc<H2StreamPermit>), (BoxError, Option<Body>)> {
        match &self.inner {
            PoolInner::Multiplexed(pool) => {
                Box::pin(pool.request_recoverable(target, request, h2_config)).await
            }
            PoolInner::Exclusive { idle } => {
                let mut replay_snapshot = clone_replayable_request(&request);
                for attempt in 0..4 {
                    let (conn, reused) = if attempt == 0 {
                        match idle.take_ready() {
                            Some(conn) => (conn, true),
                            None => match Self::dial_exclusive(target, h2_config).await {
                                Ok(c) => (c, false),
                                Err(err) => return Err((err, Some(request.into_body()))),
                            },
                        }
                    } else {
                        match Self::dial_exclusive(target, h2_config).await {
                            Ok(c) => (c, false),
                            Err(err) => return Err((err, Some(request.into_body()))),
                        }
                    };
                    struct DiscardOnDrop<'a> {
                        permit: &'a H2StreamPermit,
                        armed: bool,
                    }
                    impl Drop for DiscardOnDrop<'_> {
                        fn drop(&mut self) {
                            if self.armed {
                                self.permit.mark_discard();
                            }
                        }
                    }

                    let mut tx = conn.tx.clone();
                    let permit = Arc::new(H2StreamPermit {
                        inner: PermitInner::Exclusive {
                            idle: Arc::downgrade(idle),
                            conn: Some(conn),
                            discard: Arc::new(AtomicBool::new(false)),
                            body_finished: Arc::new(AtomicBool::new(false)),
                        },
                        _active_stream: crate::metrics::global().track_pool_stream(),
                    });
                    let mut discard_guard = DiscardOnDrop {
                        permit: &permit,
                        armed: true,
                    };
                    let wrapped = wrap_request(request, &permit);
                    match tx.try_send_request(wrapped).await {
                        Ok(response) => {
                            discard_guard.armed = false;
                            drop(discard_guard);
                            if reused {
                                crate::metrics::global()
                                    .total_pool_hits
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            return Ok((response, permit));
                        }
                        Err(mut error) => {
                            drop(discard_guard);
                            match error.take_message() {
                                Some(unsent) if attempt < 3 => {
                                    request = unwrap_request(unsent);
                                    drop(permit);
                                }
                                Some(unsent) => {
                                    let body = unwrap_request(unsent).into_body();
                                    drop(permit);
                                    return Err((error.into_error().into(), Some(body)));
                                }
                                None => {
                                    drop(permit);
                                    let err = error.into_error();
                                    let refused = is_refused_stream(&err);
                                    if attempt < 3
                                        && let Some((parts, opt_bytes)) = replay_snapshot.clone()
                                        && (refused
                                            || (reused
                                                && opt_bytes.is_none()
                                                && h2_config.retry_stale_get
                                                && is_idempotent_method(&parts.method)
                                                && is_stale_reuse_error(&err)))
                                    {
                                        request = Request::from_parts(
                                            parts,
                                            reconstruct_replay_body(opt_bytes),
                                        );
                                        continue;
                                    }
                                    let recovered_body = refused
                                        .then(|| {
                                            replay_snapshot
                                                .take()
                                                .map(|(_, b)| reconstruct_replay_body(b))
                                        })
                                        .flatten();
                                    return Err((err.into(), recovered_body));
                                }
                            }
                        }
                    }
                }
                unreachable!("h2c exclusive request retry loop always returns by attempt 3")
            }
        }
    }
}

fn is_remote_graceful_goaway_debug(debug: &str) -> bool {
    debug.contains("GoAway(")
        && debug.contains("Remote")
        && (debug.contains("NO_ERROR") || debug.contains("REFUSED_STREAM"))
}

fn is_refused_stream(err: &hyper::Error) -> bool {
    let debug = format!("{err:?}");
    (debug.contains("REFUSED_STREAM") && !debug.contains("Local"))
        || is_remote_graceful_goaway_debug(&debug)
}

fn is_idempotent_method(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
    )
}

fn is_stale_reuse_error(err: &hyper::Error) -> bool {
    if err.is_closed() || err.is_canceled() || err.is_incomplete_message() || is_refused_stream(err)
    {
        return true;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            )
        {
            return true;
        }
        cur = e.source();
    }
    let debug = format!("{err:?}");
    debug.contains("BrokenPipe")
        || debug.contains("broken pipe")
        || debug.contains("ConnectionReset")
        || debug.contains("connection reset")
        || debug.contains("ConnectionAborted")
        || debug.contains("UnexpectedEof")
        || debug.contains("NotConnected")
        || debug.contains("Io(")
}

fn clone_replayable_request(
    request: &Request<Body>,
) -> Option<(http::request::Parts, Option<bytes::Bytes>)> {
    let body_bytes = match request.body() {
        Body::Empty => None,
        Body::Full(opt) => opt.clone().filter(|b| !b.is_empty()),
        other if hyper::body::Body::is_end_stream(other) => None,
        _ => return None,
    };
    let mut parts = Request::new(()).into_parts().0;
    parts.method = request.method().clone();
    parts.uri = request.uri().clone();
    parts.version = request.version();
    parts.headers = request.headers().clone();
    Some((parts, body_bytes))
}

fn reconstruct_replay_body(opt_bytes: Option<bytes::Bytes>) -> Body {
    match opt_bytes {
        Some(bytes) => Body::Full(Some(bytes)),
        None => empty_body(),
    }
}

fn wrap_request(request: Request<Body>, permit: &Arc<H2StreamPermit>) -> Request<PermitBody> {
    let (parts, body) = request.into_parts();
    let initial_empty = hyper::body::Body::is_end_stream(&body);
    let permit_ref = match &permit.inner {
        PermitInner::Exclusive {
            discard,
            body_finished,
            ..
        } => {
            body_finished.store(initial_empty, Ordering::Release);
            PermitBodyRef::Exclusive {
                discard: discard.clone(),
                body_finished: body_finished.clone(),
            }
        }
        PermitInner::Multiplexed { .. } => PermitBodyRef::Multiplexed(permit.clone()),
    };
    Request::from_parts(
        parts,
        PermitBody {
            inner: Some(body),
            pending_chunk: None,
            pending_trailers: None,
            permit_ref,
            emitted_bytes: 0,
            inner_eof: initial_empty,
            finished: initial_empty,
        },
    )
}

fn unwrap_request(request: Request<PermitBody>) -> Request<Body> {
    let (parts, body) = request.into_parts();
    Request::from_parts(parts, body.into_inner())
}

type AcquiredConn = (
    u64,
    SendRequest<PermitBody>,
    Arc<ConnState>,
    Arc<H2StreamPermit>,
);

enum AcquireResult {
    Ready(AcquiredConn),
    Pending(SendRequest<PermitBody>),
    None,
}

fn prune_active(guard: &mut Vec<Active>, now_ms: u64, evicted: &mut Vec<Active>) {
    // First remove unusable (closed / GOAWAY) entries.
    let mut i = 0;
    while i < guard.len() {
        if !guard[i].is_usable() {
            evicted.push(guard.swap_remove(i));
        } else {
            i += 1;
        }
    }
    // Evict excess idle connections (keeping at least 1 warm connection).
    if guard.len() > 1 {
        let mut idx = guard.len();
        while idx > 0 && guard.len() > 1 {
            idx -= 1;
            let active = &guard[idx];
            if active.state.in_flight.load(Ordering::Acquire) == 0
                && now_ms.saturating_sub(active.state.last_used_ms.load(Ordering::Relaxed))
                    >= IDLE_EVICT_MS
            {
                evicted.push(guard.remove(idx));
            }
        }
    }
}

impl MultiplexedPool {
    fn live_count(&self) -> usize {
        let mut evicted = Vec::new();
        let len = {
            let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            prune_active(&mut guard, monotonic_ms(), &mut evicted);
            guard.len()
        };
        drop(evicted);
        len
    }

    fn all_unskipped_live_zero_limit(&self, skip_generations: &[u64]) -> bool {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0usize;
        for active in guard.iter() {
            if active.is_usable() && !skip_generations.contains(&active.generation) {
                count += 1;
                if active.state.max_streams.load(Ordering::Acquire) > 0 {
                    return false;
                }
            }
        }
        count > 0
    }

    fn has_unskipped_live(&self, skip_generations: &[u64]) -> bool {
        let mut evicted = Vec::new();
        let found = {
            let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            prune_active(&mut guard, monotonic_ms(), &mut evicted);
            guard
                .iter()
                .any(|active| !skip_generations.contains(&active.generation))
        };
        drop(evicted);
        found
    }

    fn evict(&self, generation: u64) {
        let mut evicted = Vec::new();
        {
            let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            let mut i = 0;
            while i < guard.len() {
                if guard[i].generation == generation || !guard[i].is_usable() {
                    evicted.push(guard.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        drop(evicted);
    }

    #[cfg(test)]
    fn active_in_flight(&self) -> Vec<(u64, usize, usize)> {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .map(|active| {
                (
                    active.generation,
                    active.state.in_flight.load(Ordering::Acquire),
                    active.state.max_streams.load(Ordering::Acquire),
                )
            })
            .collect()
    }

    /// Probes active h2c connections non-blockingly and returns the first handle that
    /// immediately has both a free stream-limit permit and `Poll::Ready(Ok(()))`, evicting
    /// closed/GOAWAY/stale-idle connections along the way and skipping saturated ones with
    /// zero heap allocations on the fast path.
    async fn try_acquire_ready(&self, skip_generations: &[u64]) -> AcquireResult {
        let mut local_skip: Option<Vec<u64>> = None;
        let mut first_pending: Option<SendRequest<PermitBody>> = None;
        loop {
            let candidate = {
                let mut evicted = Vec::new();
                let picked = {
                    let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
                    prune_active(&mut guard, monotonic_ms(), &mut evicted);
                    guard.iter().find_map(|active| {
                        if skip_generations.contains(&active.generation)
                            || local_skip
                                .as_ref()
                                .is_some_and(|s| s.contains(&active.generation))
                        {
                            return None;
                        }
                        let permit = try_acquire_slot(&active.state)?;
                        Some((
                            active.generation,
                            active.tx.clone(),
                            active.state.clone(),
                            permit,
                        ))
                    })
                };
                drop(evicted);
                picked
            };
            let Some((generation, mut tx, state, permit)) = candidate else {
                return match first_pending {
                    Some(pending_tx) => AcquireResult::Pending(pending_tx),
                    None => AcquireResult::None,
                };
            };
            let status = poll_fn(|cx| Poll::Ready(tx.poll_ready(cx))).await;
            match status {
                Poll::Ready(Ok(())) => {
                    return AcquireResult::Ready((generation, tx, state, permit));
                }
                Poll::Ready(Err(_)) => {
                    drop(permit);
                    self.evict(generation);
                }
                Poll::Pending => {
                    drop(permit);
                    if first_pending.is_none() {
                        first_pending = Some(tx);
                    }
                    local_skip.get_or_insert_with(Vec::new).push(generation);
                }
            }
        }
    }

    async fn dial_new(
        self: &Arc<Self>,
        target: H2cTarget<'_>,
        h2_config: H2Config,
    ) -> Result<
        (
            u64,
            SendRequest<PermitBody>,
            Arc<ConnState>,
            Option<Arc<H2StreamPermit>>,
        ),
        BoxError,
    > {
        let is_unix = target.is_unix();
        crate::metrics::global()
            .total_pool_dials
            .fetch_add(1, Ordering::Relaxed);
        let initial_peer_max = self.last_peer_max_streams.load(Ordering::Acquire);
        let wait_first_settings = initial_peer_max == 0;
        let peer_initial = if initial_peer_max > 0 {
            initial_peer_max
        } else {
            INITIAL_MAX_STREAMS
        };
        let initial_limit = match self.configured_max_streams {
            Some(cap) => peer_initial.min(cap),
            None => peer_initial,
        };
        let state = Arc::new(ConnState {
            in_flight: AtomicUsize::new(0),
            max_streams: AtomicUsize::new(initial_limit),
            configured_max_streams: self.configured_max_streams,
            goaway_received: AtomicBool::new(false),
            last_used_ms: AtomicU64::new(monotonic_ms()),
            waiters: self.waiters.clone(),
            slot_freed: self.slot_freed.clone(),
            first_settings_seen: AtomicBool::new(false),
            first_settings_notify: Arc::new(Notify::new()),
        });
        let stream = match target.dial().await {
            Ok(stream) => stream,
            Err(error) => {
                crate::metrics::global()
                    .record_pool_acquire_error(is_timeout_error(error.as_ref()));
                return Err(error);
            }
        };
        let snooped =
            H2FrameSnooper::new(stream, state.clone(), self.last_peer_max_streams.clone());
        let (mut tx, conn) = match h2_builder(h2_config, is_unix, false)
            .handshake(TokioIo::new(snooped))
            .await
        {
            Ok(pair) => pair,
            Err(error) => {
                crate::metrics::global().record_pool_acquire_error(is_timeout_error(&error));
                return Err(error.into());
            }
        };
        let conn_state = state.clone();
        let conn_gauge = crate::metrics::global().track_pool_conn();
        tokio::spawn(async move {
            let _conn_gauge = conn_gauge;
            if let Err(error) = conn.await {
                tracing::debug!(%error, "h2c upstream connection closed");
            }
            conn_state.goaway_received.store(true, Ordering::Release);
            conn_state.first_settings_notify.notify_waiters();
            conn_state.slot_freed.notify_waiters();
        });
        if let Err(error) = tx.ready().await {
            crate::metrics::global().record_pool_acquire_error(is_timeout_error(&error));
            return Err(error.into());
        }
        if wait_first_settings {
            let notified = state.first_settings_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !state.first_settings_seen.load(Ordering::Acquire)
                && !state.goaway_received.load(Ordering::Acquire)
            {
                let _ = tokio::time::timeout(FIRST_SETTINGS_WAIT, notified).await;
            }
        }
        let generation = self
            .next_generation
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        // Acquire the dialer's own permit BEFORE publishing to `self.active` so concurrent
        // lock-free callers cannot steal all slots on low-limit upstreams.
        let dialer_permit = try_acquire_slot(&state);
        if !tx.is_closed() && !state.goaway_received.load(Ordering::Acquire) {
            let mut evicted = Vec::new();
            {
                let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
                prune_active(&mut guard, monotonic_ms(), &mut evicted);
                if guard.len() < MAX_H2C_CONNS {
                    guard.push(Active {
                        generation,
                        tx: tx.clone(),
                        state: state.clone(),
                    });
                }
            }
            drop(evicted);
            self.ensure_sweeper();
            self.slot_freed.notify_waiters();
        }
        Ok((generation, tx, state, dialer_permit))
    }

    async fn connect(
        self: &Arc<Self>,
        target: H2cTarget<'_>,
        h2_config: H2Config,
        skip_generations: &[u64],
    ) -> Result<(AcquiredConn, bool), BoxError> {
        let wait_started = tokio::time::Instant::now();
        let mut warned_slow_wait = false;
        let mut pending_retries = 0u8;
        loop {
            let _waiter = WaiterGuard::new(&self.waiters);
            let slot_notified = self.slot_freed.notified();
            tokio::pin!(slot_notified);
            slot_notified.as_mut().enable();

            match self.try_acquire_ready(skip_generations).await {
                AcquireResult::Ready(acquired) => return Ok((acquired, true)),
                AcquireResult::Pending(mut pending_tx) => {
                    let can_scale_out = (self.live_count() < MAX_H2C_CONNS
                        || !self.has_unskipped_live(skip_generations))
                        && !self.all_unskipped_live_zero_limit(skip_generations);
                    if pending_retries < 2 || !can_scale_out {
                        pending_retries = pending_retries.saturating_add(1);
                        if !warned_slow_wait && wait_started.elapsed() >= POOL_WAIT_WARN_THRESHOLD {
                            warned_slow_wait = true;
                            tracing::warn!(
                                wait_secs = wait_started.elapsed().as_secs(),
                                waiters = self.waiters.load(Ordering::Relaxed),
                                live_conns = self.live_count(),
                                "h2c upstream pool request waiting for a connection slot"
                            );
                        }
                        drop(_waiter);
                        tokio::select! {
                            _ = pending_tx.ready() => {}
                            _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                        }
                        continue;
                    }
                    // After 2 consecutive Pending yields on existing connections, fall through
                    // to `dial_new()` scale-out instead of spinning at 500 Hz.
                }
                AcquireResult::None => {
                    pending_retries = 0;
                }
            }

            // Race `dial.lock()` against `slot_freed` so callers waiting behind a slow
            // upstream dial wake immediately when an existing connection frees a slot.
            let dial_guard = if warned_slow_wait {
                tokio::select! {
                    biased;
                    guard = self.dial.lock() => Some(guard),
                    _ = &mut slot_notified => None,
                }
            } else {
                let remaining = POOL_WAIT_WARN_THRESHOLD.saturating_sub(wait_started.elapsed());
                tokio::select! {
                    biased;
                    guard = self.dial.lock() => Some(guard),
                    _ = &mut slot_notified => None,
                    _ = tokio::time::sleep(remaining) => {
                        warned_slow_wait = true;
                        tracing::warn!(
                            wait_secs = wait_started.elapsed().as_secs(),
                            waiters = self.waiters.load(Ordering::Relaxed),
                            live_conns = self.live_count(),
                            "h2c upstream pool request waiting for a connection slot"
                        );
                        None
                    }
                }
            };
            let Some(_dial) = dial_guard else {
                continue;
            };

            match self.try_acquire_ready(skip_generations).await {
                AcquireResult::Ready(acquired) => return Ok((acquired, true)),
                AcquireResult::Pending(mut pending_tx) => {
                    let can_scale_out = (self.live_count() < MAX_H2C_CONNS
                        || !self.has_unskipped_live(skip_generations))
                        && !self.all_unskipped_live_zero_limit(skip_generations);
                    if pending_retries < 2 || !can_scale_out {
                        pending_retries = pending_retries.saturating_add(1);
                        drop(_dial);
                        drop(_waiter);
                        tokio::select! {
                            _ = pending_tx.ready() => {}
                            _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                        }
                        continue;
                    }
                }
                AcquireResult::None => {
                    pending_retries = 0;
                }
            }

            if (self.live_count() < MAX_H2C_CONNS || !self.has_unskipped_live(skip_generations))
                && !self.all_unskipped_live_zero_limit(skip_generations)
            {
                let (generation, tx, state, dialer_permit) =
                    self.dial_new(target, h2_config).await?;
                pending_retries = 0;
                if let Some(permit) = dialer_permit {
                    return Ok(((generation, tx, state, permit), false));
                }
                if tx.is_closed() || state.goaway_received.load(Ordering::Acquire) {
                    self.evict(generation);
                    return Err("h2c upstream closed or sent GOAWAY during handshake".into());
                }
                // Server advertised SETTINGS_MAX_CONCURRENT_STREAMS = 0; fall through and wait.
            }
            drop(_dial);

            // Pool is at MAX_H2C_CONNS (or all usable connections advertised max_streams=0);
            // wait for a stream slot, SETTINGS update, GOAWAY, or connection close.
            let notified = self.slot_freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_acquire_ready(skip_generations).await {
                AcquireResult::Ready(acquired) => return Ok((acquired, true)),
                AcquireResult::Pending(mut pending_tx) => {
                    if !warned_slow_wait && wait_started.elapsed() >= POOL_WAIT_WARN_THRESHOLD {
                        warned_slow_wait = true;
                        tracing::warn!(
                            wait_secs = wait_started.elapsed().as_secs(),
                            waiters = self.waiters.load(Ordering::Relaxed),
                            live_conns = self.live_count(),
                            "h2c upstream pool request waiting for a connection slot"
                        );
                    }
                    drop(_waiter);
                    tokio::select! {
                        _ = pending_tx.ready() => {}
                        _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                    }
                    continue;
                }
                AcquireResult::None => {
                    pending_retries = 0;
                }
            }
            if (self.live_count() < MAX_H2C_CONNS || !self.has_unskipped_live(skip_generations))
                && !self.all_unskipped_live_zero_limit(skip_generations)
            {
                continue;
            }
            if warned_slow_wait {
                notified.await;
            } else {
                let remaining = POOL_WAIT_WARN_THRESHOLD.saturating_sub(wait_started.elapsed());
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = tokio::time::sleep(remaining) => {
                        warned_slow_wait = true;
                        tracing::warn!(
                            wait_secs = wait_started.elapsed().as_secs(),
                            waiters = self.waiters.load(Ordering::Relaxed),
                            live_conns = self.live_count(),
                            "h2c upstream pool request waiting for a connection slot"
                        );
                    }
                }
            }
        }
    }

    #[allow(clippy::result_large_err)]
    async fn request_recoverable(
        self: &Arc<Self>,
        target: H2cTarget<'_>,
        mut request: Request<Body>,
        h2_config: H2Config,
    ) -> Result<(Response<Incoming>, Arc<H2StreamPermit>), (BoxError, Option<Body>)> {
        let mut skip_generations: Vec<u64> = Vec::new();
        let mut replay_snapshot = clone_replayable_request(&request);

        for attempt in 0..4 {
            let ((generation, mut tx, state, permit), reused) = if attempt == 0 {
                match self.try_acquire_ready(&skip_generations).await {
                    AcquireResult::Ready(acquired) => (acquired, true),
                    AcquireResult::Pending(_) | AcquireResult::None => {
                        match self.connect(target, h2_config, &skip_generations).await {
                            Ok(c) => c,
                            Err(err) => return Err((err, Some(request.into_body()))),
                        }
                    }
                }
            } else {
                match self.connect(target, h2_config, &skip_generations).await {
                    Ok(c) => c,
                    Err(err) => return Err((err, Some(request.into_body()))),
                }
            };
            let wrapped = wrap_request(request, &permit);
            match tx.try_send_request(wrapped).await {
                Ok(response) => {
                    if reused {
                        crate::metrics::global()
                            .total_pool_hits
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok((response, permit));
                }
                Err(mut error) => match error.take_message() {
                    Some(unsent) if attempt < 3 => {
                        request = unwrap_request(unsent);
                        drop(permit);
                        if tx.is_closed() || state.goaway_received.load(Ordering::Acquire) {
                            self.evict(generation);
                        }
                        skip_generations.push(generation);
                    }
                    Some(unsent) => {
                        let body = unwrap_request(unsent).into_body();
                        drop(permit);
                        let err = error.into_error();
                        if tx.is_closed()
                            || state.goaway_received.load(Ordering::Acquire)
                            || is_stale_reuse_error(&err)
                        {
                            self.evict(generation);
                        }
                        return Err((err.into(), Some(body)));
                    }
                    None => {
                        drop(permit);
                        let err = error.into_error();
                        if tx.is_closed()
                            || state.goaway_received.load(Ordering::Acquire)
                            || is_stale_reuse_error(&err)
                        {
                            self.evict(generation);
                        }
                        let refused = is_refused_stream(&err);
                        if attempt < 3
                            && let Some((parts, opt_bytes)) = replay_snapshot.clone()
                            && (refused
                                || (reused
                                    && opt_bytes.is_none()
                                    && h2_config.retry_stale_get
                                    && is_idempotent_method(&parts.method)
                                    && is_stale_reuse_error(&err)))
                        {
                            // RFC 9113 §8.1.4 & §6.8: REFUSED_STREAM and remote graceful GOAWAY
                            // guarantee zero server processing; idempotent empty-body requests on
                            // a stale reused keepalive socket also retry on another/fresh conn.
                            skip_generations.push(generation);
                            request =
                                Request::from_parts(parts, reconstruct_replay_body(opt_bytes));
                            continue;
                        }
                        let recovered_body = refused
                            .then(|| {
                                replay_snapshot
                                    .take()
                                    .map(|(_, b)| reconstruct_replay_body(b))
                            })
                            .flatten();
                        return Err((err.into(), recovered_body));
                    }
                },
            }
        }
        unreachable!("h2c request retry loop always returns by attempt 3")
    }
}

/// Sends a single h2c request over a freshly established transport (used with PROXY protocol).
pub(crate) async fn request_once<I>(
    io: I,
    request: Request<Body>,
    h2_config: H2Config,
    is_unix: bool,
) -> Result<Response<Incoming>, BoxError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    crate::metrics::global()
        .total_pool_dials
        .fetch_add(1, Ordering::Relaxed);
    let (mut tx, conn) = match h2_builder(h2_config, is_unix, true).handshake(io).await {
        Ok(pair) => pair,
        Err(error) => {
            crate::metrics::global().record_pool_acquire_error(is_timeout_error(&error));
            return Err(error.into());
        }
    };
    let conn_gauge = crate::metrics::global().track_pool_conn();
    tokio::spawn(async move {
        let _conn_gauge = conn_gauge;
        if let Err(error) = conn.await {
            tracing::debug!(%error, "h2c proxy-protocol upstream connection closed");
        }
    });
    if let Err(error) = tx.ready().await {
        crate::metrics::global().record_pool_acquire_error(is_timeout_error(&error));
        return Err(error.into());
    }
    Ok(tx.send_request(request).await?)
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use bytes::Bytes;
    use http::{Request, Response, StatusCode, Version};
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, server::conn::http2 as h2_server, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::net::TcpListener;

    use super::*;

    fn empty_body() -> Body {
        crate::server::empty_body()
    }

    #[tokio::test]
    async fn multiplexes_distinct_hosts_over_one_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                let auth = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_default();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::with_max_streams_per_conn(0));
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..20 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            tasks.spawn(async move {
                let host = format!("tenant-{i}.example.com");
                let req = Request::get(format!("http://{host}/ping"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (resp, _permit) = pool
                    .request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, host.as_bytes());
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
    }

    #[tokio::test]
    async fn reconnects_automatically_after_upstream_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            // Accept first connection, serve 1 request, then close gracefully.
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let n = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let conn = h2_server::Builder::new(TokioExecutor::new()).serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "conn-{n}"
                        )))))
                    }),
                );
                let mut conn = Box::pin(conn);
                // On first connection, shut down gracefully after serving.
                if n == 1 {
                    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                    let _ = tx;
                    tokio::select! {
                        _ = &mut conn => {},
                        _ = tokio::time::sleep(Duration::from_millis(80)) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                        _ = rx => {},
                    }
                } else {
                    let _ = conn.await;
                }
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::with_max_streams_per_conn(0);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let req1 = Request::get("http://a.example/1")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (r1, _p1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.into_body().collect().await.unwrap().to_bytes(), "conn-1");
        drop(_p1);

        tokio::time::sleep(Duration::from_millis(120)).await;

        let req2 = Request::get("http://b.example/2")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (r2, _p2) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r2.into_body().collect().await.unwrap().to_bytes(), "conn-2");
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn recovers_cleanly_from_graceful_goaway_while_stream_in_flight() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let (in_flight_started_tx, in_flight_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_stream_tx, release_stream_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(tokio::sync::Mutex::new(Some(in_flight_started_tx)));
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_stream_rx)));

        let server = tokio::spawn(async move {
            // Connection 1: accepts a slow stream, triggers graceful GOAWAY while stream is still open!
            let (socket1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let started_tx_c = started_tx.clone();
            let release_rx_c = release_rx.clone();
            let conn1 = h2_server::Builder::new(TokioExecutor::new()).serve_connection(
                TokioIo::new(socket1),
                service_fn(move |_req: Request<Incoming>| {
                    let started_tx_c = started_tx_c.clone();
                    let release_rx_c = release_rx_c.clone();
                    async move {
                        if let Some(tx) = started_tx_c.lock().await.take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release_rx_c.lock().await.take() {
                            let _ = rx.await;
                        }
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"slow-1"))))
                    }
                }),
            );
            let conn1_task = tokio::spawn(async move {
                let mut conn1 = Box::pin(conn1);
                tokio::select! {
                    _ = &mut conn1 => {}
                    _ = tokio::time::sleep(Duration::from_millis(40)) => {
                        conn1.as_mut().graceful_shutdown();
                        let _ = conn1.await;
                    }
                }
            });

            // Connection 2: serves concurrent requests that arrive during GOAWAY on conn1.
            let (socket2, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(socket2),
                    service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"conn-2"))))
                    }),
                )
                .await;
            let _ = conn1_task.await;
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Arc::new(Pool::with_max_streams_per_conn(0));
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let slow_pool = pool.clone();
        let slow_conn = connector.clone();
        let slow_target = target.clone();
        let slow_req = tokio::spawn(async move {
            let req = Request::get("http://a.example/slow")
                .version(Version::HTTP_2)
                .body(empty_body())
                .unwrap();
            let (resp, _permit) = slow_pool
                .request(
                    H2cTarget::Tcp(&slow_conn, &slow_target),
                    req,
                    H2Config::default(),
                )
                .await
                .unwrap();
            resp.into_body().collect().await.unwrap().to_bytes()
        });

        in_flight_started_rx.await.unwrap();
        // Wait for conn1 to send graceful GOAWAY while slow_req keeps conn1 open (is_closed() == false).
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut concurrent = tokio::task::JoinSet::new();
        for i in 0..8 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            concurrent.spawn(async move {
                let req = Request::get(format!("http://b.example/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (resp, _permit) = pool
                    .request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                resp.into_body().collect().await.unwrap().to_bytes()
            });
        }
        while let Some(res) = concurrent.join_next().await {
            assert_eq!(res.unwrap(), "conn-2");
        }

        let _ = release_stream_tx.send(());
        assert_eq!(slow_req.await.unwrap(), "slow-1");
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn scales_out_connections_beyond_max_concurrent_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        // All 5 streams must arrive simultaneously before any stream responds;
        // with max_concurrent_streams(2), a single-connection pool deadlocks here!
        let barrier = Arc::new(tokio::sync::Barrier::new(5));
        let barrier_bg = barrier.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let barrier = barrier_bg.clone();
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder.max_concurrent_streams(2);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |_req: Request<Incoming>| {
                                let barrier = barrier.clone();
                                async move {
                                    barrier.wait().await;
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                        format!("ok-{conn_id}"),
                                    ))))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::with_max_streams_per_conn(0));
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..5 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            tasks.spawn(async move {
                let req = Request::get(format!("http://xray.example/stream/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (resp, _permit) = tokio::time::timeout(
                    Duration::from_secs(5),
                    pool.request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    ),
                )
                .await
                .expect("must scale out instead of deadlocking at max_concurrent_streams")
                .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                resp.into_body().collect().await.unwrap().to_bytes()
            });
        }
        while let Some(res) = tasks.join_next().await {
            let body = res.unwrap();
            assert!(body.starts_with(b"ok-"));
        }
        assert!(
            accepts.load(Ordering::Relaxed) >= 3,
            "expected >= 3 h2c connections for 5 simultaneous streams with max_concurrent_streams=2, got {}",
            accepts.load(Ordering::Relaxed)
        );
        server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn multiplexes_distinct_hosts_over_unix_socket() {
        let dir = std::env::temp_dir().join(format!("raddy-h2cpool-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("h2c.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                let auth = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_default();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
                            }),
                        )
                        .await;
                });
            }
        });

        let pool = Arc::new(Pool::with_max_streams_per_conn(0));
        let h2_cfg = H2Config {
            keepalive_interval: Some(Duration::from_secs(1)),
            keepalive_timeout: Duration::from_secs(5),
            max_frame_size: 32_768,
            ..H2Config::default()
        };
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..10 {
            let pool = pool.clone();
            let path = sock_path.clone();
            tasks.spawn(async move {
                let host = format!("xhttp-{i}.unix.test");
                let req = Request::get(format!("http://{host}/xhttp"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (resp, _permit) = pool
                    .request(H2cTarget::Unix(&path, Duration::from_secs(2)), req, h2_cfg)
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, host.as_bytes());
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(frame_type);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn make_settings_payload(pairs: &[(u16, u32)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pairs.len() * 6);
        for &(id, val) in pairs {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&val.to_be_bytes());
        }
        out
    }

    fn new_test_conn_state(
        initial: usize,
        configured_max_streams: Option<usize>,
    ) -> (Arc<ConnState>, Arc<AtomicUsize>) {
        let state = Arc::new(ConnState {
            in_flight: AtomicUsize::new(0),
            max_streams: AtomicUsize::new(initial),
            configured_max_streams,
            goaway_received: AtomicBool::new(false),
            last_used_ms: AtomicU64::new(monotonic_ms()),
            waiters: Arc::new(AtomicUsize::new(0)),
            slot_freed: Arc::new(Notify::new()),
            first_settings_seen: AtomicBool::new(false),
            first_settings_notify: Arc::new(Notify::new()),
        });
        (state, Arc::new(AtomicUsize::new(0)))
    }

    #[tokio::test]
    async fn snooper_handles_1byte_fragmentation_settings_ack_zero_dynamic_data_and_goaway() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. 1-byte fragmented reads: SETTINGS ACK (ignored), large DATA (skipped),
        //    SETTINGS with multiple pairs including MAX_CONCURRENT_STREAMS=250,
        //    dynamic update to 0 (must not overwrite last_peer_max_streams),
        //    dynamic update to 128 (must notify slot_freed), and GOAWAY.
        let (state, last_peer) = new_test_conn_state(INITIAL_MAX_STREAMS, None);
        let (mut writer, reader) = tokio::io::duplex(4096);
        let mut snooper = H2FrameSnooper::new(reader, state.clone(), last_peer.clone());

        let ack_frame = make_h2_frame(H2_FRAME_SETTINGS, H2_SETTINGS_ACK, 0, &[]);
        let big_data = make_h2_frame(0x00, 0x00, 1, &vec![0xAB; 512]);
        let settings_250 = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[
                (0x0001, 4096),
                (H2_SETTING_MAX_CONCURRENT_STREAMS, 250),
                (0x0004, 65535),
            ]),
        );
        let settings_zero = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 0)]),
        );
        let settings_128 = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 128)]),
        );
        let goaway = make_h2_frame(H2_FRAME_GOAWAY, 0x00, 0, &[0; 8]);

        // Feed SETTINGS ACK 1 byte at a time -> must NOT mark first_settings_seen or change max_streams
        writer.write_all(&ack_frame).await.unwrap();
        let mut b = [0u8; 1];
        for _ in 0..ack_frame.len() {
            snooper.read_exact(&mut b).await.unwrap();
        }
        assert!(!state.first_settings_seen.load(Ordering::Acquire));
        assert_eq!(
            state.max_streams.load(Ordering::Acquire),
            INITIAL_MAX_STREAMS
        );

        // Feed large DATA + SETTINGS(250) 1 byte at a time
        let mut combined = Vec::new();
        combined.extend_from_slice(&big_data);
        combined.extend_from_slice(&settings_250);
        writer.write_all(&combined).await.unwrap();
        for _ in 0..combined.len() {
            snooper.read_exact(&mut b).await.unwrap();
        }
        assert!(state.first_settings_seen.load(Ordering::Acquire));
        assert_eq!(state.max_streams.load(Ordering::Acquire), 250);
        assert_eq!(last_peer.load(Ordering::Acquire), 250);

        // Dynamic SETTINGS(0): max_streams becomes 0, last_peer stays 250, try_acquire_slot returns None
        writer.write_all(&settings_zero).await.unwrap();
        let mut buf = vec![0u8; settings_zero.len()];
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(state.max_streams.load(Ordering::Acquire), 0);
        assert_eq!(last_peer.load(Ordering::Acquire), 250);
        assert!(try_acquire_slot(&state).is_none());

        // Dynamic SETTINGS(128): increases max_streams and notifies slot_freed
        let slot_wait = state.slot_freed.notified();
        tokio::pin!(slot_wait);
        slot_wait.as_mut().enable();
        writer.write_all(&settings_128).await.unwrap();
        let mut buf = vec![0u8; settings_128.len()];
        snooper.read_exact(&mut buf).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), slot_wait)
            .await
            .expect("SETTINGS increase must notify slot_freed");
        assert_eq!(state.max_streams.load(Ordering::Acquire), 128);
        assert_eq!(last_peer.load(Ordering::Acquire), 128);

        // Subsequent SETTINGS without 0x0003 must NOT reset max_streams
        let settings_other = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(0x0004, 131_072)]),
        );
        writer.write_all(&settings_other).await.unwrap();
        let mut buf = vec![0u8; settings_other.len()];
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(state.max_streams.load(Ordering::Acquire), 128);

        // GOAWAY immediately marks goaway_received and wakes slot_freed
        let goaway_wait = state.slot_freed.notified();
        tokio::pin!(goaway_wait);
        goaway_wait.as_mut().enable();
        writer.write_all(&goaway).await.unwrap();
        let mut buf = vec![0u8; goaway.len()];
        snooper.read_exact(&mut buf).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), goaway_wait)
            .await
            .expect("GOAWAY must notify slot_freed");
        assert!(state.goaway_received.load(Ordering::Acquire));
        assert!(try_acquire_slot(&state).is_none());

        // 2. Empty first SETTINGS frame defaults to DEFAULT_UNBOUNDED_MAX_STREAMS (256)
        let (state2, last_peer2) = new_test_conn_state(INITIAL_MAX_STREAMS, None);
        let (mut w2, r2) = tokio::io::duplex(256);
        let mut snooper2 = H2FrameSnooper::new(r2, state2.clone(), last_peer2.clone());
        let empty_settings = make_h2_frame(H2_FRAME_SETTINGS, 0x00, 0, &[]);
        w2.write_all(&empty_settings).await.unwrap();
        let mut buf2 = vec![0u8; empty_settings.len()];
        snooper2.read_exact(&mut buf2).await.unwrap();
        assert!(state2.first_settings_seen.load(Ordering::Acquire));
        assert_eq!(
            state2.max_streams.load(Ordering::Acquire),
            DEFAULT_UNBOUNDED_MAX_STREAMS
        );
        assert_eq!(
            last_peer2.load(Ordering::Acquire),
            DEFAULT_UNBOUNDED_MAX_STREAMS
        );
    }

    async fn run_ferrum_250_stream_scale_out_test(use_unix: bool) {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use tokio::sync::mpsc;

        type HoldSenders = Arc<Mutex<Vec<mpsc::Sender<Result<Frame<Bytes>, Infallible>>>>>;

        const PEER_MAX: usize = 250;
        const EXTRA: usize = 10;

        let accepts = Arc::new(AtomicUsize::new(0));
        let hold_senders: HoldSenders = Arc::new(Mutex::new(Vec::new()));

        let make_service = |conn_id: usize, hold_senders: HoldSenders| {
            service_fn(move |req: Request<Incoming>| {
                let hold_senders = hold_senders.clone();
                async move {
                    if req.uri().path() == "/warmup" {
                        return Ok::<_, Infallible>(Response::new(
                            Full::new(Bytes::from(format!("warmup-{conn_id}")))
                                .map_err(|e| match e {})
                                .boxed(),
                        ));
                    }
                    if req.uri().path().starts_with("/post-stream") {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        return Ok::<_, Infallible>(Response::new(
                            Full::new(Bytes::from(format!(
                                "conn-{conn_id}:{}",
                                String::from_utf8_lossy(&body)
                            )))
                            .map_err(|e| match e {})
                            .boxed(),
                        ));
                    }
                    // Streaming response: send headers + first chunk immediately, then hold stream open!
                    let (tx, mut rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                    tx.send(Ok(Frame::data(Bytes::from(format!("conn-{conn_id}")))))
                        .await
                        .unwrap();
                    hold_senders.lock().unwrap().push(tx);
                    let body_stream = stream::poll_fn(move |cx| rx.poll_recv(cx));
                    Ok::<_, Infallible>(Response::new(StreamBody::new(body_stream).boxed()))
                }
            })
        };

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);

        let dir = std::env::temp_dir().join(format!(
            "raddy-h2cpool-ferrum-{}-{}",
            if use_unix { "unix" } else { "tcp" },
            std::process::id()
        ));
        let sock_path = dir.join("ferrum.sock");
        let target_uri: Uri;

        let server = if use_unix {
            #[cfg(unix)]
            {
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
                target_uri = Uri::from_static("http://ferrum.unix/");
                let accepts_bg = accepts.clone();
                let hold_bg = hold_senders.clone();
                tokio::spawn(async move {
                    loop {
                        let Ok((socket, _)) = listener.accept().await else {
                            break;
                        };
                        let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                        let hold = hold_bg.clone();
                        tokio::spawn(async move {
                            let mut builder = h2_server::Builder::new(TokioExecutor::new());
                            builder.max_concurrent_streams(PEER_MAX as u32);
                            let _ = builder
                                .serve_connection(TokioIo::new(socket), make_service(conn_id, hold))
                                .await;
                        });
                    }
                })
            }
            #[cfg(not(unix))]
            {
                return;
            }
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            target_uri = format!("http://{addr}/").parse().unwrap();
            let accepts_bg = accepts.clone();
            let hold_bg = hold_senders.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                    let hold = hold_bg.clone();
                    tokio::spawn(async move {
                        let mut builder = h2_server::Builder::new(TokioExecutor::new());
                        builder.max_concurrent_streams(PEER_MAX as u32);
                        let _ = builder
                            .serve_connection(TokioIo::new(socket), make_service(conn_id, hold))
                            .await;
                    });
                }
            })
        };

        let pool = Arc::new(Pool::with_max_streams_per_conn(0));
        let target = if use_unix {
            #[cfg(unix)]
            {
                H2cTarget::Unix(&sock_path, Duration::from_secs(2))
            }
            #[cfg(not(unix))]
            {
                unreachable!()
            }
        } else {
            H2cTarget::Tcp(&connector, &target_uri)
        };

        // 1. Warm up conn1 so SETTINGS_MAX_CONCURRENT_STREAMS=250 is already received.
        let warmup_req = Request::get("http://ferrum.test/warmup")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (warmup_resp, warmup_permit) = pool
            .request(target, warmup_req, H2Config::default())
            .await
            .unwrap();
        assert_eq!(warmup_resp.status(), StatusCode::OK);
        assert_eq!(
            warmup_resp.into_body().collect().await.unwrap().to_bytes(),
            "warmup-1"
        );
        drop(warmup_permit);
        assert_eq!(accepts.load(Ordering::Relaxed), 1);

        // 2. Open exactly 250 simultaneous held-open streaming responses on conn1.
        let mut held = Vec::with_capacity(PEER_MAX + EXTRA);
        for i in 0..PEER_MAX {
            let req = Request::get(format!("http://ferrum.test/hold/{i}"))
                .version(Version::HTTP_2)
                .body(empty_body())
                .unwrap();
            let (mut resp, permit) = tokio::time::timeout(
                Duration::from_secs(5),
                pool.request(target, req, H2Config::default()),
            )
            .await
            .expect("initial 250 streams must not hang")
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let first = resp
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            assert_eq!(first, "conn-1");
            held.push((resp, permit));
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        assert_eq!(pool.active_in_flight(), vec![(1, PEER_MAX, PEER_MAX)]);

        // 3. Send streams #251..#260 (mix of held streaming GETs and streaming POST bodies).
        //    ALL 10 MUST succeed immediately (< 2s) and scale out to conn2 (accepts == 2)!
        for i in 0..EXTRA {
            if i % 2 == 0 {
                let req = Request::get(format!("http://ferrum.test/extra/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (mut resp, permit) = tokio::time::timeout(
                    Duration::from_secs(2),
                    pool.request(target, req, H2Config::default()),
                )
                .await
                .expect("stream #251+ must scale to conn2 instead of hanging!")
                .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let first = resp
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap();
                assert_eq!(first, "conn-2");
                held.push((resp, permit));
            } else {
                let chunks: Vec<Result<Frame<Bytes>, BoxError>> = vec![
                    Ok(Frame::data(Bytes::from(format!("chunk-a-{i}-")))),
                    Ok(Frame::data(Bytes::from("chunk-b"))),
                ];
                let req = Request::post(format!("http://ferrum.test/post-stream/{i}"))
                    .version(Version::HTTP_2)
                    .body(Body::Boxed(StreamBody::new(stream::iter(chunks)).boxed()))
                    .unwrap();
                let (resp, permit) = tokio::time::timeout(
                    Duration::from_secs(2),
                    pool.request(target, req, H2Config::default()),
                )
                .await
                .expect("streaming POST #251+ must scale to conn2 instead of hanging!")
                .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let echoed = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(echoed, format!("conn-2:chunk-a-{i}-chunk-b"));
                drop(permit);
            }
        }
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            2,
            "expected exactly 2 connections for 260 streams with max_concurrent_streams=250"
        );

        // 4. Release all held streams and assert in_flight == 0 on every connection!
        hold_senders.lock().unwrap().clear();
        for (resp, permit) in held {
            let _ = resp.into_body().collect().await.unwrap();
            drop(permit);
        }
        // Yield briefly for PermitBody drops inside hyper's h2 background task.
        for _ in 0..20 {
            if pool
                .active_in_flight()
                .iter()
                .all(|&(_, in_fl, _)| in_fl == 0)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for (generation, in_fl, max) in pool.active_in_flight() {
            assert_eq!(
                in_fl, 0,
                "conn gen={generation} leaked in_flight={in_fl} (max={max})"
            );
        }

        server.abort();
        if use_unix {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn ferrum_250_streams_tcp_scales_to_conn2_and_releases_permits() {
        run_ferrum_250_stream_scale_out_test(false).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ferrum_250_streams_unix_scales_to_conn2_and_releases_permits() {
        run_ferrum_250_stream_scale_out_test(true).await;
    }

    #[tokio::test]
    async fn settings_zero_suppresses_spin_dial_and_wakes_on_settings_increase() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    // 1. Read 24-byte HTTP/2 client connection preface
                    let mut preface = [0u8; 24];
                    if socket.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    // 2. Immediately send SETTINGS(MAX_CONCURRENT_STREAMS = 0)
                    let s0 = make_h2_frame(
                        H2_FRAME_SETTINGS,
                        0x00,
                        0,
                        &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 0)]),
                    );
                    if socket.write_all(&s0).await.is_err() {
                        return;
                    }

                    let (mut rd, mut wr) = socket.into_split();
                    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                    let writer_task = tokio::spawn(async move {
                        while let Some(frame) = out_rx.recv().await {
                            if wr.write_all(&frame).await.is_err() {
                                break;
                            }
                        }
                    });

                    // 3. After 60ms (enough for all 5 concurrent callers to park without spin-dialing),
                    //    raise SETTINGS_MAX_CONCURRENT_STREAMS to 10!
                    let out_tx_raise = out_tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let s10 = make_h2_frame(
                            H2_FRAME_SETTINGS,
                            0x00,
                            0,
                            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 10)]),
                        );
                        let _ = out_tx_raise.send(s10).await;
                    });

                    // 4. Minimal HTTP/2 frame loop: ACK client SETTINGS and answer every HEADERS with 200 OK
                    let mut hdr = [0u8; 9];
                    while rd.read_exact(&mut hdr).await.is_ok() {
                        let len = ((hdr[0] as usize) << 16)
                            | ((hdr[1] as usize) << 8)
                            | (hdr[2] as usize);
                        let ftype = hdr[3];
                        let flags = hdr[4];
                        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
                        let mut payload = vec![0u8; len];
                        if len > 0 && rd.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if ftype == H2_FRAME_SETTINGS && (flags & H2_SETTINGS_ACK) == 0 {
                            let ack = make_h2_frame(H2_FRAME_SETTINGS, H2_SETTINGS_ACK, 0, &[]);
                            let _ = out_tx.send(ack).await;
                        } else if ftype == 0x01 && sid > 0 {
                            // Static HPACK index 8 (0x88) == `:status: 200`, END_STREAM | END_HEADERS
                            let resp = make_h2_frame(0x01, 0x05, sid, &[0x88]);
                            let _ = out_tx.send(resp).await;
                        }
                    }
                    drop(out_tx);
                    let _ = writer_task.await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::with_max_streams_per_conn(0));
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..5 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            tasks.spawn(async move {
                let req = Request::get(format!("http://zero.test/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (resp, permit) = tokio::time::timeout(
                    Duration::from_secs(3),
                    pool.request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    ),
                )
                .await
                .expect("must wake and complete once peer raises SETTINGS(0) -> SETTINGS(10)")
                .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let _ = resp.into_body().collect().await.unwrap();
                drop(permit);
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "SETTINGS(0) must NOT spin-dial extra connections"
        );
        for (generation, in_fl, _) in pool.active_in_flight() {
            assert_eq!(in_fl, 0, "conn gen={generation} leaked in_flight={in_fl}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn idle_eviction_keeps_warm_conn_and_empty_settings_resets_cached_peer_max() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Empty first SETTINGS frame resets a previously cached lower `last_peer_max_streams`
        //    to DEFAULT_UNBOUNDED_MAX_STREAMS (256).
        let (state, last_peer) = new_test_conn_state(INITIAL_MAX_STREAMS, None);
        last_peer.store(16, Ordering::Release);
        let (mut w, r) = tokio::io::duplex(256);
        let mut snooper = H2FrameSnooper::new(r, state.clone(), last_peer.clone());
        let empty = make_h2_frame(H2_FRAME_SETTINGS, 0x00, 0, &[]);
        w.write_all(&empty).await.unwrap();
        let mut buf = vec![0u8; empty.len()];
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            last_peer.load(Ordering::Acquire),
            DEFAULT_UNBOUNDED_MAX_STREAMS
        );

        // 2. WaiterGuard + H2StreamPermit::drop notifies waiters even when prev < max_streams
        let pool = Arc::new(MultiplexedPool::new(None));
        let s1 = Arc::new(ConnState {
            in_flight: AtomicUsize::new(0),
            max_streams: AtomicUsize::new(10),
            configured_max_streams: None,
            goaway_received: AtomicBool::new(false),
            last_used_ms: AtomicU64::new(0),
            waiters: pool.waiters.clone(),
            slot_freed: pool.slot_freed.clone(),
            first_settings_seen: AtomicBool::new(true),
            first_settings_notify: Arc::new(Notify::new()),
        });
        let permit = try_acquire_slot(&s1).unwrap();
        let _w = WaiterGuard::new(&pool.waiters);
        let notified = pool.slot_freed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        drop(permit);
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("drop must wake parked waiter even when prev < max_streams");

        // 3. prune_active evicts excess idle connections past IDLE_EVICT_MS while keeping 1 warm conn
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(sock),
                            service_fn(|_| async {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                    b"ok",
                                ))))
                            }),
                        )
                        .await;
                });
            }
        });
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let target: Uri = format!("http://{addr}/").parse().unwrap();
        let (g1, tx1, st1, p1) = pool
            .dial_new(H2cTarget::Tcp(&connector, &target), H2Config::default())
            .await
            .unwrap();
        let (g2, tx2, st2, p2) = pool
            .dial_new(H2cTarget::Tcp(&connector, &target), H2Config::default())
            .await
            .unwrap();
        drop((g1, g2, tx1, tx2, p1, p2));
        // Single SETTINGS(0) conn alongside a non-zero conn must NOT block scale-out
        st1.max_streams.store(0, Ordering::Release);
        st2.max_streams.store(100, Ordering::Release);
        assert!(!pool.all_unskipped_live_zero_limit(&[]));
        // Advance synthetic clock beyond IDLE_EVICT_MS -> prune_active keeps exactly 1 warm conn
        let future_ms = monotonic_ms().saturating_add(IDLE_EVICT_MS + 1000);
        let mut evicted = Vec::new();
        {
            let mut guard = pool.active.lock().unwrap();
            prune_active(&mut guard, future_ms, &mut evicted);
            assert_eq!(guard.len(), 1);
        }
        assert_eq!(evicted.len(), 1);
        drop(evicted);
        srv.abort();
    }

    #[tokio::test]
    async fn exclusive_default_isolates_upload_and_download_flow_control_hol() {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use tokio::sync::mpsc;

        // Mock h2c server with a tiny 64 KiB connection receive window.
        // 3 stalled streams each push >64 KiB upload data (never read by server!) AND receive
        // >64 KiB download data (never read by client!). In multiplexed mode this fills the
        // server's connection receive window and freezes all sibling streams; in Exclusive
        // mode (default 1), streams 4 and 5 MUST complete immediately (<100ms).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stalled_bodies: Arc<Mutex<Vec<Incoming>>> = Arc::new(Mutex::new(Vec::new()));
        let stalled_bg = stalled_bodies.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let stalled = stalled_bg.clone();
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder
                        .initial_connection_window_size(65_535)
                        .initial_stream_window_size(65_535);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |req: Request<Incoming>| {
                                let stalled = stalled.clone();
                                async move {
                                    if req.uri().path().starts_with("/stall") {
                                        // Hold Incoming unread so server never sends WINDOW_UPDATE
                                        // for the upload, and stream 128 KiB back unread.
                                        stalled.lock().unwrap().push(req.into_body());
                                        let chunks: Vec<Result<Frame<Bytes>, Infallible>> = (0..8)
                                            .map(|_| {
                                                Ok(Frame::data(Bytes::from(vec![b'D'; 16_384])))
                                            })
                                            .collect();
                                        return Ok::<_, Infallible>(Response::new(
                                            StreamBody::new(stream::iter(chunks)).boxed(),
                                        ));
                                    }
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    Ok::<_, Infallible>(Response::new(
                                        Full::new(Bytes::from(format!("ok:{}", body.len())))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    ))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::default());
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let mut held = Vec::new();
        for i in 0..3 {
            let (tx, mut rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(16);
            // Enqueue 128 KiB (>64 KiB server connection window) and keep upload open!
            for _ in 0..8 {
                tx.send(Ok(Frame::data(Bytes::from(vec![b'U'; 16_384]))))
                    .await
                    .unwrap();
            }
            let req = Request::post(format!("http://hol.test/stall/{i}"))
                .version(Version::HTTP_2)
                .body(Body::Boxed(
                    StreamBody::new(stream::poll_fn(move |cx| rx.poll_recv(cx))).boxed(),
                ))
                .unwrap();
            let (resp, permit) = pool
                .request(
                    H2cTarget::Tcp(&connector, &target),
                    req,
                    H2Config::default(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            // Keep both response body AND upload sender open and unread.
            held.push((tx, resp, permit));
        }
        // Let the 3 stalled streams saturate their connection windows.
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 4th stream (download) and 5th stream (upload + download) MUST finish immediately!
        let start = tokio::time::Instant::now();
        let req4 = Request::get("http://hol.test/fast-get")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (r4, p4) = tokio::time::timeout(
            Duration::from_millis(200),
            pool.request(
                H2cTarget::Tcp(&connector, &target),
                req4,
                H2Config::default(),
            ),
        )
        .await
        .expect("4th concurrent stream must not stall behind stalled streams")
        .unwrap();
        assert_eq!(r4.into_body().collect().await.unwrap().to_bytes(), "ok:0");
        drop(p4);

        let upload_payload = Bytes::from(vec![b'X'; 96 * 1024]);
        let req5 = Request::post("http://hol.test/fast-post")
            .version(Version::HTTP_2)
            .body(Body::Full(Some(upload_payload.clone())))
            .unwrap();
        let (r5, p5) = tokio::time::timeout(
            Duration::from_millis(200),
            pool.request(
                H2cTarget::Tcp(&connector, &target),
                req5,
                H2Config::default(),
            ),
        )
        .await
        .expect("5th concurrent upload stream must not stall behind stalled streams")
        .unwrap();
        assert_eq!(
            r5.into_body().collect().await.unwrap().to_bytes(),
            format!("ok:{}", upload_payload.len())
        );
        drop(p5);
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "concurrent fast streams took too long: {:?}",
            start.elapsed()
        );

        for (_, _, permit) in &held {
            permit.mark_discard();
        }
        drop(held);
        stalled_bodies.lock().unwrap().clear();
        server.abort();
    }

    #[tokio::test]
    async fn exclusive_default_warm_keepalive_reuses_single_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                    req.uri().path().to_owned(),
                                ))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Pool::default();
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let hits_before = crate::metrics::global()
            .total_pool_hits
            .load(Ordering::Relaxed);
        for i in 0..5 {
            let req = Request::get(format!("http://keepalive.test/{i}"))
                .version(Version::HTTP_2)
                .body(empty_body())
                .unwrap();
            let (resp, permit) = pool
                .request(
                    H2cTarget::Tcp(&connector, &target),
                    req,
                    H2Config::default(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.into_body().collect().await.unwrap().to_bytes(),
                format!("/{i}")
            );
            drop(permit);
            // Wait briefly for PermitBody to drop on the h2 task and return the conn to idle.
            for _ in 0..20 {
                if pool.exclusive_idle_len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        let hits_after = crate::metrics::global()
            .total_pool_hits
            .load(Ordering::Relaxed);
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "sequential requests must reuse 1 warm h2c connection"
        );
        assert!(
            hits_after.saturating_sub(hits_before) >= 4,
            "expected >= 4 pool hits, got {}",
            hits_after.saturating_sub(hits_before)
        );
        assert_eq!(pool.exclusive_idle_len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn exclusive_aborted_response_and_upload_discard_connection() {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use tokio::sync::mpsc;

        type HoldSenders = Arc<Mutex<Vec<mpsc::Sender<Result<Frame<Bytes>, Infallible>>>>>;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let hold_senders: HoldSenders = Arc::new(Mutex::new(Vec::new()));
        let hold_bg = hold_senders.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let hold = hold_bg.clone();
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |req: Request<Incoming>| {
                                let hold = hold.clone();
                                async move {
                                    if req.uri().path() == "/stream" {
                                        let (tx, mut rx) =
                                            mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                                        tx.send(Ok(Frame::data(Bytes::from(format!(
                                            "conn-{conn_id}"
                                        )))))
                                        .await
                                        .unwrap();
                                        hold.lock().unwrap().push(tx);
                                        return Ok::<_, Infallible>(Response::new(
                                            StreamBody::new(stream::poll_fn(move |cx| {
                                                rx.poll_recv(cx)
                                            }))
                                            .boxed(),
                                        ));
                                    }
                                    if req.uri().path() == "/upload" {
                                        // Return headers immediately while client upload is still open.
                                        tokio::spawn(async move {
                                            let _ = req.into_body().collect().await;
                                        });
                                        return Ok::<_, Infallible>(Response::new(
                                            Full::new(Bytes::from(format!("upload-{conn_id}")))
                                                .map_err(|e| match e {})
                                                .boxed(),
                                        ));
                                    }
                                    Ok::<_, Infallible>(Response::new(
                                        Full::new(Bytes::from(format!("ok-{conn_id}")))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    ))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Pool::default();
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // 1. Aborted response body (mark_discard called as UpstreamBody::drop does):
        let req1 = Request::get("http://discard.test/stream")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (mut resp1, permit1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        let first = resp1
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(first, "conn-1");
        permit1.mark_discard();
        drop(resp1);
        drop(permit1);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            pool.exclusive_idle_len(),
            0,
            "discarded response conn must NOT return to idle"
        );

        // 2. Aborted upload body: open an upload stream whose response headers arrive first,
        //    then fail the upload body with an error frame so PermitBody marks discard!
        let (tx, mut rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(2);
        tx.send(Ok(Frame::data(Bytes::from_static(b"part1"))))
            .await
            .unwrap();
        let req2 = Request::post("http://discard.test/upload")
            .version(Version::HTTP_2)
            .body(Body::Boxed(
                StreamBody::new(stream::poll_fn(move |cx| rx.poll_recv(cx))).boxed(),
            ))
            .unwrap();
        let (resp2, permit2) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp2.into_body().collect().await.unwrap().to_bytes(),
            "upload-2"
        );
        // Response finished, but upload is still open -> now fail the upload so PermitBody
        // receives Poll::Ready(Some(Err(_))) and marks the connection for discard.
        tx.send(Err("client upload aborted".into())).await.unwrap();
        drop(tx);
        drop(permit2);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            pool.exclusive_idle_len(),
            0,
            "errored upload conn must NOT return to idle"
        );

        // Next clean request dials fresh conn-3 and returns it to idle.
        let req3 = Request::get("http://discard.test/clean")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (resp3, permit3) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req3,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp3.into_body().collect().await.unwrap().to_bytes(),
            "ok-3"
        );
        drop(permit3);
        for _ in 0..20 {
            if pool.exclusive_idle_len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 3);
        assert_eq!(pool.exclusive_idle_len(), 1);
        hold_senders.lock().unwrap().clear();
        server.abort();
    }

    #[tokio::test]
    async fn exclusive_cancelled_get_request_discards_hung_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |req: Request<Incoming>| async move {
                                if req.uri().path() == "/hang" {
                                    std::future::pending::<()>().await;
                                }
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                                    "ok-{conn_id}"
                                )))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Pool::default();
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // Timeout/cancel a bodyless GET mid-`try_send_request`: hung conn-1 MUST be discarded.
        let req_hang = Request::get("http://cancel.test/hang")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let timed_out = tokio::time::timeout(
            Duration::from_millis(60),
            pool.request(
                H2cTarget::Tcp(&connector, &target),
                req_hang,
                H2Config::default(),
            ),
        )
        .await;
        assert!(timed_out.is_err(), "expected /hang request to time out");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            pool.exclusive_idle_len(),
            0,
            "cancelled/timed-out Exclusive GET must NOT recycle hung conn into idle"
        );

        // Next request must dial fresh conn-2.
        let req_ok = Request::get("http://cancel.test/ok")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (resp, permit) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req_ok,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "ok-2");
        drop(permit);
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn exclusive_scales_past_max_idle_conns_without_stalling() {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use tokio::sync::mpsc;

        const CONCURRENT: usize = 300;
        type HoldSenders = Arc<Mutex<Vec<mpsc::Sender<Result<Frame<Bytes>, Infallible>>>>>;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let hold_senders: HoldSenders = Arc::new(Mutex::new(Vec::with_capacity(CONCURRENT)));
        let hold_bg = hold_senders.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                let hold = hold_bg.clone();
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |_req: Request<Incoming>| {
                                let hold = hold.clone();
                                async move {
                                    let (tx, mut rx) =
                                        mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                                    tx.send(Ok(Frame::data(Bytes::from_static(b"hi"))))
                                        .await
                                        .unwrap();
                                    hold.lock().unwrap().push(tx);
                                    Ok::<_, Infallible>(Response::new(
                                        StreamBody::new(stream::poll_fn(move |cx| {
                                            rx.poll_recv(cx)
                                        }))
                                        .boxed(),
                                    ))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::default());
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // Pace in-flight TCP handshakes to <= 64 so macOS default somaxconn=128 never RSTs
        // SYNs, while still holding all 300 streams open simultaneously!
        let dial_sem = Arc::new(tokio::sync::Semaphore::new(64));
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..CONCURRENT {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            let dial_sem = dial_sem.clone();
            tasks.spawn(async move {
                let _dial_slot = dial_sem.acquire_owned().await.unwrap();
                let req = Request::get(format!("http://scale.test/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let (mut resp, permit) = tokio::time::timeout(
                    Duration::from_secs(5),
                    pool.request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    ),
                )
                .await
                .expect("300 simultaneous exclusive streams must not stall at MAX_IDLE_H2C_CONNS")
                .unwrap();
                drop(_dial_slot);
                let first = resp
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap();
                assert_eq!(first, "hi");
                (resp, permit)
            });
        }

        let mut held = Vec::with_capacity(CONCURRENT);
        while let Some(res) = tasks.join_next().await {
            held.push(res.unwrap());
        }
        assert_eq!(held.len(), CONCURRENT);
        assert_eq!(accepts.load(Ordering::Relaxed), CONCURRENT);

        // Release all 300 streams cleanly; idle cache must stay capped at MAX_IDLE_H2C_CONNS.
        hold_senders.lock().unwrap().clear();
        for (resp, permit) in held {
            let _ = resp.into_body().collect().await.unwrap();
            drop(permit);
        }
        for _ in 0..30 {
            if pool.exclusive_idle_len() == MAX_IDLE_H2C_CONNS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            pool.exclusive_idle_len() <= MAX_IDLE_H2C_CONNS && pool.exclusive_idle_len() > 0,
            "expected 0 < idle_len <= {}, got {}",
            MAX_IDLE_H2C_CONNS,
            pool.exclusive_idle_len()
        );
        server.abort();
    }

    #[tokio::test]
    async fn capped_multiplexed_enforces_cap_and_obeys_dynamic_lower_settings() {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            sync::mpsc,
        };

        type HoldSenders = Arc<Mutex<Vec<mpsc::Sender<Result<Frame<Bytes>, Infallible>>>>>;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let hold_senders: HoldSenders = Arc::new(Mutex::new(Vec::new()));
        let hold_bg = hold_senders.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let hold = hold_bg.clone();
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder.max_concurrent_streams(100);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |req: Request<Incoming>| {
                                let hold = hold.clone();
                                async move {
                                    if req.uri().path() == "/warmup" {
                                        return Ok::<_, Infallible>(Response::new(
                                            Full::new(Bytes::from(format!("warmup-{conn_id}")))
                                                .map_err(|e| match e {})
                                                .boxed(),
                                        ));
                                    }
                                    let (tx, mut rx) =
                                        mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                                    tx.send(Ok(Frame::data(Bytes::from(format!(
                                        "conn-{conn_id}"
                                    )))))
                                    .await
                                    .unwrap();
                                    hold.lock().unwrap().push(tx);
                                    Ok::<_, Infallible>(Response::new(
                                        StreamBody::new(stream::poll_fn(move |cx| {
                                            rx.poll_recv(cx)
                                        }))
                                        .boxed(),
                                    ))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Pool::with_max_streams_per_conn(2);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // Warm up conn1: server advertises SETTINGS=100, pool caps effective limit at 2.
        let (r0, p0) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                Request::get("http://cap.test/warmup")
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap(),
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            r0.into_body().collect().await.unwrap().to_bytes(),
            "warmup-1"
        );
        drop(p0);
        assert_eq!(accepts.load(Ordering::Relaxed), 1);

        let mut held = Vec::new();
        for i in 0..2 {
            let (mut resp, permit) = pool
                .request(
                    H2cTarget::Tcp(&connector, &target),
                    Request::get(format!("http://cap.test/hold/{i}"))
                        .version(Version::HTTP_2)
                        .body(empty_body())
                        .unwrap(),
                    H2Config::default(),
                )
                .await
                .unwrap();
            let first = resp
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            assert_eq!(first, "conn-1");
            held.push((resp, permit));
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        assert_eq!(pool.active_in_flight(), vec![(1, 2, 2)]);

        // 3rd concurrent stream MUST dial conn2 despite peer advertising SETTINGS=100!
        let (mut r3, p3) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                Request::get("http://cap.test/hold/2")
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap(),
                H2Config::default(),
            )
            .await
            .unwrap();
        let first3 = r3
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(first3, "conn-2");
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        held.push((r3, p3));

        hold_senders.lock().unwrap().clear();
        for (resp, permit) in held {
            let _ = resp.into_body().collect().await.unwrap();
            drop(permit);
        }
        server.abort();

        // Dynamic SETTINGS=1 drops effective limit from cap=2 to 1; SETTINGS=50 restores cap=2.
        let (state, last_peer) = new_test_conn_state(2, Some(2));
        let (mut w, r) = tokio::io::duplex(512);
        let mut snooper = H2FrameSnooper::new(r, state.clone(), last_peer.clone());
        let s100 = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 100)]),
        );
        let s1 = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 1)]),
        );
        let s0 = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 0)]),
        );
        let s50 = make_h2_frame(
            H2_FRAME_SETTINGS,
            0x00,
            0,
            &make_settings_payload(&[(H2_SETTING_MAX_CONCURRENT_STREAMS, 50)]),
        );

        w.write_all(&s100).await.unwrap();
        let mut buf = vec![0u8; s100.len()];
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(state.max_streams.load(Ordering::Acquire), 2);
        assert_eq!(last_peer.load(Ordering::Acquire), 100);

        w.write_all(&s1).await.unwrap();
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(state.max_streams.load(Ordering::Acquire), 1);

        w.write_all(&s0).await.unwrap();
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(state.max_streams.load(Ordering::Acquire), 0);

        w.write_all(&s50).await.unwrap();
        snooper.read_exact(&mut buf).await.unwrap();
        assert_eq!(state.max_streams.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn exclusive_retries_refused_stream_on_fresh_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Raw h2c server: first connection completes SETTINGS handshake and replies with
        // RST_STREAM(REFUSED_STREAM, code 0x07) to stream 1; second connection responds 200 OK.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            // Conn 1: read client preface + SETTINGS + HEADERS, send empty SETTINGS + RST_STREAM(REFUSED_STREAM)
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            // Send server SETTINGS (empty)
            s1.write_all(&make_h2_frame(H2_FRAME_SETTINGS, 0x00, 0, &[]))
                .await
                .unwrap();
            let mut preface = [0u8; 24];
            s1.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            // Read frames until we see a HEADERS frame on stream 1 (type 0x01)
            loop {
                let mut hdr = [0u8; 9];
                s1.read_exact(&mut hdr).await.unwrap();
                let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let ftype = hdr[3];
                let flags = hdr[4];
                let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
                let mut payload = vec![0u8; len];
                if len > 0 {
                    s1.read_exact(&mut payload).await.unwrap();
                }
                if ftype == H2_FRAME_SETTINGS && (flags & H2_SETTINGS_ACK) == 0 {
                    s1.write_all(&make_h2_frame(H2_FRAME_SETTINGS, H2_SETTINGS_ACK, 0, &[]))
                        .await
                        .unwrap();
                }
                if ftype == 0x01 && sid == 1 {
                    // Send RST_STREAM (0x03) with error code REFUSED_STREAM (0x07)
                    s1.write_all(&make_h2_frame(0x03, 0x00, 1, &7u32.to_be_bytes()))
                        .await
                        .unwrap();
                    let _ = s1.flush().await;
                    break;
                }
            }
            // Keep s1 alive briefly while client retries on conn 2
            let (s2, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(s2),
                    service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "retried:{path}"
                        )))))
                    }),
                )
                .await;
            drop(s1);
        });

        let pool = Pool::default(); // Exclusive mode (max_streams_per_conn = 1)
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let origin: Uri = format!("http://{addr}/").parse().unwrap();
        let req = Request::get(format!("http://{addr}/fresh-refused"))
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (resp, permit) = pool
            .request(
                H2cTarget::Tcp(&connector, &origin),
                req,
                H2Config::default(),
            )
            .await
            .expect("exclusive pool must retry REFUSED_STREAM even on freshly dialed conn");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"retried:/fresh-refused");
        drop(permit);
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn pool_metrics_track_active_conns_streams_and_acquire_errors() {
        let metrics = crate::metrics::global();
        let errs_before = metrics.total_pool_acquire_errors.load(Ordering::Relaxed);

        // 1. Acquire error on closed port increments raddy_pool_acquire_errors_total
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let pool = Pool::default();
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_connect_timeout(Some(Duration::from_millis(200)));
        let dead_origin: Uri = format!("http://{dead_addr}/").parse().unwrap();
        let req = Request::get(format!("http://{dead_addr}/fail"))
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        assert!(
            pool.request(
                H2cTarget::Tcp(&connector, &dead_origin),
                req,
                H2Config::default()
            )
            .await
            .is_err()
        );
        assert!(
            metrics.total_pool_acquire_errors.load(Ordering::Relaxed) > errs_before,
            "failed dial must increment total_pool_acquire_errors"
        );

        // 2. Active stream and active connection gauges rise while a stream is held
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx_hold, rx_hold) = tokio::sync::oneshot::channel::<()>();
        let rx_hold = Arc::new(tokio::sync::Mutex::new(Some(rx_hold)));
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(sock),
                    service_fn(move |_req: Request<Incoming>| {
                        let rx_hold = rx_hold.clone();
                        async move {
                            let (tx_chunk, rx_chunk) =
                                tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                            let _ = tx_chunk
                                .send(Ok(Frame::data(Bytes::from_static(b"hi"))))
                                .await;
                            let rx_hold = rx_hold.lock().await.take();
                            tokio::spawn(async move {
                                if let Some(rx) = rx_hold {
                                    let _ = rx.await;
                                }
                                drop(tx_chunk);
                            });
                            Ok::<_, Infallible>(Response::new(http_body_util::StreamBody::new(
                                tokio_stream_from_mpsc(rx_chunk),
                            )))
                        }
                    }),
                )
                .await;
        });

        let origin: Uri = format!("http://{addr}/").parse().unwrap();
        let req = Request::get(format!("http://{addr}/hold"))
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (resp, permit) = pool
            .request(
                H2cTarget::Tcp(&connector, &origin),
                req,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert!(
            metrics.pool_active_conns.load(Ordering::Relaxed) >= 1,
            "expected at least 1 active pool conn"
        );
        assert!(
            metrics.pool_active_streams.load(Ordering::Relaxed) >= 1,
            "expected at least 1 active pool stream"
        );
        let prom = metrics.render_prometheus();
        assert!(prom.contains("raddy_pool_waiters "));
        assert!(prom.contains("raddy_pool_active_conns "));
        assert!(prom.contains("raddy_pool_active_streams "));
        assert!(prom.contains("raddy_pool_acquire_errors_total "));
        assert!(prom.contains("raddy_pool_acquire_timeouts_total "));
        let json: serde_json::Value = serde_json::from_str(&metrics.render_json()).unwrap();
        assert!(json["pool"]["active_conns"].as_i64().unwrap() >= 1);
        assert!(json["pool"]["active_streams"].as_i64().unwrap() >= 1);
        assert!(json["pool"]["acquire_errors"].as_u64().unwrap() >= 1);

        let _ = tx_hold.send(());
        let _ = resp.into_body().collect().await.unwrap();
        drop(permit);
        server.abort();
    }

    fn tokio_stream_from_mpsc<T: Send + 'static>(
        rx: tokio::sync::mpsc::Receiver<T>,
    ) -> impl futures_util::Stream<Item = T> {
        futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        })
    }

    #[tokio::test]
    async fn exclusive_early_response_with_unconsumed_large_body_discards_conn_without_wedging() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder
                        .initial_stream_window_size(65_535)
                        .initial_connection_window_size(65_535);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                if req.uri().path() == "/reject-early" {
                                    // Reply 413 immediately WITHOUT draining the 256 KiB request body!
                                    let mut resp =
                                        Response::new(Full::new(Bytes::from_static(b"too big")));
                                    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                                    return Ok::<_, Infallible>(resp);
                                }
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                    body.len().to_string(),
                                ))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::with_max_streams_per_conn(1);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // 1) POST 200 KiB (> 65,535 initial window) to `/reject-early`:
        // upstream sends 413 END_STREAM immediately while bytes remain blocked in SendBuffer.
        let payload = Bytes::from(vec![b'x'; 200 * 1024]);
        let req1 = Request::post(format!("http://{addr}/reject-early"))
            .version(Version::HTTP_2)
            .body(Body::Full(Some(payload.clone())))
            .unwrap();
        let (r1, p1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = r1.into_body().collect().await.unwrap();
        drop(p1);

        // Wedged connection must NOT be returned to ExclusiveIdle!
        assert_eq!(pool.exclusive_idle_len(), 0);

        // 2) Subsequent 200 KiB POST `/echo` must complete promptly on a fresh connection.
        let req2 = Request::post(format!("http://{addr}/echo"))
            .version(Version::HTTP_2)
            .body(Body::Full(Some(payload)))
            .unwrap();
        let (r2, p2) = tokio::time::timeout(
            Duration::from_secs(3),
            pool.request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            ),
        )
        .await
        .expect("next POST must not wedge on exhausted flow-control window")
        .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let body2 = r2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"204800");
        drop(p2);
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        assert_eq!(pool.exclusive_idle_len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn graceful_goaway_race_classified_and_retried_transparently() {
        assert!(is_remote_graceful_goaway_debug(
            "hyper::Error(Http2, Error { kind: GoAway(b\"\", NO_ERROR, Remote) })"
        ));
        assert!(is_remote_graceful_goaway_debug(
            "hyper::Error(Http2, Error { kind: GoAway(b\"\", REFUSED_STREAM, Remote) })"
        ));
        assert!(!is_remote_graceful_goaway_debug(
            "hyper::Error(Http2, Error { kind: GoAway(b\"\", PROTOCOL_ERROR, Remote) })"
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let (goaway_tx, goaway_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut goaway_rx = Some(goaway_rx);
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let n = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let conn = h2_server::Builder::new(TokioExecutor::new()).serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |req: Request<Incoming>| async move {
                        let b = req.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "c{n}:{}",
                            b.len()
                        )))))
                    }),
                );
                if n == 1 {
                    let rx = goaway_rx.take().unwrap();
                    tokio::spawn(async move {
                        let mut conn = Box::pin(conn);
                        tokio::select! {
                            _ = &mut conn => {}
                            _ = rx => {
                                conn.as_mut().graceful_shutdown();
                                let _ = conn.await;
                            }
                        }
                    });
                } else {
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                }
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::with_max_streams_per_conn(1);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // Warm exclusive idle connection #1
        let req1 = Request::get("http://a.test/1")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let (r1, p1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.into_body().collect().await.unwrap().to_bytes(), "c1:0");
        drop(p1);

        // Trigger upstream graceful GOAWAY(NO_ERROR) and immediately send a buffered POST
        let _ = goaway_tx.send(());
        tokio::task::yield_now().await;
        let req2 = Request::post("http://a.test/2")
            .version(Version::HTTP_2)
            .body(Body::Full(Some(Bytes::from_static(b"hello"))))
            .unwrap();
        let (r2, p2) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            )
            .await
            .unwrap();
        let b2 = r2.into_body().collect().await.unwrap().to_bytes();
        assert!(b2.as_ref() == b"c2:5" || b2.as_ref() == b"c1:5");
        drop(p2);
        server.abort();
    }

    #[tokio::test]
    async fn exclusive_65536_byte_early_413_discards_conn_and_followup_post_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder
                        .initial_stream_window_size(65_535)
                        .initial_connection_window_size(65_535);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                if req.uri().path() == "/reject-early" {
                                    let mut resp =
                                        Response::new(Full::new(Bytes::from_static(b"too big")));
                                    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                                    return Ok::<_, Infallible>(resp);
                                }
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                    body.len().to_string(),
                                ))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::with_max_streams_per_conn(1);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // M-13 boundary: exact 65,536-byte body (initial_window 65,535 + 1 byte) rejected early
        // with 413 must hold back the final 1 byte so the wedged connection never enters ExclusiveIdle.
        let payload = Bytes::from(vec![b'y'; 65_536]);
        let req1 = Request::post(format!("http://{addr}/reject-early"))
            .version(Version::HTTP_2)
            .body(Body::Full(Some(payload.clone())))
            .unwrap();
        let (r1, p1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = r1.into_body().collect().await.unwrap();
        drop(p1);
        assert_eq!(
            pool.exclusive_idle_len(),
            0,
            "M-13: 65,536-byte early 413 must not return exhausted connection to ExclusiveIdle"
        );

        let req2 = Request::post(format!("http://{addr}/echo"))
            .version(Version::HTTP_2)
            .body(Body::Full(Some(payload)))
            .unwrap();
        let (r2, p2) = tokio::time::timeout(
            Duration::from_secs(3),
            pool.request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            ),
        )
        .await
        .expect("follow-up 65,536-byte POST must succeed without wedging")
        .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let body2 = r2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"65536");
        drop(p2);
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        assert_eq!(pool.exclusive_idle_len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn exclusive_reuses_conn_after_requests_with_http_trailers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                let collected = req.into_body().collect().await.unwrap();
                                let trailer_val = collected
                                    .trailers()
                                    .and_then(|t| t.get("x-trailer-sig"))
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("none")
                                    .to_owned();
                                let data = collected.to_bytes();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                                    "{}:{trailer_val}",
                                    data.len()
                                )))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::with_max_streams_per_conn(1);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        // 1) DATA + TRAILERS on Exclusive pool -> connection preserved in ExclusiveIdle (len == 1)
        let (tx1, rx1) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
        tx1.send(Ok(Frame::data(Bytes::from_static(b"hello-with-trailers"))))
            .await
            .unwrap();
        let mut trailers1 = http::HeaderMap::new();
        trailers1.insert("x-trailer-sig", http::HeaderValue::from_static("sig-1"));
        tx1.send(Ok(Frame::trailers(trailers1))).await.unwrap();
        drop(tx1);
        let body1 = Body::Boxed(http_body_util::BodyExt::boxed(
            http_body_util::StreamBody::new(tokio_stream_from_mpsc(rx1)),
        ));
        let req1 = Request::post(format!("http://{addr}/trailers-data"))
            .version(Version::HTTP_2)
            .body(body1)
            .unwrap();
        let (r1, p1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            r1.into_body().collect().await.unwrap().to_bytes().as_ref(),
            b"19:sig-1"
        );
        drop(p1);
        assert_eq!(
            pool.exclusive_idle_len(),
            1,
            "NEW-02: ExclusiveConn must be returned to ExclusiveIdle after DATA + TRAILERS"
        );

        // 2) TRAILERS-only on Exclusive pool -> reuses same connection (accepts == 1) and stays idle
        let (tx2, rx2) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(2);
        let mut trailers2 = http::HeaderMap::new();
        trailers2.insert("x-trailer-sig", http::HeaderValue::from_static("only-2"));
        tx2.send(Ok(Frame::trailers(trailers2))).await.unwrap();
        drop(tx2);
        let body2 = Body::Boxed(http_body_util::BodyExt::boxed(
            http_body_util::StreamBody::new(tokio_stream_from_mpsc(rx2)),
        ));
        let req2 = Request::post(format!("http://{addr}/trailers-only"))
            .version(Version::HTTP_2)
            .body(body2)
            .unwrap();
        let (r2, p2) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            r2.into_body().collect().await.unwrap().to_bytes().as_ref(),
            b"0:only-2"
        );
        drop(p2);
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "NEW-02: second request must reuse the same ExclusiveConn"
        );
        assert_eq!(pool.exclusive_idle_len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn four_consecutive_refused_streams_recover_full_post_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for max_streams in [1usize, 0usize] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let accepts_bg = accepts.clone();
            let server = tokio::spawn(async move {
                let mut held_sockets = Vec::new();
                for _ in 0..4 {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    accepts_bg.fetch_add(1, Ordering::Relaxed);
                    sock.write_all(&make_h2_frame(H2_FRAME_SETTINGS, 0x00, 0, &[]))
                        .await
                        .unwrap();
                    let mut preface = [0u8; 24];
                    sock.read_exact(&mut preface).await.unwrap();
                    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                    loop {
                        let mut hdr = [0u8; 9];
                        sock.read_exact(&mut hdr).await.unwrap();
                        let len = ((hdr[0] as usize) << 16)
                            | ((hdr[1] as usize) << 8)
                            | (hdr[2] as usize);
                        let ftype = hdr[3];
                        let flags = hdr[4];
                        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
                        let mut payload = vec![0u8; len];
                        if len > 0 {
                            sock.read_exact(&mut payload).await.unwrap();
                        }
                        if ftype == H2_FRAME_SETTINGS && (flags & H2_SETTINGS_ACK) == 0 {
                            sock.write_all(&make_h2_frame(
                                H2_FRAME_SETTINGS,
                                H2_SETTINGS_ACK,
                                0,
                                &[],
                            ))
                            .await
                            .unwrap();
                        }
                        if ftype == 0x01 && sid == 1 {
                            // RST_STREAM (0x03) with REFUSED_STREAM (0x07)
                            sock.write_all(&make_h2_frame(0x03, 0x00, 1, &7u32.to_be_bytes()))
                                .await
                                .unwrap();
                            let _ = sock.flush().await;
                            break;
                        }
                    }
                    held_sockets.push(sock);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                drop(held_sockets);
            });

            let mut connector = HttpConnector::new();
            connector.enforce_http(false);
            let pool = Pool::with_max_streams_per_conn(max_streams);
            let origin: Uri = format!("http://{addr}/").parse().unwrap();
            let expected_payload = Bytes::from_static(b"important-recoverable-post-body");
            let req = Request::post(format!("http://{addr}/refused-all-4"))
                .version(Version::HTTP_2)
                .body(Body::Full(Some(expected_payload.clone())))
                .unwrap();

            let res = pool
                .request_recoverable(
                    H2cTarget::Tcp(&connector, &origin),
                    req,
                    H2Config::default(),
                )
                .await;
            let Err((_err, maybe_recovered)) = res else {
                panic!("expected 4 consecutive REFUSED_STREAM attempts to return Err");
            };
            let recovered = maybe_recovered
                .expect("NEW-03: 4th consecutive REFUSED_STREAM must still recover POST body");
            let recovered_bytes = recovered.collect().await.unwrap().to_bytes();
            assert_eq!(recovered_bytes, expected_payload);
            assert_eq!(accepts.load(Ordering::Relaxed), 4);
            server.abort();
        }
    }

    #[tokio::test]
    async fn f3_04_exclusive_65536_byte_stream_body_and_trailered_body_discard_on_early_413() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder
                        .initial_stream_window_size(65_535)
                        .initial_connection_window_size(65_535);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                if req.uri().path() == "/reject-early" {
                                    let mut resp =
                                        Response::new(Full::new(Bytes::from_static(b"too big")));
                                    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                                    return Ok::<_, Infallible>(resp);
                                }
                                let collected = req.into_body().collect().await.unwrap();
                                let has_tr =
                                    collected.trailers().and_then(|t| t.get("x-end")).is_some();
                                let len = collected.to_bytes().len();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                                    "{len}:{has_tr}"
                                )))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::with_max_streams_per_conn(1);
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let make_stream_body = |with_trailers: bool| -> Body {
            let mut frames: Vec<Result<Frame<Bytes>, BoxError>> = vec![
                Ok(Frame::data(Bytes::from(vec![b'a'; 16_384]))),
                Ok(Frame::data(Bytes::from(vec![b'b'; 16_384]))),
                Ok(Frame::data(Bytes::from(vec![b'c'; 16_384]))),
                Ok(Frame::data(Bytes::from(vec![b'd'; 16_384]))),
            ];
            if with_trailers {
                let mut tr = http::HeaderMap::new();
                tr.insert("x-end", http::HeaderValue::from_static("1"));
                frames.push(Ok(Frame::trailers(tr)));
            }
            let stream = futures_util::stream::iter(frames);
            let sb = http_body_util::StreamBody::new(stream);
            assert!(
                !hyper::body::Body::is_end_stream(&sb),
                "StreamBody must report is_end_stream() == false"
            );
            Body::Boxed(http_body_util::BodyExt::boxed(sb))
        };

        // 1) 65,536-byte StreamBody (`is_end_stream() == false`) early 413 -> discarded!
        let req1 = Request::post(format!("http://{addr}/reject-early"))
            .version(Version::HTTP_2)
            .body(make_stream_body(false))
            .unwrap();
        let (r1, p1) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = r1.into_body().collect().await.unwrap();
        drop(p1);
        assert_eq!(
            pool.exclusive_idle_len(),
            0,
            "F3-04: wedged 65,536-byte StreamBody connection must be discarded"
        );

        // 2) 65,536-byte StreamBody + HTTP trailers early 413 -> discarded!
        let req2 = Request::post(format!("http://{addr}/reject-early"))
            .version(Version::HTTP_2)
            .body(make_stream_body(true))
            .unwrap();
        let (r2, p2) = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = r2.into_body().collect().await.unwrap();
        drop(p2);
        assert_eq!(
            pool.exclusive_idle_len(),
            0,
            "F3-04: wedged 65,536-byte trailered StreamBody connection must be discarded"
        );

        // 3) Drained 65,536-byte StreamBody + HTTP trailers `/drain` -> completes and returns to ExclusiveIdle!
        let req3 = Request::post(format!("http://{addr}/drain"))
            .version(Version::HTTP_2)
            .body(make_stream_body(true))
            .unwrap();
        let (r3, p3) = tokio::time::timeout(
            Duration::from_secs(3),
            pool.request(
                H2cTarget::Tcp(&connector, &target),
                req3,
                H2Config::default(),
            ),
        )
        .await
        .expect("drained 65,536-byte trailered StreamBody must succeed")
        .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let b3 = r3.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&b3[..], b"65536:true");
        drop(p3);
        assert_eq!(pool.exclusive_idle_len(), 1);

        server.abort();
    }
}
