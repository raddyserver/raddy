use std::{
    fmt::Write as _,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;

const MAX_SCRAPE_REQUEST_BYTES: usize = 4096;
const SCRAPE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_SCRAPES: usize = 64;

static GLOBAL_METRICS: OnceLock<Metrics> = OnceLock::new();

/// Returns the process-wide singleton [`Metrics`] instance (zero `Arc` cloning on hot paths).
#[inline]
pub fn global() -> &'static Metrics {
    GLOBAL_METRICS.get_or_init(Metrics::new)
}

/// RAII guard that increments a gauge on creation and decrements it on drop.
#[derive(Debug)]
pub struct ActiveGaugeGuard {
    counter: &'static AtomicI64,
}

impl ActiveGaugeGuard {
    #[inline]
    pub fn new(counter: &'static AtomicI64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveGaugeGuard {
    #[inline]
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Snapshot of a single Layer 4 upstream backend exported in Prometheus metrics (B4).
#[derive(Clone, Debug)]
pub struct L4BackendMetricsSnapshot {
    pub listener: String,
    pub upstream: String,
    pub healthy: bool,
    pub active_conns: u64,
    pub total_conns: u64,
    pub dial_errors: u64,
    pub latency_ms: f64,
}

/// Mutually-exclusive per-site latency interval counts in milliseconds:
/// `[0, 1ms]`, `(1, 5ms]`, `(5, 25ms]`, `(25, 100ms]`, `(100, 500ms]`, `(500, 2000ms]`, `>2000ms`.
#[derive(Debug, Default)]
pub struct SiteLatencyBuckets {
    pub le_1: AtomicU64,
    pub le_5: AtomicU64,
    pub le_25: AtomicU64,
    pub le_100: AtomicU64,
    pub le_500: AtomicU64,
    pub le_2000: AtomicU64,
    pub gt_2000: AtomicU64,
}

/// Lock-free per-site HTTP/HTTPS telemetry counters pre-bound onto each `Site`.
#[derive(Debug)]
pub struct SiteMetrics {
    pub site: String,
    pub tls: bool,
    pub active_requests: AtomicI64,
    pub requests_2xx: AtomicU64,
    pub requests_3xx: AtomicU64,
    pub requests_4xx: AtomicU64,
    pub requests_5xx: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub rate_limited: AtomicU64,
    pub waf_blocked: AtomicU64,
    pub duration_micros_sum: AtomicU64,
    pub duration_count: AtomicU64,
    pub latency_buckets_ms: SiteLatencyBuckets,
}

/// Borrowed RAII guard for synchronous/fast-path per-site active request tracking.
#[derive(Debug)]
pub struct SiteActiveGuard<'a>(&'a SiteMetrics);

impl Drop for SiteActiveGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.active_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Owned RAII guard for streaming per-site active request tracking across `Body` lifetimes.
#[derive(Debug)]
pub struct OwnedSiteActiveGuard(Arc<SiteMetrics>);

impl OwnedSiteActiveGuard {
    #[inline]
    pub fn new(site: Arc<SiteMetrics>) -> Self {
        site.active_requests.fetch_add(1, Ordering::Relaxed);
        Self(site)
    }
}

impl Drop for OwnedSiteActiveGuard {
    #[inline]
    fn drop(&mut self) {
        self.0.active_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

impl SiteMetrics {
    pub fn new(site: String, tls: bool) -> Self {
        Self {
            site,
            tls,
            active_requests: AtomicI64::new(0),
            requests_2xx: AtomicU64::new(0),
            requests_3xx: AtomicU64::new(0),
            requests_4xx: AtomicU64::new(0),
            requests_5xx: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            waf_blocked: AtomicU64::new(0),
            duration_micros_sum: AtomicU64::new(0),
            duration_count: AtomicU64::new(0),
            latency_buckets_ms: SiteLatencyBuckets::default(),
        }
    }

    #[inline]
    pub fn track_active(&self) -> SiteActiveGuard<'_> {
        self.active_requests.fetch_add(1, Ordering::Relaxed);
        SiteActiveGuard(self)
    }

    #[inline]
    pub fn track_active_owned(self: &Arc<Self>) -> OwnedSiteActiveGuard {
        OwnedSiteActiveGuard::new(Arc::clone(self))
    }

    /// Adds `bytes` to both this site's `bytes_in` and global `total_http_bytes_in`.
    #[inline]
    pub fn record_bytes_in(&self, bytes: u64) {
        self.record_bytes_in_on(global(), bytes);
    }

    #[inline]
    pub fn record_bytes_in_on(&self, global_metrics: &Metrics, bytes: u64) {
        if bytes > 0 {
            self.bytes_in.fetch_add(bytes, Ordering::Relaxed);
            global_metrics
                .total_http_bytes_in
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// Adds `bytes` to both this site's `bytes_out` and global `total_http_bytes_out`.
    #[inline]
    pub fn record_bytes_out(&self, bytes: u64) {
        self.record_bytes_out_on(global(), bytes);
    }

    #[inline]
    pub fn record_bytes_out_on(&self, global_metrics: &Metrics, bytes: u64) {
        if bytes > 0 {
            self.bytes_out.fetch_add(bytes, Ordering::Relaxed);
            global_metrics
                .total_http_bytes_out
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_waf_blocked(&self) {
        self.waf_blocked.fetch_add(1, Ordering::Relaxed);
    }

    /// Records per-site HTTP status class, total duration in microseconds, and latency bucket.
    #[inline]
    pub fn record_request_complete(&self, status: u16, elapsed: Duration) {
        match status {
            200..=299 => {
                self.requests_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.requests_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.requests_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.requests_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.duration_micros_sum
            .fetch_add(micros, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
        let bucket = if micros <= 1_000 {
            &self.latency_buckets_ms.le_1
        } else if micros <= 5_000 {
            &self.latency_buckets_ms.le_5
        } else if micros <= 25_000 {
            &self.latency_buckets_ms.le_25
        } else if micros <= 100_000 {
            &self.latency_buckets_ms.le_100
        } else if micros <= 500_000 {
            &self.latency_buckets_ms.le_500
        } else if micros <= 2_000_000 {
            &self.latency_buckets_ms.le_2000
        } else {
            &self.latency_buckets_ms.gt_2000
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn has_activity(&self) -> bool {
        self.duration_count.load(Ordering::Relaxed) > 0
            || self.active_requests.load(Ordering::Relaxed) > 0
            || self.bytes_in.load(Ordering::Relaxed) > 0
            || self.bytes_out.load(Ordering::Relaxed) > 0
            || self.requests_2xx.load(Ordering::Relaxed) > 0
            || self.requests_3xx.load(Ordering::Relaxed) > 0
            || self.requests_4xx.load(Ordering::Relaxed) > 0
            || self.requests_5xx.load(Ordering::Relaxed) > 0
    }
}

/// Lock-free per-Layer-4 stream route / SNI rule telemetry counters.
#[derive(Debug)]
pub struct StreamRouteMetrics {
    pub listener: String,
    pub sni: String,
    pub mode: String,
    pub active_conns: AtomicI64,
    pub total_conns: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub dial_errors: AtomicU64,
}

#[derive(Debug)]
pub struct StreamRouteConnGuard<'a>(&'a StreamRouteMetrics);

impl Drop for StreamRouteConnGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct OwnedStreamRouteConnGuard(Arc<StreamRouteMetrics>);

impl Drop for OwnedStreamRouteConnGuard {
    #[inline]
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

impl StreamRouteMetrics {
    pub fn new(listener: String, sni: String, mode: String) -> Self {
        Self {
            listener,
            sni,
            mode,
            active_conns: AtomicI64::new(0),
            total_conns: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            dial_errors: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn track_active_conn(&self) -> StreamRouteConnGuard<'_> {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        StreamRouteConnGuard(self)
    }

    #[inline]
    pub fn track_active_conn_owned(self: &Arc<Self>) -> OwnedStreamRouteConnGuard {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        OwnedStreamRouteConnGuard(Arc::clone(self))
    }
}

pub type L4BackendCollector = Arc<dyn Fn() -> Vec<L4BackendMetricsSnapshot> + Send + Sync>;
pub type ExtraMetricsRenderer = Arc<dyn Fn(&mut String) + Send + Sync>;

/// Lock-free runtime metrics exported in Prometheus `0.0.4` text and JSON formats.
pub struct Metrics {
    pub active_http_conns: AtomicI64,
    pub active_https_conns: AtomicI64,
    pub active_stream_conns: AtomicI64,
    pub active_ws_tunnels: AtomicI64,
    pub draining_connections: AtomicI64,
    pub inherited_draining_connections: AtomicI64,
    pub pool_waiters: AtomicI64,
    pub pool_active_conns: AtomicI64,
    pub pool_active_streams: AtomicI64,

    pub total_http_requests_2xx: AtomicU64,
    pub total_http_requests_3xx: AtomicU64,
    pub total_http_requests_4xx: AtomicU64,
    pub total_http_requests_5xx: AtomicU64,
    pub total_http_bytes_in: AtomicU64,
    pub total_http_bytes_out: AtomicU64,
    pub total_rate_limited: AtomicU64,
    pub total_per_ip_rejected: AtomicU64,
    pub total_waf_blocked: AtomicU64,
    pub total_waf_detected: AtomicU64,
    pub total_upstream_errors: AtomicU64,
    pub total_pool_hits: AtomicU64,
    pub total_pool_dials: AtomicU64,
    pub total_pool_acquire_errors: AtomicU64,
    pub total_pool_acquire_timeouts: AtomicU64,
    pub total_static_hits: AtomicU64,
    pub total_static_misses: AtomicU64,
    pub total_stream_conns: AtomicU64,
    pub total_stream_bytes_in: AtomicU64,
    pub total_stream_bytes_out: AtomicU64,
    pub total_udp_sessions_dropped: AtomicU64,
    pub total_reloads_ok: AtomicU64,
    pub total_reloads_err: AtomicU64,
    pub core_down_decoy_responses: AtomicU64,

    reload_in_progress: AtomicBool,
    last_reload_error: RwLock<Option<String>>,
    active_sites: RwLock<Vec<Arc<SiteMetrics>>>,
    unmatched_site: Arc<SiteMetrics>,
    active_stream_routes: RwLock<Vec<Arc<StreamRouteMetrics>>>,
    cert_expiries: RwLock<Vec<(String, i64)>>,
    l4_backend_collectors: RwLock<Vec<L4BackendCollector>>,
    core_health_states: RwLock<Vec<(String, Arc<std::sync::atomic::AtomicBool>)>>,
    extra_prom_renderers: RwLock<Vec<ExtraMetricsRenderer>>,
    draining: AtomicBool,
    started_at: Instant,
    last_reload_offset_secs: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            active_http_conns: AtomicI64::new(0),
            active_https_conns: AtomicI64::new(0),
            active_stream_conns: AtomicI64::new(0),
            active_ws_tunnels: AtomicI64::new(0),
            draining_connections: AtomicI64::new(0),
            inherited_draining_connections: AtomicI64::new(0),
            pool_waiters: AtomicI64::new(0),
            pool_active_conns: AtomicI64::new(0),
            pool_active_streams: AtomicI64::new(0),
            total_http_requests_2xx: AtomicU64::new(0),
            total_http_requests_3xx: AtomicU64::new(0),
            total_http_requests_4xx: AtomicU64::new(0),
            total_http_requests_5xx: AtomicU64::new(0),
            total_http_bytes_in: AtomicU64::new(0),
            total_http_bytes_out: AtomicU64::new(0),
            total_rate_limited: AtomicU64::new(0),
            total_per_ip_rejected: AtomicU64::new(0),
            total_waf_blocked: AtomicU64::new(0),
            total_waf_detected: AtomicU64::new(0),
            total_upstream_errors: AtomicU64::new(0),
            total_pool_hits: AtomicU64::new(0),
            total_pool_dials: AtomicU64::new(0),
            total_pool_acquire_errors: AtomicU64::new(0),
            total_pool_acquire_timeouts: AtomicU64::new(0),
            total_static_hits: AtomicU64::new(0),
            total_static_misses: AtomicU64::new(0),
            total_stream_conns: AtomicU64::new(0),
            total_stream_bytes_in: AtomicU64::new(0),
            total_stream_bytes_out: AtomicU64::new(0),
            total_udp_sessions_dropped: AtomicU64::new(0),
            total_reloads_ok: AtomicU64::new(0),
            total_reloads_err: AtomicU64::new(0),
            core_down_decoy_responses: AtomicU64::new(0),
            reload_in_progress: AtomicBool::new(false),
            last_reload_error: RwLock::new(None),
            active_sites: RwLock::new(Vec::new()),
            unmatched_site: Arc::new(SiteMetrics::new("_unmatched".to_owned(), false)),
            active_stream_routes: RwLock::new(Vec::new()),
            cert_expiries: RwLock::new(Vec::new()),
            l4_backend_collectors: RwLock::new(Vec::new()),
            core_health_states: RwLock::new(Vec::new()),
            extra_prom_renderers: RwLock::new(Vec::new()),
            draining: AtomicBool::new(false),
            started_at: Instant::now(),
            last_reload_offset_secs: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Release);
    }

    #[inline]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    #[inline]
    pub fn track_http_conn(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.active_http_conns)
    }

    #[inline]
    pub fn track_https_conn(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.active_https_conns)
    }

    #[inline]
    pub fn track_stream_conn(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.active_stream_conns)
    }

    #[inline]
    pub fn track_ws_tunnel(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.active_ws_tunnels)
    }

    #[inline]
    pub fn track_pool_waiter(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.pool_waiters)
    }

    #[inline]
    pub fn track_pool_conn(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.pool_active_conns)
    }

    #[inline]
    pub fn track_pool_stream(&'static self) -> ActiveGaugeGuard {
        ActiveGaugeGuard::new(&self.pool_active_streams)
    }

    #[inline]
    pub fn record_pool_acquire_error(&self, is_timeout: bool) {
        self.total_pool_acquire_errors
            .fetch_add(1, Ordering::Relaxed);
        if is_timeout {
            self.total_pool_acquire_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increments the status-class HTTP request counter using `Ordering::Relaxed`.
    #[inline]
    pub fn record_http_status(&self, status: u16) {
        match status {
            200..=299 => {
                self.total_http_requests_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.total_http_requests_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.total_http_requests_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.total_http_requests_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Replaces the current certificate expiry map with deduplicated `(host, not_after_unix_secs)`
    /// pairs (retaining the earliest expiry when a host appears multiple times).
    pub fn set_cert_expiries(&self, mut entries: Vec<(String, i64)>) {
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        entries.dedup_by(|later, earlier| later.0 == earlier.0);
        let mut guard = self
            .cert_expiries
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = entries;
    }

    /// Returns a snapshot of `(host, not_after_unix_secs)` entries.
    pub fn cert_expiries(&self) -> Vec<(String, i64)> {
        self.cert_expiries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the pre-allocated `_unmatched` site bucket (prevents arbitrary `Host` cardinality growth).
    #[inline]
    pub fn unmatched_site(&self) -> &Arc<SiteMetrics> {
        &self.unmatched_site
    }

    #[inline]
    pub fn unmatched_site_arc(&self) -> Arc<SiteMetrics> {
        Arc::clone(&self.unmatched_site)
    }

    /// Reuses an existing `Arc<SiteMetrics>` across `SIGUSR1` reloads when `(site, tls)` matches,
    /// or allocates a new `Arc<SiteMetrics>` for newly added sites (called only at config build time).
    pub fn adopt_or_create_site_metrics(&self, site: String, tls: bool) -> Arc<SiteMetrics> {
        let guard = self
            .active_sites
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.iter().find(|s| s.site == site && s.tls == tls) {
            return Arc::clone(existing);
        }
        drop(guard);
        Arc::new(SiteMetrics::new(site, tls))
    }

    /// Commits the active generation's per-site metrics list (pruning removed sites on `SIGUSR1`).
    pub fn set_active_sites(&self, sites: Vec<Arc<SiteMetrics>>) {
        let mut deduped: Vec<Arc<SiteMetrics>> = Vec::with_capacity(sites.len());
        for s in sites {
            if !deduped.iter().any(|existing| {
                Arc::ptr_eq(existing, &s) || (existing.site == s.site && existing.tls == s.tls)
            }) {
                deduped.push(s);
            }
        }
        let mut guard = self
            .active_sites
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = deduped;
    }

    /// Snapshot of currently configured sites (plus `_unmatched` when unmatched traffic > 0).
    pub fn site_snapshots(&self) -> Vec<Arc<SiteMetrics>> {
        let mut out = self
            .active_sites
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if self.unmatched_site.has_activity() {
            out.push(Arc::clone(&self.unmatched_site));
        }
        out
    }

    /// Reuses an existing `Arc<StreamRouteMetrics>` across `SIGUSR1` reloads when `(listener, sni, mode)` matches.
    pub fn adopt_or_create_stream_route_metrics(
        &self,
        listener: String,
        sni: String,
        mode: String,
    ) -> Arc<StreamRouteMetrics> {
        let guard = self
            .active_stream_routes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard
            .iter()
            .find(|r| r.listener == listener && r.sni == sni && r.mode == mode)
        {
            return Arc::clone(existing);
        }
        drop(guard);
        Arc::new(StreamRouteMetrics::new(listener, sni, mode))
    }

    /// Commits the active generation's per-L4 stream route metrics list (pruning removed routes on `SIGUSR1`).
    pub fn set_active_stream_routes(&self, routes: Vec<Arc<StreamRouteMetrics>>) {
        let mut seen_keys = std::collections::HashSet::with_capacity(routes.len());
        let mut deduped: Vec<Arc<StreamRouteMetrics>> = Vec::with_capacity(routes.len());
        for r in routes {
            if seen_keys.insert((r.listener.clone(), r.sni.clone(), r.mode.clone())) {
                deduped.push(r);
            }
        }
        let mut guard = self
            .active_stream_routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = deduped;
    }

    pub fn stream_route_snapshots(&self) -> Vec<Arc<StreamRouteMetrics>> {
        self.active_stream_routes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replaces registered Layer 4 backend metric collectors (called on startup/reload).
    pub fn set_l4_backend_collectors(&self, collectors: Vec<L4BackendCollector>) {
        let mut guard = self
            .l4_backend_collectors
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = collectors;
    }

    pub fn l4_backend_snapshots(&self) -> Vec<L4BackendMetricsSnapshot> {
        let collectors = self
            .l4_backend_collectors
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let mut out: Vec<L4BackendMetricsSnapshot> = Vec::new();
        let mut index_by_key: std::collections::HashMap<(String, String), usize> =
            std::collections::HashMap::new();
        for c in collectors {
            for snap in c() {
                let key = (snap.listener.clone(), snap.upstream.clone());
                if let Some(&idx) = index_by_key.get(&key) {
                    let existing = &mut out[idx];
                    existing.healthy &= snap.healthy;
                    existing.active_conns = existing.active_conns.saturating_add(snap.active_conns);
                    existing.total_conns = existing.total_conns.saturating_add(snap.total_conns);
                    existing.dial_errors = existing.dial_errors.saturating_add(snap.dial_errors);
                    existing.latency_ms = existing.latency_ms.max(snap.latency_ms);
                } else {
                    index_by_key.insert(key, out.len());
                    out.push(snap);
                }
            }
        }
        out
    }

    pub fn set_core_health_states(
        &self,
        states: Vec<(String, Arc<std::sync::atomic::AtomicBool>)>,
    ) {
        let mut guard = self
            .core_health_states
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = states;
    }

    pub fn set_extra_prom_renderers(&self, renderers: Vec<ExtraMetricsRenderer>) {
        let mut guard = self
            .extra_prom_renderers
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = renderers;
    }

    #[inline]
    pub fn record_core_down_decoy_response(&self) {
        self.core_down_decoy_responses
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Marks whether a `SIGUSR1` configuration reload is currently running.
    #[inline]
    pub fn set_reload_in_progress(&self, in_progress: bool) {
        self.reload_in_progress
            .store(in_progress, Ordering::Release);
    }

    #[inline]
    pub fn is_reload_in_progress(&self) -> bool {
        self.reload_in_progress.load(Ordering::Acquire)
    }

    /// Records a successful config reload, clears any prior reload error, and resets time-since-reload.
    #[inline]
    pub fn record_reload_ok(&self) {
        self.reload_in_progress.store(false, Ordering::Release);
        *self
            .last_reload_error
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.total_reloads_ok.fetch_add(1, Ordering::Relaxed);
        self.last_reload_offset_secs
            .store(self.started_at.elapsed().as_secs(), Ordering::Relaxed);
    }

    /// Records a rejected config reload and retains the human-readable rejection reason for `/metrics`.
    pub fn record_reload_err(&self, message: impl Into<String>) {
        self.reload_in_progress.store(false, Ordering::Release);
        *self
            .last_reload_error
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(message.into());
        self.total_reloads_err.fetch_add(1, Ordering::Relaxed);
    }

    /// Seconds elapsed since this metrics instance was created.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Seconds elapsed since startup or the most recent successful config reload (`SIGUSR1`).
    pub fn since_reload_secs(&self) -> u64 {
        self.uptime_secs()
            .saturating_sub(self.last_reload_offset_secs.load(Ordering::Relaxed))
    }

    /// Renders all metrics in Prometheus text exposition format (`version=0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let now_unix = current_unix_secs();
        let active_http = self.active_http_conns.load(Ordering::Relaxed).max(0);
        let active_https = self.active_https_conns.load(Ordering::Relaxed).max(0);
        let active_stream = self.active_stream_conns.load(Ordering::Relaxed).max(0);
        let active_ws = self.active_ws_tunnels.load(Ordering::Relaxed).max(0);
        let pool_waiters = self.pool_waiters.load(Ordering::Relaxed).max(0);
        let pool_active_conns = self.pool_active_conns.load(Ordering::Relaxed).max(0);
        let pool_active_streams = self.pool_active_streams.load(Ordering::Relaxed).max(0);

        let r2xx = self.total_http_requests_2xx.load(Ordering::Relaxed);
        let r3xx = self.total_http_requests_3xx.load(Ordering::Relaxed);
        let r4xx = self.total_http_requests_4xx.load(Ordering::Relaxed);
        let r5xx = self.total_http_requests_5xx.load(Ordering::Relaxed);
        let http_in = self.total_http_bytes_in.load(Ordering::Relaxed);
        let http_out = self.total_http_bytes_out.load(Ordering::Relaxed);
        let rate_limited = self.total_rate_limited.load(Ordering::Relaxed);
        let per_ip_rejected = self.total_per_ip_rejected.load(Ordering::Relaxed);
        let waf_blocked = self.total_waf_blocked.load(Ordering::Relaxed);
        let waf_detected = self.total_waf_detected.load(Ordering::Relaxed);
        let upstream_errors = self.total_upstream_errors.load(Ordering::Relaxed);
        let pool_hits = self.total_pool_hits.load(Ordering::Relaxed);
        let pool_dials = self.total_pool_dials.load(Ordering::Relaxed);
        let pool_acquire_errors = self.total_pool_acquire_errors.load(Ordering::Relaxed);
        let pool_acquire_timeouts = self.total_pool_acquire_timeouts.load(Ordering::Relaxed);
        let static_hits = self.total_static_hits.load(Ordering::Relaxed);
        let static_misses = self.total_static_misses.load(Ordering::Relaxed);
        let stream_conns = self.total_stream_conns.load(Ordering::Relaxed);
        let stream_in = self.total_stream_bytes_in.load(Ordering::Relaxed);
        let stream_out = self.total_stream_bytes_out.load(Ordering::Relaxed);
        let reloads_ok = self.total_reloads_ok.load(Ordering::Relaxed);
        let reloads_err = self.total_reloads_err.load(Ordering::Relaxed);
        let uptime = self.uptime_secs();
        let since_reload = self.since_reload_secs();
        let open_fds = process_open_fds();
        let certs = self.cert_expiries();

        let mut out = String::with_capacity(2048 + certs.len() * 64);
        let _ = writeln!(
            out,
            "# HELP raddy_build_info Build version and git commit metadata."
        );
        let _ = writeln!(out, "# TYPE raddy_build_info gauge");
        let _ = writeln!(
            out,
            "raddy_build_info{{version=\"{}\",commit=\"{}\"}} 1",
            escape_prom_label(env!("CARGO_PKG_VERSION")),
            escape_prom_label(env!("RADDY_GIT_COMMIT"))
        );
        let _ = writeln!(
            out,
            "# HELP raddy_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE raddy_uptime_seconds gauge");
        let _ = writeln!(out, "raddy_uptime_seconds {uptime}");
        let _ = writeln!(
            out,
            "# HELP raddy_uptime_since_reload_seconds Seconds since process start or last successful config reload."
        );
        let _ = writeln!(out, "# TYPE raddy_uptime_since_reload_seconds gauge");
        let _ = writeln!(out, "raddy_uptime_since_reload_seconds {since_reload}");

        if let Some(fds) = open_fds {
            let _ = writeln!(
                out,
                "# HELP raddy_process_open_fds Number of open file descriptors."
            );
            let _ = writeln!(out, "# TYPE raddy_process_open_fds gauge");
            let _ = writeln!(out, "raddy_process_open_fds {fds}");
        }

        let _ = writeln!(
            out,
            "# HELP raddy_active_connections Currently active connections and tunnels."
        );
        let _ = writeln!(out, "# TYPE raddy_active_connections gauge");
        let _ = writeln!(
            out,
            "raddy_active_connections{{kind=\"http\"}} {active_http}"
        );
        let _ = writeln!(
            out,
            "raddy_active_connections{{kind=\"https\"}} {active_https}"
        );
        let _ = writeln!(
            out,
            "raddy_active_connections{{kind=\"stream\"}} {active_stream}"
        );
        let _ = writeln!(
            out,
            "raddy_active_connections{{kind=\"websocket\"}} {active_ws}"
        );

        let _ = writeln!(
            out,
            "# HELP raddy_http_requests_total Total HTTP responses grouped by status class."
        );
        let _ = writeln!(out, "# TYPE raddy_http_requests_total counter");
        let _ = writeln!(out, "raddy_http_requests_total{{class=\"2xx\"}} {r2xx}");
        let _ = writeln!(out, "raddy_http_requests_total{{class=\"3xx\"}} {r3xx}");
        let _ = writeln!(out, "raddy_http_requests_total{{class=\"4xx\"}} {r4xx}");
        let _ = writeln!(out, "raddy_http_requests_total{{class=\"5xx\"}} {r5xx}");

        let _ = writeln!(
            out,
            "# HELP raddy_http_bytes_in_total Total HTTP/HTTPS request bytes received."
        );
        let _ = writeln!(out, "# TYPE raddy_http_bytes_in_total counter");
        let _ = writeln!(out, "raddy_http_bytes_in_total {http_in}");

        let _ = writeln!(
            out,
            "# HELP raddy_http_bytes_out_total Total HTTP/HTTPS response bytes sent."
        );
        let _ = writeln!(out, "# TYPE raddy_http_bytes_out_total counter");
        let _ = writeln!(out, "raddy_http_bytes_out_total {http_out}");

        let _ = writeln!(
            out,
            "# HELP raddy_rate_limited_total Total HTTP requests rejected with 429."
        );
        let _ = writeln!(out, "# TYPE raddy_rate_limited_total counter");
        let _ = writeln!(out, "raddy_rate_limited_total {rate_limited}");

        let _ = writeln!(
            out,
            "# HELP raddy_per_ip_rejected_total Total connections rejected by max_connections_per_ip."
        );
        let _ = writeln!(out, "# TYPE raddy_per_ip_rejected_total counter");
        let _ = writeln!(out, "raddy_per_ip_rejected_total {per_ip_rejected}");

        let _ = writeln!(
            out,
            "# HELP raddy_waf_blocked_total Total HTTP requests blocked by WAF."
        );
        let _ = writeln!(out, "# TYPE raddy_waf_blocked_total counter");
        let _ = writeln!(out, "raddy_waf_blocked_total {waf_blocked}");

        let _ = writeln!(
            out,
            "# HELP raddy_waf_detected_total Total HTTP requests flagged by WAF in detection mode."
        );
        let _ = writeln!(out, "# TYPE raddy_waf_detected_total counter");
        let _ = writeln!(out, "raddy_waf_detected_total {waf_detected}");

        let _ = writeln!(
            out,
            "# HELP raddy_upstream_errors_total Total upstream dial or proxy errors."
        );
        let _ = writeln!(out, "# TYPE raddy_upstream_errors_total counter");
        let _ = writeln!(out, "raddy_upstream_errors_total {upstream_errors}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_hits_total Total reused upstream connections from pools."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_hits_total counter");
        let _ = writeln!(out, "raddy_pool_hits_total {pool_hits}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_dials_total Total new upstream connections dialed."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_dials_total counter");
        let _ = writeln!(out, "raddy_pool_dials_total {pool_dials}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_waiters Requests currently waiting for an upstream pool slot."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_waiters gauge");
        let _ = writeln!(out, "raddy_pool_waiters {pool_waiters}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_active_conns Currently open upstream h2c pool connections."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_active_conns gauge");
        let _ = writeln!(out, "raddy_pool_active_conns {pool_active_conns}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_active_streams Currently active upstream h2c streams across all connections."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_active_streams gauge");
        let _ = writeln!(out, "raddy_pool_active_streams {pool_active_streams}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_acquire_errors_total Total upstream pool dial or acquire failures."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_acquire_errors_total counter");
        let _ = writeln!(out, "raddy_pool_acquire_errors_total {pool_acquire_errors}");

        let _ = writeln!(
            out,
            "# HELP raddy_pool_acquire_timeouts_total Total upstream pool dial or acquire timeouts."
        );
        let _ = writeln!(out, "# TYPE raddy_pool_acquire_timeouts_total counter");
        let _ = writeln!(
            out,
            "raddy_pool_acquire_timeouts_total {pool_acquire_timeouts}"
        );

        let _ = writeln!(
            out,
            "# HELP raddy_static_cache_hits_total Total static file cache hits."
        );
        let _ = writeln!(out, "# TYPE raddy_static_cache_hits_total counter");
        let _ = writeln!(out, "raddy_static_cache_hits_total {static_hits}");

        let _ = writeln!(
            out,
            "# HELP raddy_static_cache_misses_total Total static file cache misses."
        );
        let _ = writeln!(out, "# TYPE raddy_static_cache_misses_total counter");
        let _ = writeln!(out, "raddy_static_cache_misses_total {static_misses}");

        let _ = writeln!(
            out,
            "# HELP raddy_stream_connections_total Total Layer 4 stream connections handled."
        );
        let _ = writeln!(out, "# TYPE raddy_stream_connections_total counter");
        let _ = writeln!(out, "raddy_stream_connections_total {stream_conns}");

        let _ = writeln!(
            out,
            "# HELP raddy_stream_bytes_in_total Total Layer 4 stream bytes received from clients."
        );
        let _ = writeln!(out, "# TYPE raddy_stream_bytes_in_total counter");
        let _ = writeln!(out, "raddy_stream_bytes_in_total {stream_in}");

        let _ = writeln!(
            out,
            "# HELP raddy_stream_bytes_out_total Total Layer 4 stream bytes sent to clients."
        );
        let _ = writeln!(out, "# TYPE raddy_stream_bytes_out_total counter");
        let _ = writeln!(out, "raddy_stream_bytes_out_total {stream_out}");

        let udp_dropped = self.total_udp_sessions_dropped.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# HELP raddy_udp_sessions_dropped_total Total Layer 4 UDP/QUIC sessions dropped due to max_sessions cap."
        );
        let _ = writeln!(out, "# TYPE raddy_udp_sessions_dropped_total counter");
        let _ = writeln!(out, "raddy_udp_sessions_dropped_total {udp_dropped}");

        let _ = writeln!(
            out,
            "# HELP raddy_reloads_total Total configuration reloads by outcome."
        );
        let _ = writeln!(out, "# TYPE raddy_reloads_total counter");
        let _ = writeln!(out, "raddy_reloads_total{{status=\"ok\"}} {reloads_ok}");
        let _ = writeln!(out, "raddy_reloads_total{{status=\"error\"}} {reloads_err}");

        let _ = writeln!(
            out,
            "# HELP raddy_draining_connections Active connections/tunnels currently draining during a graceful reload or SIGUSR2 binary upgrade."
        );
        let _ = writeln!(out, "# TYPE raddy_draining_connections gauge");
        let draining = self.draining_connections.load(Ordering::Relaxed).max(0)
            + self
                .inherited_draining_connections
                .load(Ordering::Relaxed)
                .max(0);
        let _ = writeln!(out, "raddy_draining_connections {draining}");

        let _ = writeln!(
            out,
            "# HELP raddy_cert_expiry_seconds Remaining lifetime in seconds until TLS certificate expiration."
        );
        let _ = writeln!(out, "# TYPE raddy_cert_expiry_seconds gauge");
        for (host, not_after) in certs {
            let remaining = not_after.saturating_sub(now_unix);
            let escaped = escape_prom_label(&host);
            let _ = writeln!(
                out,
                "raddy_cert_expiry_seconds{{host=\"{escaped}\"}} {remaining}"
            );
        }

        let sites = self.site_snapshots();
        if !sites.is_empty() {
            let _ = writeln!(
                out,
                "# HELP raddy_site_active_requests Currently in-flight HTTP/HTTPS requests per site."
            );
            let _ = writeln!(out, "# TYPE raddy_site_active_requests gauge");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let active = s.active_requests.load(Ordering::Relaxed).max(0);
                let _ = writeln!(
                    out,
                    "raddy_site_active_requests{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {active}"
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_requests_total Total HTTP/HTTPS responses per site grouped by status class."
            );
            let _ = writeln!(out, "# TYPE raddy_site_requests_total counter");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_requests_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\",class=\"2xx\"}} {}",
                    s.requests_2xx.load(Ordering::Relaxed)
                );
                let _ = writeln!(
                    out,
                    "raddy_site_requests_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\",class=\"3xx\"}} {}",
                    s.requests_3xx.load(Ordering::Relaxed)
                );
                let _ = writeln!(
                    out,
                    "raddy_site_requests_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\",class=\"4xx\"}} {}",
                    s.requests_4xx.load(Ordering::Relaxed)
                );
                let _ = writeln!(
                    out,
                    "raddy_site_requests_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\",class=\"5xx\"}} {}",
                    s.requests_5xx.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_bytes_in_total Total HTTP/HTTPS request bytes received per site."
            );
            let _ = writeln!(out, "# TYPE raddy_site_bytes_in_total counter");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_bytes_in_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {}",
                    s.bytes_in.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_bytes_out_total Total HTTP/HTTPS response bytes sent per site."
            );
            let _ = writeln!(out, "# TYPE raddy_site_bytes_out_total counter");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_bytes_out_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {}",
                    s.bytes_out.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_upstream_errors_total Total upstream errors per site."
            );
            let _ = writeln!(out, "# TYPE raddy_site_upstream_errors_total counter");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_upstream_errors_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {}",
                    s.upstream_errors.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_rate_limited_total Total rate-limited (429) requests per site."
            );
            let _ = writeln!(out, "# TYPE raddy_site_rate_limited_total counter");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_rate_limited_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {}",
                    s.rate_limited.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_waf_blocked_total Total WAF-blocked requests per site."
            );
            let _ = writeln!(out, "# TYPE raddy_site_waf_blocked_total counter");
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_waf_blocked_total{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {}",
                    s.waf_blocked.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_request_duration_microseconds_sum Cumulative request duration in microseconds per site."
            );
            let _ = writeln!(
                out,
                "# TYPE raddy_site_request_duration_microseconds_sum counter"
            );
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let _ = writeln!(
                    out,
                    "raddy_site_request_duration_microseconds_sum{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {}",
                    s.duration_micros_sum.load(Ordering::Relaxed)
                );
            }

            let _ = writeln!(
                out,
                "# HELP raddy_site_request_duration_milliseconds Request latency histogram in milliseconds per site."
            );
            let _ = writeln!(
                out,
                "# TYPE raddy_site_request_duration_milliseconds histogram"
            );
            for s in &sites {
                let site_lbl = escape_prom_label(&s.site);
                let tls_lbl = if s.tls { "true" } else { "false" };
                let b1 = s.latency_buckets_ms.le_1.load(Ordering::Relaxed);
                let b5 = b1 + s.latency_buckets_ms.le_5.load(Ordering::Relaxed);
                let b25 = b5 + s.latency_buckets_ms.le_25.load(Ordering::Relaxed);
                let b100 = b25 + s.latency_buckets_ms.le_100.load(Ordering::Relaxed);
                let b500 = b100 + s.latency_buckets_ms.le_500.load(Ordering::Relaxed);
                let b2000 = b500 + s.latency_buckets_ms.le_2000.load(Ordering::Relaxed);
                let binf = b2000 + s.latency_buckets_ms.gt_2000.load(Ordering::Relaxed);
                let sum_ms = s.duration_micros_sum.load(Ordering::Relaxed) as f64 / 1000.0;
                let count = s.duration_count.load(Ordering::Relaxed).max(binf);
                for (le, val) in [
                    ("1", b1),
                    ("5", b5),
                    ("25", b25),
                    ("100", b100),
                    ("500", b500),
                    ("2000", b2000),
                    ("+Inf", binf),
                ] {
                    let _ = writeln!(
                        out,
                        "raddy_site_request_duration_milliseconds_bucket{{site=\"{site_lbl}\",tls=\"{tls_lbl}\",le=\"{le}\"}} {val}"
                    );
                }
                let _ = writeln!(
                    out,
                    "raddy_site_request_duration_milliseconds_sum{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {sum_ms:.3}"
                );
                let _ = writeln!(
                    out,
                    "raddy_site_request_duration_milliseconds_count{{site=\"{site_lbl}\",tls=\"{tls_lbl}\"}} {count}"
                );
            }
        }

        let stream_routes = self.stream_route_snapshots();
        if !stream_routes.is_empty() {
            let _ = writeln!(
                out,
                "# HELP raddy_stream_route_active_connections Currently active Layer 4 connections per route."
            );
            let _ = writeln!(out, "# TYPE raddy_stream_route_active_connections gauge");
            for r in &stream_routes {
                let _ = writeln!(
                    out,
                    "raddy_stream_route_active_connections{{listener=\"{}\",sni=\"{}\",mode=\"{}\"}} {}",
                    escape_prom_label(&r.listener),
                    escape_prom_label(&r.sni),
                    escape_prom_label(&r.mode),
                    r.active_conns.load(Ordering::Relaxed).max(0)
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_stream_route_connections_total Total Layer 4 connections handled per route."
            );
            let _ = writeln!(out, "# TYPE raddy_stream_route_connections_total counter");
            for r in &stream_routes {
                let _ = writeln!(
                    out,
                    "raddy_stream_route_connections_total{{listener=\"{}\",sni=\"{}\",mode=\"{}\"}} {}",
                    escape_prom_label(&r.listener),
                    escape_prom_label(&r.sni),
                    escape_prom_label(&r.mode),
                    r.total_conns.load(Ordering::Relaxed)
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_stream_route_bytes_in_total Total Layer 4 client-to-upstream bytes per route."
            );
            let _ = writeln!(out, "# TYPE raddy_stream_route_bytes_in_total counter");
            for r in &stream_routes {
                let _ = writeln!(
                    out,
                    "raddy_stream_route_bytes_in_total{{listener=\"{}\",sni=\"{}\",mode=\"{}\"}} {}",
                    escape_prom_label(&r.listener),
                    escape_prom_label(&r.sni),
                    escape_prom_label(&r.mode),
                    r.bytes_in.load(Ordering::Relaxed)
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_stream_route_bytes_out_total Total Layer 4 upstream-to-client bytes per route."
            );
            let _ = writeln!(out, "# TYPE raddy_stream_route_bytes_out_total counter");
            for r in &stream_routes {
                let _ = writeln!(
                    out,
                    "raddy_stream_route_bytes_out_total{{listener=\"{}\",sni=\"{}\",mode=\"{}\"}} {}",
                    escape_prom_label(&r.listener),
                    escape_prom_label(&r.sni),
                    escape_prom_label(&r.mode),
                    r.bytes_out.load(Ordering::Relaxed)
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_stream_route_dial_errors_total Total Layer 4 upstream dial errors per route."
            );
            let _ = writeln!(out, "# TYPE raddy_stream_route_dial_errors_total counter");
            for r in &stream_routes {
                let _ = writeln!(
                    out,
                    "raddy_stream_route_dial_errors_total{{listener=\"{}\",sni=\"{}\",mode=\"{}\"}} {}",
                    escape_prom_label(&r.listener),
                    escape_prom_label(&r.sni),
                    escape_prom_label(&r.mode),
                    r.dial_errors.load(Ordering::Relaxed)
                );
            }
        }

        let l4_backends = self.l4_backend_snapshots();
        if !l4_backends.is_empty() {
            let _ = writeln!(
                out,
                "# HELP raddy_l4_backend_healthy Layer 4 backend health state (1=healthy, 0=unhealthy)."
            );
            let _ = writeln!(out, "# TYPE raddy_l4_backend_healthy gauge");
            for b in &l4_backends {
                let _ = writeln!(
                    out,
                    "raddy_l4_backend_healthy{{listener=\"{}\",upstream=\"{}\"}} {}",
                    escape_prom_label(&b.listener),
                    escape_prom_label(&b.upstream),
                    u8::from(b.healthy)
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_l4_backend_active_connections Currently active Layer 4 connections per backend."
            );
            let _ = writeln!(out, "# TYPE raddy_l4_backend_active_connections gauge");
            for b in &l4_backends {
                let _ = writeln!(
                    out,
                    "raddy_l4_backend_active_connections{{listener=\"{}\",upstream=\"{}\"}} {}",
                    escape_prom_label(&b.listener),
                    escape_prom_label(&b.upstream),
                    b.active_conns
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_l4_backend_connections_total Total Layer 4 connections routed to each backend."
            );
            let _ = writeln!(out, "# TYPE raddy_l4_backend_connections_total counter");
            for b in &l4_backends {
                let _ = writeln!(
                    out,
                    "raddy_l4_backend_connections_total{{listener=\"{}\",upstream=\"{}\"}} {}",
                    escape_prom_label(&b.listener),
                    escape_prom_label(&b.upstream),
                    b.total_conns
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_l4_backend_dial_errors_total Total Layer 4 backend dial/probe failures."
            );
            let _ = writeln!(out, "# TYPE raddy_l4_backend_dial_errors_total counter");
            for b in &l4_backends {
                let _ = writeln!(
                    out,
                    "raddy_l4_backend_dial_errors_total{{listener=\"{}\",upstream=\"{}\"}} {}",
                    escape_prom_label(&b.listener),
                    escape_prom_label(&b.upstream),
                    b.dial_errors
                );
            }
            let _ = writeln!(
                out,
                "# HELP raddy_l4_backend_latency_ms Smoothed EWMA connect/probe latency in milliseconds per Layer 4 backend."
            );
            let _ = writeln!(out, "# TYPE raddy_l4_backend_latency_ms gauge");
            for b in &l4_backends {
                let _ = writeln!(
                    out,
                    "raddy_l4_backend_latency_ms{{listener=\"{}\",upstream=\"{}\"}} {:.3}",
                    escape_prom_label(&b.listener),
                    escape_prom_label(&b.upstream),
                    b.latency_ms
                );
            }
        }

        crate::blocking_telemetry::global().render_prometheus(&mut out);
        crate::client_reports::global().render_prometheus(&mut out);
        crate::shaping::global_telemetry().render_prometheus(&mut out);
        crate::mesh::MeshMetrics::global().render_prometheus(&mut out);
        crate::probe_detector::ProbeDetector::global().render_prometheus(&mut out);
        crate::bridge_probe::BridgeProbeMetrics::global().render_prometheus(&mut out);

        let core_states = self
            .core_health_states
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !core_states.is_empty() {
            let mut dedup_core: Vec<(String, bool)> = Vec::with_capacity(core_states.len());
            let mut core_idx: std::collections::HashMap<String, usize> =
                std::collections::HashMap::with_capacity(core_states.len());
            for (upstream, flag) in &core_states {
                let is_healthy = flag.load(Ordering::Acquire);
                if let Some(&idx) = core_idx.get(upstream) {
                    dedup_core[idx].1 &= is_healthy;
                } else {
                    core_idx.insert(upstream.clone(), dedup_core.len());
                    dedup_core.push((upstream.clone(), is_healthy));
                }
            }
            let _ = writeln!(
                out,
                "# HELP raddy_core_healthy Core h2c upstream liveness state (1=healthy, 0=unhealthy)."
            );
            let _ = writeln!(out, "# TYPE raddy_core_healthy gauge");
            for (upstream, healthy) in &dedup_core {
                let _ = writeln!(
                    out,
                    "raddy_core_healthy{{upstream=\"{}\"}} {}",
                    escape_prom_label(upstream),
                    u8::from(*healthy)
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP raddy_core_down_decoy_responses_total Total decoy responses served while core was unhealthy."
        );
        let _ = writeln!(out, "# TYPE raddy_core_down_decoy_responses_total counter");
        let _ = writeln!(
            out,
            "raddy_core_down_decoy_responses_total {}",
            self.core_down_decoy_responses.load(Ordering::Relaxed)
        );

        let extra_renderers = self
            .extra_prom_renderers
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for renderer in extra_renderers {
            renderer(&mut out);
        }

        out
    }

    /// Renders all metrics as a JSON document.
    pub fn render_json(&self) -> String {
        let now_unix = current_unix_secs();
        let certs: serde_json::Map<String, serde_json::Value> = self
            .cert_expiries()
            .into_iter()
            .map(|(host, not_after)| {
                (
                    host,
                    serde_json::Value::from(not_after.saturating_sub(now_unix)),
                )
            })
            .collect();
        let sites: Vec<serde_json::Value> = self
            .site_snapshots()
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "site": s.site,
                    "tls": s.tls,
                    "active_requests": s.active_requests.load(Ordering::Relaxed).max(0),
                    "requests": {
                        "2xx": s.requests_2xx.load(Ordering::Relaxed),
                        "3xx": s.requests_3xx.load(Ordering::Relaxed),
                        "4xx": s.requests_4xx.load(Ordering::Relaxed),
                        "5xx": s.requests_5xx.load(Ordering::Relaxed),
                    },
                    "bytes_in": s.bytes_in.load(Ordering::Relaxed),
                    "bytes_out": s.bytes_out.load(Ordering::Relaxed),
                    "upstream_errors": s.upstream_errors.load(Ordering::Relaxed),
                    "rate_limited": s.rate_limited.load(Ordering::Relaxed),
                    "waf_blocked": s.waf_blocked.load(Ordering::Relaxed),
                    "duration_micros_sum": s.duration_micros_sum.load(Ordering::Relaxed),
                    "duration_count": s.duration_count.load(Ordering::Relaxed),
                    "latency_buckets_ms": {
                        "le_1": s.latency_buckets_ms.le_1.load(Ordering::Relaxed),
                        "le_5": s.latency_buckets_ms.le_5.load(Ordering::Relaxed),
                        "le_25": s.latency_buckets_ms.le_25.load(Ordering::Relaxed),
                        "le_100": s.latency_buckets_ms.le_100.load(Ordering::Relaxed),
                        "le_500": s.latency_buckets_ms.le_500.load(Ordering::Relaxed),
                        "le_2000": s.latency_buckets_ms.le_2000.load(Ordering::Relaxed),
                        "gt_2000": s.latency_buckets_ms.gt_2000.load(Ordering::Relaxed),
                    },
                })
            })
            .collect();
        let streams: Vec<serde_json::Value> = self
            .stream_route_snapshots()
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "listener": r.listener,
                    "sni": r.sni,
                    "mode": r.mode,
                    "active_conns": r.active_conns.load(Ordering::Relaxed).max(0) as u64,
                    "total_conns": r.total_conns.load(Ordering::Relaxed),
                    "bytes_in": r.bytes_in.load(Ordering::Relaxed),
                    "bytes_out": r.bytes_out.load(Ordering::Relaxed),
                    "dial_errors": r.dial_errors.load(Ordering::Relaxed),
                })
            })
            .collect();
        let l4_backends: Vec<serde_json::Value> = self
            .l4_backend_snapshots()
            .into_iter()
            .map(|b| {
                serde_json::json!({
                    "listener": b.listener,
                    "upstream": b.upstream,
                    "healthy": b.healthy,
                    "active_conns": b.active_conns,
                    "total_conns": b.total_conns,
                    "dial_errors": b.dial_errors,
                    "latency_ms": (b.latency_ms * 1000.0).round() / 1000.0,
                })
            })
            .collect();
        let value = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "commit": env!("RADDY_GIT_COMMIT"),
            "uptime_seconds": self.uptime_secs(),
            "since_reload_seconds": self.since_reload_secs(),
            "open_fds": process_open_fds(),
            "active_connections": {
                "http": self.active_http_conns.load(Ordering::Relaxed).max(0),
                "https": self.active_https_conns.load(Ordering::Relaxed).max(0),
                "stream": self.active_stream_conns.load(Ordering::Relaxed).max(0),
                "websocket": self.active_ws_tunnels.load(Ordering::Relaxed).max(0),
            },
            "draining_connections": self.draining_connections.load(Ordering::Relaxed).max(0)
                + self
                    .inherited_draining_connections
                    .load(Ordering::Relaxed)
                    .max(0),
            "http_requests": {
                "2xx": self.total_http_requests_2xx.load(Ordering::Relaxed),
                "3xx": self.total_http_requests_3xx.load(Ordering::Relaxed),
                "4xx": self.total_http_requests_4xx.load(Ordering::Relaxed),
                "5xx": self.total_http_requests_5xx.load(Ordering::Relaxed),
            },
            "http_bytes_in_total": self.total_http_bytes_in.load(Ordering::Relaxed),
            "http_bytes_out_total": self.total_http_bytes_out.load(Ordering::Relaxed),
            "rate_limited_total": self.total_rate_limited.load(Ordering::Relaxed),
            "per_ip_rejected_total": self.total_per_ip_rejected.load(Ordering::Relaxed),
            "waf_blocked_total": self.total_waf_blocked.load(Ordering::Relaxed),
            "waf_detected_total": self.total_waf_detected.load(Ordering::Relaxed),
            "upstream_errors_total": self.total_upstream_errors.load(Ordering::Relaxed),
            "pool": {
                "hits": self.total_pool_hits.load(Ordering::Relaxed),
                "dials": self.total_pool_dials.load(Ordering::Relaxed),
                "waiters": self.pool_waiters.load(Ordering::Relaxed).max(0),
                "active_conns": self.pool_active_conns.load(Ordering::Relaxed).max(0),
                "active_streams": self.pool_active_streams.load(Ordering::Relaxed).max(0),
                "acquire_errors": self.total_pool_acquire_errors.load(Ordering::Relaxed),
                "acquire_timeouts": self.total_pool_acquire_timeouts.load(Ordering::Relaxed),
            },
            "static_cache": {
                "hits": self.total_static_hits.load(Ordering::Relaxed),
                "misses": self.total_static_misses.load(Ordering::Relaxed),
            },
            "stream": {
                "connections": self.total_stream_conns.load(Ordering::Relaxed),
                "bytes_in": self.total_stream_bytes_in.load(Ordering::Relaxed),
                "bytes_out": self.total_stream_bytes_out.load(Ordering::Relaxed),
                "udp_sessions_dropped": self.total_udp_sessions_dropped.load(Ordering::Relaxed),
            },
            "udp_sessions_dropped_total": self.total_udp_sessions_dropped.load(Ordering::Relaxed),
            "reloads": {
                "ok": self.total_reloads_ok.load(Ordering::Relaxed),
                "error": self.total_reloads_err.load(Ordering::Relaxed),
                "in_progress": self.is_reload_in_progress(),
                "last_error": self
                    .last_reload_error
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            },
            "core_down_decoy_responses_total": self.core_down_decoy_responses.load(Ordering::Relaxed),
            "probe_masked_subnets": crate::probe_detector::ProbeDetector::global().masked_subnets_count(),
            "cert_expiry_seconds": certs,
            "sites": sites,
            "streams": streams,
            "l4_backends": l4_backends,
        });
        value.to_string()
    }
}

/// Serves minimal HTTP/1.1 `/metrics`, `/metrics?format=json`, `/healthz`, and `/readyz` endpoints
/// from [`global()`] until `stop` is cancelled.
pub async fn serve_metrics_listener(listener: TcpListener, stop: CancellationToken) {
    serve_metrics_listener_with(
        Arc::new(listener),
        stop,
        CancellationToken::new(),
        CancellationToken::new(),
        global(),
    )
    .await;
}

pub async fn serve_metrics_listener_arc(listener: Arc<TcpListener>, stop: CancellationToken) {
    serve_metrics_listener_with(
        listener,
        stop,
        CancellationToken::new(),
        CancellationToken::new(),
        global(),
    )
    .await;
}

pub async fn serve_metrics_listener_arc_with_drain(
    listener: Arc<TcpListener>,
    stop: CancellationToken,
    drain: CancellationToken,
    h2_drain: CancellationToken,
) {
    serve_metrics_listener_with(listener, stop, drain, h2_drain, global()).await;
}

/// Device + inode identity of a bound Unix metrics socket, used to ensure cleanup
/// only unlinks the exact socket inode created by this listener.
#[cfg(unix)]
pub type UnixSocketIdentity = (u64, u64);

/// Canonicalizes the parent directory of a Unix socket path so symlink aliases
/// (e.g. `/var/run/raddy.sock` vs `/run/raddy.sock`) compare equal.
#[cfg(unix)]
pub fn canonicalize_unix_metrics_path(path: &std::path::Path) -> std::path::PathBuf {
    crate::config::canonicalize_unix_socket_path(path)
}

/// Binds a Unix domain socket for the metrics/health listener with `0660` permissions.
#[cfg(unix)]
pub fn bind_unix_metrics_listener(
    path: &std::path::Path,
) -> anyhow::Result<(tokio::net::UnixListener, UnixSocketIdentity)> {
    bind_unix_listener_with_mode(path, 0o660, "metrics_addr", "metrics socket")
}

/// Non-blockingly probes an existing filesystem Unix domain socket via `AF_UNIX` `SOCK_STREAM`.
///
/// Returns:
/// - `Ok(true)` if the socket is stale (`ECONNREFUSED`),
/// - `Ok(false)` if the socket path disappeared concurrently (`ENOENT`),
/// - `Err(...)` if an active listener owns the socket (`0`, `EINPROGRESS`, `EAGAIN`/`EWOULDBLOCK`)
///   or another OS error prevented probing.
#[cfg(unix)]
fn probe_existing_unix_socket(path: &std::path::Path, label: &str) -> anyhow::Result<bool> {
    use std::os::unix::{
        ffi::OsStrExt,
        io::{AsRawFd, FromRawFd, OwnedFd},
    };

    let path_bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path_bytes.is_empty() || path_bytes.contains(&0) || path_bytes.len() >= addr.sun_path.len() {
        anyhow::bail!(
            "could not probe existing {label} {}: socket path is invalid or exceeds sun_path limit",
            path.display()
        );
    }
    // SAFETY: `c_char` and `u8` are both 1-byte types, and `path_bytes.len() < addr.sun_path.len()`
    // leaves the trailing zero byte intact.
    unsafe {
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            path_bytes.len(),
        );
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    let probe_fd = {
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("could not probe existing {label} {}: {err}", path.display());
        }
        unsafe { OwnedFd::from_raw_fd(raw) }
    };

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    let probe_fd = {
        let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if raw < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("could not probe existing {label} {}: {err}", path.display());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        unsafe {
            if libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("could not probe existing {label} {}: {err}", path.display());
            }
            let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
            {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("could not probe existing {label} {}: {err}", path.display());
            }
        }
        owned
    };

    let rc = unsafe {
        libc::connect(
            probe_fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc == 0 {
        drop(probe_fd);
        anyhow::bail!(
            "{label} {} is already in use by another process",
            path.display()
        );
    }
    let err = std::io::Error::last_os_error();
    drop(probe_fd);
    match err.raw_os_error() {
        Some(code)
            if code == libc::EINPROGRESS || code == libc::EAGAIN || code == libc::EWOULDBLOCK =>
        {
            anyhow::bail!(
                "{label} {} is already in use by another process",
                path.display()
            );
        }
        Some(libc::ECONNREFUSED) => Ok(true),
        Some(libc::ENOENT) => Ok(false),
        _ => anyhow::bail!("could not probe existing {label} {}: {err}", path.display()),
    }
}

/// Binds a Unix domain socket listener with explicit octal `mode` permissions (`0001..=0777`).
///
/// - Refuses to overwrite non-socket files, symlinks, or directories.
/// - Probes any existing socket via non-blocking `connect` and refuses to hijack an active listener.
/// - Creates the socket inside a private `0700` staging directory, sets `mode`, and
///   atomically `rename`s it into place so the socket never exists at `path` with looser
///   permissions (falling back to direct bind only if the staging path exceeds `sun_path`).
#[cfg(unix)]
pub fn bind_unix_listener_with_mode(
    path: &std::path::Path,
    mode: u32,
    kind: &str,
    label: &str,
) -> anyhow::Result<(tokio::net::UnixListener, UnixSocketIdentity)> {
    use std::{
        io::ErrorKind,
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        },
        sync::atomic::AtomicU64,
    };

    static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);
    let perm_mode = mode & 0o777;

    let mut had_stale_socket = false;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                anyhow::bail!(
                    "refusing to replace non-socket path {} for {kind}",
                    path.display()
                );
            }
            had_stale_socket = probe_existing_unix_socket(path, label)?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            anyhow::bail!("could not inspect {label} path {}: {err}", path.display());
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let max_sun = crate::config::unix_sun_path_max_len();

    // Fast, TOCTOU-free path: bind inside a private 0700 directory, chmod `perm_mode`, then rename.
    let mut stage_dir = None;
    for _ in 0..8 {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate_dir = parent.join(format!(".r{}-{seq}", std::process::id()));
        let candidate_sock = candidate_dir.join("s");
        if candidate_sock.as_os_str().as_bytes().len() > max_sun {
            break;
        }
        match std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&candidate_dir)
        {
            Ok(()) => {
                stage_dir = Some((candidate_dir, candidate_sock));
                break;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => break,
        }
    }

    if let Some((dir, tmp_sock)) = stage_dir {
        let bind_res = (|| -> anyhow::Result<(tokio::net::UnixListener, UnixSocketIdentity)> {
            let listener = tokio::net::UnixListener::bind(&tmp_sock).map_err(|err| {
                anyhow::anyhow!("could not bind {label} {}: {err}", path.display())
            })?;
            std::fs::set_permissions(&tmp_sock, std::fs::Permissions::from_mode(perm_mode))
                .map_err(|err| {
                    anyhow::anyhow!(
                        "could not set {perm_mode:04o} permissions on {label} {}: {err}",
                        path.display()
                    )
                })?;
            let meta = std::fs::symlink_metadata(&tmp_sock).map_err(|err| {
                anyhow::anyhow!("could not stat {label} {}: {err}", path.display())
            })?;
            let id = (meta.dev(), meta.ino());
            std::fs::rename(&tmp_sock, path).map_err(|err| {
                anyhow::anyhow!("could not place {label} at {}: {err}", path.display())
            })?;
            Ok((listener, id))
        })();
        if bind_res.is_err() {
            let _ = std::fs::remove_file(&tmp_sock);
        }
        let _ = std::fs::remove_dir(&dir);
        return bind_res;
    }

    // Fallback when `parent` is near the OS `sun_path` limit: remove stale socket, bind directly.
    if had_stale_socket {
        std::fs::remove_file(path).map_err(|err| {
            anyhow::anyhow!("could not remove stale {label} {}: {err}", path.display())
        })?;
    }
    let listener = tokio::net::UnixListener::bind(path)
        .map_err(|err| anyhow::anyhow!("could not bind {label} {}: {err}", path.display()))?;
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        let _ = std::fs::remove_file(path);
        anyhow::anyhow!("could not stat {label} {}: {err}", path.display())
    })?;
    if !meta.file_type().is_socket() {
        drop(listener);
        anyhow::bail!(
            "{label} path {} changed to non-socket during bind",
            path.display()
        );
    }
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(perm_mode)) {
        drop(listener);
        let _ = std::fs::remove_file(path);
        anyhow::bail!(
            "could not set {perm_mode:04o} permissions on {label} {}: {err}",
            path.display()
        );
    }
    Ok((listener, (meta.dev(), meta.ino())))
}

/// Removes a Unix domain socket created for `metrics_addr` if it is still a socket
/// (and matches `expected_id` when provided).
#[cfg(unix)]
pub fn cleanup_unix_metrics_socket(
    path: &std::path::Path,
    expected_id: Option<UnixSocketIdentity>,
) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
        && expected_id.is_none_or(|id| (meta.dev(), meta.ino()) == id)
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Serves minimal HTTP/1.1 `/metrics`, `/metrics?format=json`, `/healthz`, and `/readyz` endpoints
/// over a Unix domain socket listener until `stop` is cancelled.
#[cfg(unix)]
pub async fn serve_unix_metrics_listener_arc(
    listener: Arc<tokio::net::UnixListener>,
    stop: CancellationToken,
) {
    serve_unix_metrics_listener_with(
        listener,
        stop,
        CancellationToken::new(),
        CancellationToken::new(),
        global(),
    )
    .await;
}

#[cfg(unix)]
pub async fn serve_unix_metrics_listener_arc_with_drain(
    listener: Arc<tokio::net::UnixListener>,
    stop: CancellationToken,
    drain: CancellationToken,
    h2_drain: CancellationToken,
) {
    serve_unix_metrics_listener_with(listener, stop, drain, h2_drain, global()).await;
}

#[cfg(unix)]
async fn serve_unix_metrics_listener_with(
    listener: Arc<tokio::net::UnixListener>,
    stop: CancellationToken,
    drain: CancellationToken,
    h2_drain: CancellationToken,
    metrics: &'static Metrics,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
    loop {
        let stream = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let is_draining = drain.is_cancelled() || h2_drain.is_cancelled() || metrics.is_draining();
        tokio::spawn(async move {
            let _permit = permit;
            let _ =
                tokio::time::timeout(SCRAPE_TIMEOUT, handle_scrape(stream, metrics, is_draining))
                    .await;
        });
    }
}

async fn serve_metrics_listener_with(
    listener: Arc<TcpListener>,
    stop: CancellationToken,
    drain: CancellationToken,
    h2_drain: CancellationToken,
    metrics: &'static Metrics,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
    loop {
        let stream = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let is_draining = drain.is_cancelled() || h2_drain.is_cancelled() || metrics.is_draining();
        tokio::spawn(async move {
            let _permit = permit;
            let _ =
                tokio::time::timeout(SCRAPE_TIMEOUT, handle_scrape(stream, metrics, is_draining))
                    .await;
        });
    }
}

async fn handle_scrape<S>(mut stream: S, metrics: &'static Metrics, is_draining: bool)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; MAX_SCRAPE_REQUEST_BYTES];
    let mut len = 0usize;
    let header_end = loop {
        if len >= buf.len() {
            let head_hint = buf[..len].starts_with(b"HEAD ");
            let _ = write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                "",
                b"request header too large\n",
                head_hint,
            )
            .await;
            return;
        }
        let n = match stream.read(&mut buf[len..]).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        len += n;
        if let Some(pos) = find_header_end(&buf[..len]) {
            break pos;
        }
    };

    let head_hint = buf[..header_end].starts_with(b"HEAD ");
    let Ok(head) = std::str::from_utf8(&buf[..header_end]) else {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            "",
            b"bad request\n",
            head_hint,
        )
        .await;
        return;
    };
    let Some(first_line) = head.lines().next().filter(|line| !line.is_empty()) else {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            "",
            b"bad request\n",
            head_hint,
        )
        .await;
        return;
    };
    let mut parts = first_line.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            "",
            b"bad request\n",
            head_hint,
        )
        .await;
        return;
    };
    if method.is_empty()
        || target.is_empty()
        || parts.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            "",
            b"bad request\n",
            head_hint,
        )
        .await;
        return;
    }
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            let _ = write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                "Allow: GET, HEAD\r\n",
                b"method not allowed\n",
                false,
            )
            .await;
            return;
        }
    };

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/metrics" => {
            let wants_json = query.split('&').any(|param| param == "format=json");
            let rendered = tokio::task::spawn_blocking(move || {
                if wants_json {
                    metrics.render_json()
                } else {
                    metrics.render_prometheus()
                }
            })
            .await;
            let Ok(body) = rendered else {
                let _ = write_http_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain; charset=utf-8",
                    "",
                    b"metrics render error\n",
                    head_only,
                )
                .await;
                return;
            };
            let content_type = if wants_json {
                "application/json"
            } else {
                "text/plain; version=0.0.4; charset=utf-8"
            };
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                content_type,
                "",
                body.as_bytes(),
                head_only,
            )
            .await;
        }
        "/healthz" => {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                "",
                b"ok\n",
                head_only,
            )
            .await;
        }
        "/readyz" => {
            let (status, body): (&str, &[u8]) = if is_draining {
                ("503 Service Unavailable", b"draining\n")
            } else {
                ("200 OK", b"ready\n")
            };
            let _ = write_http_response(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                "",
                body,
                head_only,
            )
            .await;
        }
        "/debug/failed-hellos" => {
            let rendered = tokio::task::spawn_blocking(|| {
                crate::blocking_telemetry::global().failed_hellos_json()
            })
            .await;
            let Ok(body) = rendered else {
                let _ = write_http_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain; charset=utf-8",
                    "",
                    b"debug render error\n",
                    head_only,
                )
                .await;
                return;
            };
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                "",
                body.as_bytes(),
                head_only,
            )
            .await;
        }
        "/debug/blocking" => {
            let rendered = tokio::task::spawn_blocking(|| {
                crate::blocking_telemetry::global().subnet_summary_json()
            })
            .await;
            let Ok(body) = rendered else {
                let _ = write_http_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain; charset=utf-8",
                    "",
                    b"debug render error\n",
                    head_only,
                )
                .await;
                return;
            };
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                "",
                body.as_bytes(),
                head_only,
            )
            .await;
        }
        _ => {
            let _ = write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "",
                b"not found\n",
                head_only,
            )
            .await;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    match (
        buf.windows(4).position(|window| window == b"\r\n\r\n"),
        buf.windows(2).position(|window| window == b"\n\n"),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

async fn write_http_response<S>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let header = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body).await?;
    }
    let _ = stream.shutdown().await;
    Ok(())
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn escape_prom_label(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => {}
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn process_open_fds() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|entries| (entries.count() as u64).saturating_sub(1))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;

    use super::*;

    #[test]
    fn renders_prometheus_and_json_with_counters_and_cert_expiries() {
        let metrics = Metrics::new();
        metrics.active_http_conns.store(3, Ordering::Relaxed);
        metrics.active_https_conns.store(7, Ordering::Relaxed);
        metrics.active_stream_conns.store(2, Ordering::Relaxed);
        metrics.active_ws_tunnels.store(11, Ordering::Relaxed);
        metrics.record_http_status(200);
        metrics.record_http_status(301);
        metrics.record_http_status(404);
        metrics.record_http_status(502);
        metrics.total_rate_limited.fetch_add(4, Ordering::Relaxed);
        metrics
            .total_per_ip_rejected
            .fetch_add(2, Ordering::Relaxed);
        metrics.total_waf_blocked.fetch_add(5, Ordering::Relaxed);
        metrics.total_waf_detected.fetch_add(3, Ordering::Relaxed);
        metrics
            .total_upstream_errors
            .fetch_add(1, Ordering::Relaxed);
        metrics.total_pool_hits.fetch_add(9, Ordering::Relaxed);
        metrics.total_pool_dials.fetch_add(5, Ordering::Relaxed);
        metrics.total_static_hits.fetch_add(12, Ordering::Relaxed);
        metrics.total_static_misses.fetch_add(3, Ordering::Relaxed);
        metrics.total_stream_conns.fetch_add(6, Ordering::Relaxed);
        metrics
            .total_stream_bytes_in
            .fetch_add(1024, Ordering::Relaxed);
        metrics
            .total_stream_bytes_out
            .fetch_add(2048, Ordering::Relaxed);
        metrics.total_reloads_ok.fetch_add(2, Ordering::Relaxed);
        metrics.total_reloads_err.fetch_add(1, Ordering::Relaxed);
        let future = current_unix_secs() + 3600;
        metrics.set_cert_expiries(vec![
            ("b.example.com".to_owned(), future + 500),
            ("b.example.com".to_owned(), future),
            ("a\"quoted\r\nline\\x.example.com".to_owned(), future),
        ]);
        assert_eq!(metrics.cert_expiries().len(), 2);
        assert_eq!(
            metrics
                .cert_expiries()
                .iter()
                .find(|(h, _)| h == "b.example.com")
                .unwrap()
                .1,
            future
        );

        let prom = metrics.render_prometheus();
        assert!(prom.contains("raddy_active_connections{kind=\"http\"} 3\n"));
        assert!(prom.contains("raddy_active_connections{kind=\"https\"} 7\n"));
        assert!(prom.contains("raddy_active_connections{kind=\"stream\"} 2\n"));
        assert!(prom.contains("raddy_active_connections{kind=\"websocket\"} 11\n"));
        assert!(prom.contains("raddy_http_requests_total{class=\"2xx\"} 1\n"));
        assert!(prom.contains("raddy_http_requests_total{class=\"3xx\"} 1\n"));
        assert!(prom.contains("raddy_http_requests_total{class=\"4xx\"} 1\n"));
        assert!(prom.contains("raddy_http_requests_total{class=\"5xx\"} 1\n"));
        assert!(prom.contains("raddy_rate_limited_total 4\n"));
        assert!(prom.contains("raddy_per_ip_rejected_total 2\n"));
        assert!(prom.contains("raddy_waf_blocked_total 5\n"));
        assert!(prom.contains("raddy_waf_detected_total 3\n"));
        assert!(prom.contains("raddy_upstream_errors_total 1\n"));
        assert!(prom.contains("raddy_pool_hits_total 9\n"));
        assert!(prom.contains("raddy_pool_dials_total 5\n"));
        assert!(prom.contains("raddy_static_cache_hits_total 12\n"));
        assert!(prom.contains("raddy_static_cache_misses_total 3\n"));
        assert!(prom.contains("raddy_stream_connections_total 6\n"));
        assert!(prom.contains("raddy_stream_bytes_in_total 1024\n"));
        assert!(prom.contains("raddy_stream_bytes_out_total 2048\n"));
        assert!(prom.contains("raddy_reloads_total{status=\"ok\"} 2\n"));
        assert!(prom.contains("raddy_reloads_total{status=\"error\"} 1\n"));
        assert!(
            prom.contains(
                "raddy_cert_expiry_seconds{host=\"a\\\"quoted\\nline\\\\x.example.com\"}"
            )
        );
        assert!(!prom.contains("\\r"));
        assert!(!prom.contains('\r'));
        assert!(prom.contains("raddy_cert_expiry_seconds{host=\"b.example.com\"}"));

        let parsed: serde_json::Value = serde_json::from_str(&metrics.render_json()).unwrap();
        assert_eq!(parsed["active_connections"]["websocket"], 11);
        assert_eq!(parsed["http_requests"]["2xx"], 1);
        assert_eq!(parsed["rate_limited_total"], 4);
        assert_eq!(parsed["waf_blocked_total"], 5);
        assert_eq!(parsed["waf_detected_total"], 3);
        assert_eq!(parsed["stream"]["bytes_out"], 2048);
        assert_eq!(parsed["reloads"]["ok"], 2);
        let remaining = parsed["cert_expiry_seconds"]["b.example.com"]
            .as_i64()
            .unwrap();
        assert!((3590..=3605).contains(&remaining), "{remaining}");
    }

    #[tokio::test]
    async fn metrics_listener_serves_prometheus_json_healthz_and_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let server = tokio::spawn(serve_metrics_listener(listener, stop.clone()));

        async fn fetch(addr: std::net::SocketAddr, req: &str) -> String {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        }

        let prom = fetch(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(prom.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
        assert!(prom.contains("raddy_build_info{version=\""));
        assert!(prom.contains("raddy_uptime_seconds "));
        assert!(prom.contains("raddy_uptime_since_reload_seconds "));

        let json = fetch(
            addr,
            "GET /metrics?format=json HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(json.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(json.contains("Content-Type: application/json\r\n"));
        let (_, body) = json.split_once("\r\n\r\n").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
        assert!(parsed["commit"].is_string());
        assert!(parsed["uptime_seconds"].is_u64());
        assert!(parsed["since_reload_seconds"].is_u64());

        let health = fetch(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.ends_with("\r\n\r\nok\n"));

        let ready = fetch(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ready.ends_with("\r\n\r\nready\n"));

        let missing = fetch(addr, "GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let post = fetch(addr, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(post.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(post.contains("Allow: GET, HEAD\r\n"));

        let empty_head = fetch(addr, "\r\n\r\n").await;
        assert!(empty_head.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let tab_req = fetch(addr, "GET\t/metrics\tHTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(tab_req.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let head_bad = fetch(addr, "HEAD /bad HTTP/9.9\r\nHost: localhost\r\n\r\n").await;
        assert!(head_bad.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(
            head_bad.ends_with("\r\n\r\n"),
            "HEAD 400 must suppress body: {head_bad:?}"
        );

        assert_eq!(
            find_header_end(b"GET / HTTP/1.1\n\nGET / HTTP/1.1\r\n\r\n"),
            Some(14)
        );

        stop.cancel();
        server.await.unwrap();
    }

    #[test]
    fn since_reload_resets_on_record_reload_ok() {
        let mut metrics = Metrics::new();
        metrics.started_at = Instant::now() - Duration::from_secs(120);
        assert!(metrics.uptime_secs() >= 120);
        assert_eq!(metrics.since_reload_secs(), metrics.uptime_secs());

        metrics.record_reload_ok();
        assert_eq!(metrics.total_reloads_ok.load(Ordering::Relaxed), 1);
        assert!(metrics.since_reload_secs() <= 1);
        assert!(metrics.uptime_secs() >= 120);

        let parsed: serde_json::Value = serde_json::from_str(&metrics.render_json()).unwrap();
        assert!(parsed["uptime_seconds"].as_u64().unwrap() >= 120);
        assert!(parsed["since_reload_seconds"].as_u64().unwrap() <= 1);
    }

    #[test]
    fn site_and_stream_metrics_render_json_prometheus_and_preserve_across_reloads() {
        let metrics = Metrics::new();

        // Initially, `_unmatched` has zero activity and must not appear in snapshots.
        assert!(metrics.site_snapshots().is_empty());

        let site_a = metrics.adopt_or_create_site_metrics("alpha.example.com".to_owned(), true);
        let site_b = metrics.adopt_or_create_site_metrics(":80".to_owned(), false);
        metrics.set_active_sites(vec![Arc::clone(&site_a), Arc::clone(&site_b)]);

        site_a.record_bytes_in_on(&metrics, 512);
        site_a.record_bytes_out_on(&metrics, 4096);
        site_a.record_upstream_error();
        site_a.record_rate_limited();
        site_a.record_waf_blocked();

        // Exercise all 7 mutually-exclusive latency buckets.
        for (status, micros) in [
            (200, 500),
            (200, 3_000),
            (301, 20_000),
            (403, 80_000),
            (429, 400_000),
            (502, 1_500_000),
            (200, 2_500_000),
        ] {
            site_a.record_request_complete(status, Duration::from_micros(micros));
        }

        let stream_r1 = metrics.adopt_or_create_stream_route_metrics(
            "0.0.0.0:9443".to_owned(),
            "app.example.com".to_owned(),
            "tls_passthrough".to_owned(),
        );
        stream_r1.total_conns.fetch_add(4, Ordering::Relaxed);
        stream_r1.bytes_in.fetch_add(2048, Ordering::Relaxed);
        stream_r1.bytes_out.fetch_add(8192, Ordering::Relaxed);
        stream_r1.dial_errors.fetch_add(1, Ordering::Relaxed);
        metrics.set_active_stream_routes(vec![Arc::clone(&stream_r1)]);
        metrics.set_l4_backend_collectors(vec![Arc::new(|| {
            vec![L4BackendMetricsSnapshot {
                listener: "0.0.0.0:9443".to_owned(),
                upstream: "10.0.0.10:443".to_owned(),
                healthy: true,
                active_conns: 0,
                total_conns: 4,
                dial_errors: 1,
                latency_ms: 0.425,
            }]
        })]);

        let json: serde_json::Value = serde_json::from_str(&metrics.render_json()).unwrap();
        assert_eq!(json["http_bytes_in_total"], 512);
        assert_eq!(json["http_bytes_out_total"], 4096);
        let sites_arr = json["sites"].as_array().unwrap();
        assert_eq!(
            sites_arr.len(),
            2,
            "idle _unmatched must not be emitted: {sites_arr:?}"
        );
        let a_json = sites_arr
            .iter()
            .find(|s| s["site"] == "alpha.example.com")
            .unwrap();
        assert_eq!(a_json["tls"], true);
        assert_eq!(a_json["requests"]["2xx"], 3);
        assert_eq!(a_json["requests"]["3xx"], 1);
        assert_eq!(a_json["requests"]["4xx"], 2);
        assert_eq!(a_json["requests"]["5xx"], 1);
        assert_eq!(a_json["bytes_in"], 512);
        assert_eq!(a_json["bytes_out"], 4096);
        assert_eq!(a_json["upstream_errors"], 1);
        assert_eq!(a_json["rate_limited"], 1);
        assert_eq!(a_json["waf_blocked"], 1);
        assert_eq!(a_json["duration_count"], 7);
        assert_eq!(
            a_json["duration_micros_sum"],
            500 + 3_000 + 20_000 + 80_000 + 400_000 + 1_500_000 + 2_500_000
        );
        for key in [
            "le_1", "le_5", "le_25", "le_100", "le_500", "le_2000", "gt_2000",
        ] {
            assert_eq!(a_json["latency_buckets_ms"][key], 1, "bucket {key}");
        }
        assert_eq!(json["streams"][0]["listener"], "0.0.0.0:9443");
        assert_eq!(json["streams"][0]["sni"], "app.example.com");
        assert_eq!(json["streams"][0]["mode"], "tls_passthrough");
        assert_eq!(json["streams"][0]["total_conns"], 4);
        assert_eq!(json["streams"][0]["bytes_in"], 2048);
        assert_eq!(json["streams"][0]["bytes_out"], 8192);
        assert_eq!(json["streams"][0]["dial_errors"], 1);
        assert_eq!(json["l4_backends"][0]["upstream"], "10.0.0.10:443");
        assert_eq!(json["l4_backends"][0]["healthy"], true);

        // Simulate SIGUSR1 reload: keep `alpha.example.com`, drop `:80`, add `beta.example.com`,
        // and record an unmatched-host 404.
        let adopted_a = metrics.adopt_or_create_site_metrics("alpha.example.com".to_owned(), true);
        assert!(Arc::ptr_eq(&site_a, &adopted_a));
        let site_c = metrics.adopt_or_create_site_metrics("beta.example.com".to_owned(), false);
        metrics.set_active_sites(vec![adopted_a, site_c]);

        let adopted_r1 = metrics.adopt_or_create_stream_route_metrics(
            "0.0.0.0:9443".to_owned(),
            "app.example.com".to_owned(),
            "tls_passthrough".to_owned(),
        );
        assert!(Arc::ptr_eq(&stream_r1, &adopted_r1));
        metrics.set_active_stream_routes(vec![adopted_r1]);

        metrics.unmatched_site().record_bytes_in_on(&metrics, 64);
        metrics
            .unmatched_site()
            .record_request_complete(404, Duration::from_micros(200));

        let reloaded: serde_json::Value = serde_json::from_str(&metrics.render_json()).unwrap();
        let reloaded_sites = reloaded["sites"].as_array().unwrap();
        assert_eq!(reloaded_sites.len(), 3);
        assert!(reloaded_sites.iter().all(|s| s["site"] != ":80"));
        let reloaded_a = reloaded_sites
            .iter()
            .find(|s| s["site"] == "alpha.example.com")
            .unwrap();
        assert_eq!(reloaded_a["duration_count"], 7);
        let unmatched = reloaded_sites
            .iter()
            .find(|s| s["site"] == "_unmatched")
            .unwrap();
        assert_eq!(unmatched["tls"], false);
        assert_eq!(unmatched["requests"]["4xx"], 1);

        let prom = metrics.render_prometheus();
        assert!(prom.contains("raddy_http_bytes_in_total 576\n"));
        assert!(prom.contains("raddy_http_bytes_out_total 4096\n"));
        assert!(prom.contains(
            "raddy_site_requests_total{site=\"alpha.example.com\",tls=\"true\",class=\"2xx\"} 3\n"
        ));
        assert!(prom.contains(
            "raddy_site_request_duration_milliseconds_bucket{site=\"alpha.example.com\",tls=\"true\",le=\"25\"} 3\n"
        ));
        assert!(prom.contains(
            "raddy_site_request_duration_milliseconds_bucket{site=\"alpha.example.com\",tls=\"true\",le=\"+Inf\"} 7\n"
        ));
        assert!(prom.contains(
            "raddy_stream_route_bytes_out_total{listener=\"0.0.0.0:9443\",sni=\"app.example.com\",mode=\"tls_passthrough\"} 8192\n"
        ));
    }

    #[test]
    fn render_prometheus_deduplicates_l4_backends_and_core_health_series() {
        let metrics = Metrics::new();
        metrics.set_l4_backend_collectors(vec![
            Arc::new(|| {
                vec![
                    L4BackendMetricsSnapshot {
                        listener: "0.0.0.0:443".to_owned(),
                        upstream: "10.0.0.10:8443".to_owned(),
                        healthy: true,
                        active_conns: 2,
                        total_conns: 10,
                        dial_errors: 1,
                        latency_ms: 1.25,
                    },
                    L4BackendMetricsSnapshot {
                        listener: "0.0.0.0:443".to_owned(),
                        upstream: "10.0.0.10:8443".to_owned(),
                        healthy: false,
                        active_conns: 3,
                        total_conns: 5,
                        dial_errors: 2,
                        latency_ms: 2.5,
                    },
                ]
            }),
            Arc::new(|| {
                vec![L4BackendMetricsSnapshot {
                    listener: "0.0.0.0:443".to_owned(),
                    upstream: "10.0.0.10:8443".to_owned(),
                    healthy: true,
                    active_conns: 1,
                    total_conns: 4,
                    dial_errors: 0,
                    latency_ms: 0.0,
                }]
            }),
        ]);
        metrics.set_core_health_states(vec![
            (
                "h2c://127.0.0.1:10000".to_owned(),
                Arc::new(AtomicBool::new(true)),
            ),
            (
                "h2c://127.0.0.1:10000".to_owned(),
                Arc::new(AtomicBool::new(false)),
            ),
            (
                "h2c://127.0.0.1:10001".to_owned(),
                Arc::new(AtomicBool::new(true)),
            ),
        ]);

        let prom = metrics.render_prometheus();
        assert_eq!(
            prom.matches(
                "raddy_l4_backend_healthy{listener=\"0.0.0.0:443\",upstream=\"10.0.0.10:8443\"}"
            )
            .count(),
            1,
            "{prom}"
        );
        assert!(prom.contains(
            "raddy_l4_backend_healthy{listener=\"0.0.0.0:443\",upstream=\"10.0.0.10:8443\"} 0\n"
        ));
        assert!(prom.contains(
            "raddy_l4_backend_active_connections{listener=\"0.0.0.0:443\",upstream=\"10.0.0.10:8443\"} 6\n"
        ));
        assert!(prom.contains(
            "raddy_l4_backend_connections_total{listener=\"0.0.0.0:443\",upstream=\"10.0.0.10:8443\"} 19\n"
        ));
        assert!(prom.contains(
            "raddy_l4_backend_dial_errors_total{listener=\"0.0.0.0:443\",upstream=\"10.0.0.10:8443\"} 3\n"
        ));
        assert!(prom.contains(
            "raddy_l4_backend_latency_ms{listener=\"0.0.0.0:443\",upstream=\"10.0.0.10:8443\"} 2.500\n"
        ));
        assert_eq!(
            prom.matches("raddy_core_healthy{upstream=\"h2c://127.0.0.1:10000\"}")
                .count(),
            1,
            "{prom}"
        );
        assert!(prom.contains("raddy_core_healthy{upstream=\"h2c://127.0.0.1:10000\"} 0\n"));
        assert!(prom.contains("raddy_core_healthy{upstream=\"h2c://127.0.0.1:10001\"} 1\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_unix_listener_nonblocking_probe_detects_saturated_backlog_and_replaces_stale() {
        use std::os::unix::{
            ffi::OsStrExt,
            io::{AsRawFd, FromRawFd, OwnedFd},
        };

        let dir =
            std::env::temp_dir().join(format!("raddy-unix-probe-backlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("probe.sock");

        // Create a raw AF_UNIX listener with backlog=1 and fill its accept queue so
        // blocking UnixStream::connect would block indefinitely on Linux.
        let srv_fd = unsafe {
            let raw = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            assert!(raw >= 0);
            OwnedFd::from_raw_fd(raw)
        };
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path_bytes = sock_path.as_os_str().as_bytes();
        unsafe {
            std::ptr::copy_nonoverlapping(
                path_bytes.as_ptr().cast::<libc::c_char>(),
                addr.sun_path.as_mut_ptr(),
                path_bytes.len(),
            );
            let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path)
                + path_bytes.len()
                + 1) as libc::socklen_t;
            assert_eq!(
                libc::bind(
                    srv_fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                ),
                0
            );
            assert_eq!(libc::listen(srv_fd.as_raw_fd(), 1), 0);
        }

        let mut fillers = Vec::new();
        for _ in 0..32 {
            let cfd = unsafe {
                let raw = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                assert!(raw >= 0);
                let owned = OwnedFd::from_raw_fd(raw);
                let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
                let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
                let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path)
                    + path_bytes.len()
                    + 1) as libc::socklen_t;
                let rc = libc::connect(
                    owned.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                );
                if rc < 0 {
                    owned
                } else {
                    fillers.push(owned);
                    continue;
                }
            };
            fillers.push(cfd);
            break;
        }

        let err = tokio::time::timeout(Duration::from_millis(500), async {
            bind_unix_listener_with_mode(&sock_path, 0o660, "metrics_addr", "metrics socket")
        })
        .await
        .expect("non-blocking AF_UNIX probe must never stall on saturated accept queue")
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("already in use by another process"),
            "unexpected error: {err:#}"
        );

        // Close listener & fillers without unlinking `sock_path` -> stale socket (ECONNREFUSED)
        // must be replaced cleanly.
        drop(fillers);
        drop(srv_fd);
        assert!(sock_path.exists());
        let (rebound, sock_id) =
            bind_unix_listener_with_mode(&sock_path, 0o660, "metrics_addr", "metrics socket")
                .expect("stale Unix socket must be replaced cleanly");
        drop(rebound);
        cleanup_unix_metrics_socket(&sock_path, Some(sock_id));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
