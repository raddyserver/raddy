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
    pub total_reloads_ok: AtomicU64,
    pub total_reloads_err: AtomicU64,
    pub core_down_decoy_responses: AtomicU64,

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
            total_reloads_ok: AtomicU64::new(0),
            total_reloads_err: AtomicU64::new(0),
            core_down_decoy_responses: AtomicU64::new(0),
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
        let mut out = Vec::new();
        for c in collectors {
            out.extend(c());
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

    /// Records a successful config reload and resets the time-since-reload counter.
    #[inline]
    pub fn record_reload_ok(&self) {
        self.total_reloads_ok.fetch_add(1, Ordering::Relaxed);
        self.last_reload_offset_secs
            .store(self.started_at.elapsed().as_secs(), Ordering::Relaxed);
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
            let _ = writeln!(
                out,
                "# HELP raddy_core_healthy Core h2c upstream liveness state (1=healthy, 0=unhealthy)."
            );
            let _ = writeln!(out, "# TYPE raddy_core_healthy gauge");
            for (upstream, flag) in &core_states {
                let _ = writeln!(
                    out,
                    "raddy_core_healthy{{upstream=\"{}\"}} {}",
                    escape_prom_label(upstream),
                    u8::from(flag.load(Ordering::Acquire))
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
            },
            "reloads": {
                "ok": self.total_reloads_ok.load(Ordering::Relaxed),
                "error": self.total_reloads_err.load(Ordering::Relaxed),
            },
            "core_down_decoy_responses_total": self.core_down_decoy_responses.load(Ordering::Relaxed),
            "probe_masked_subnets": crate::probe_detector::ProbeDetector::global().masked_subnets_count(),
            "cert_expiry_seconds": certs,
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
    let Some(file_name) = path.file_name() else {
        return path.to_path_buf();
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    match std::fs::canonicalize(parent) {
        Ok(canon_parent) => canon_parent.join(file_name),
        Err(_) => path.to_path_buf(),
    }
}

/// Binds a Unix domain socket for the metrics/health listener with `0660` permissions.
///
/// - Refuses to overwrite non-socket files, symlinks, or directories.
/// - Probes any existing socket via `connect` and refuses to hijack an active listener.
/// - Creates the socket inside a private `0700` staging directory, sets `0660`, and
///   atomically `rename`s it into place so the socket never exists at `path` with looser
///   permissions (falling back to direct bind only if the staging path exceeds `sun_path`).
#[cfg(unix)]
pub fn bind_unix_metrics_listener(
    path: &std::path::Path,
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

    let mut had_stale_socket = false;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                anyhow::bail!(
                    "refusing to replace non-socket path {} for metrics_addr",
                    path.display()
                );
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    anyhow::bail!(
                        "metrics socket {} is already in use by another process",
                        path.display()
                    );
                }
                Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                    had_stale_socket = true;
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
                    ) =>
                {
                    anyhow::bail!(
                        "metrics socket {} is already in use by another process",
                        path.display()
                    );
                }
                Err(err) => {
                    anyhow::bail!(
                        "could not probe existing metrics socket {}: {err}",
                        path.display()
                    );
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            anyhow::bail!(
                "could not inspect metrics socket path {}: {err}",
                path.display()
            );
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let max_sun = crate::config::unix_sun_path_max_len();

    // Fast, TOCTOU-free path: bind inside a private 0700 directory, chmod 0660, then rename.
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
                anyhow::anyhow!("could not bind metrics socket {}: {err}", path.display())
            })?;
            std::fs::set_permissions(&tmp_sock, std::fs::Permissions::from_mode(0o660)).map_err(
                |err| {
                    anyhow::anyhow!(
                        "could not set 0660 permissions on metrics socket {}: {err}",
                        path.display()
                    )
                },
            )?;
            let meta = std::fs::symlink_metadata(&tmp_sock).map_err(|err| {
                anyhow::anyhow!("could not stat metrics socket {}: {err}", path.display())
            })?;
            let id = (meta.dev(), meta.ino());
            std::fs::rename(&tmp_sock, path).map_err(|err| {
                anyhow::anyhow!(
                    "could not place metrics socket at {}: {err}",
                    path.display()
                )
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
            anyhow::anyhow!(
                "could not remove stale metrics socket {}: {err}",
                path.display()
            )
        })?;
    }
    let listener = tokio::net::UnixListener::bind(path).map_err(|err| {
        anyhow::anyhow!("could not bind metrics socket {}: {err}", path.display())
    })?;
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        let _ = std::fs::remove_file(path);
        anyhow::anyhow!("could not stat metrics socket {}: {err}", path.display())
    })?;
    if !meta.file_type().is_socket() {
        drop(listener);
        anyhow::bail!(
            "metrics socket path {} changed to non-socket during bind",
            path.display()
        );
    }
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)) {
        drop(listener);
        let _ = std::fs::remove_file(path);
        anyhow::bail!(
            "could not set 0660 permissions on metrics socket {}: {err}",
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
}
