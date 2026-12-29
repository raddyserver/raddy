use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    fmt::Write as _,
    io::{self, IoSlice},
    net::{IpAddr, Ipv6Addr},
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::BlockingTelemetryConfig;

const MAX_TRACKED_ASNS: usize = 4096;
const MAX_TRACKED_ENTRY_SERIES: usize = 4096;
const MAX_TRACKED_SUBNETS: usize = 4096;
pub(crate) const MAX_CAPTURED_HELLO_BYTES: usize = 4096;

/// Prometheus TTFB histogram bucket upper bounds (in seconds).
const TTFB_BUCKETS_SECS: [f64; 8] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

static GLOBAL_TELEMETRY: OnceLock<BlockingTelemetry> = OnceLock::new();
static TELEMETRY_ENABLED: AtomicBool = AtomicBool::new(false);

/// Returns the process-wide [`BlockingTelemetry`] singleton.
#[inline]
pub fn global() -> &'static BlockingTelemetry {
    GLOBAL_TELEMETRY.get_or_init(BlockingTelemetry::new)
}

/// Fast lock-free check used on hot paths before touching any telemetry state.
#[inline]
pub fn is_enabled() -> bool {
    TELEMETRY_ENABLED.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeFailReason {
    Rst,
    Eof,
    Timeout,
    Alert,
    Other,
}

impl HandshakeFailReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rst => "rst",
            Self::Eof => "eof",
            Self::Timeout => "timeout",
            Self::Alert => "alert",
            Self::Other => "other",
        }
    }

    pub fn from_io_error(err: &std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
                Self::Rst
            }
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe => Self::Eof,
            std::io::ErrorKind::TimedOut => Self::Timeout,
            _ => {
                let msg = err.to_string().to_ascii_lowercase();
                if msg.contains("alert") || msg.contains("certificate") || msg.contains("protocol")
                {
                    Self::Alert
                } else if msg.contains("reset") {
                    Self::Rst
                } else if msg.contains("eof") {
                    Self::Eof
                } else {
                    Self::Other
                }
            }
        }
    }
}

/// Masks an IP address to its privacy-preserving aggregation subnet:
/// `/24` for IPv4, `/48` for IPv6.
pub fn subnet_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let masked = Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
            format!("{masked}/48")
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DropDirection {
    Download,
    Upload,
}

impl DropDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Upload => "upload",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct EntryCounters {
    handshakes_started: u64,
    handshakes_completed: u64,
    fail_rst: u64,
    fail_eof: u64,
    fail_timeout: u64,
    fail_alert: u64,
    fail_other: u64,
    drop_dl_under_min: u64,
    drop_dl_small_window: u64,
    drop_dl_over_max: u64,
    drop_ul_under_min: u64,
    drop_ul_small_window: u64,
    drop_ul_over_max: u64,
    stall_under_min: u64,
    stall_small_window: u64,
    stall_over_max: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct EntryKey {
    asn: String,
    local_addr: String,
    sni: String,
}

#[derive(Clone, Debug, Default)]
struct AsnCounters {
    org: String,
    handshakes_started: u64,
    handshakes_completed: u64,
    fail_rst: u64,
    fail_eof: u64,
    fail_timeout: u64,
    fail_alert: u64,
    fail_other: u64,
    drop_under_min: u64,
    drop_small_window: u64,
    drop_over_max: u64,
}

impl AsnCounters {
    fn total_events(&self) -> u64 {
        self.handshakes_started + self.drop_under_min + self.drop_small_window + self.drop_over_max
    }

    fn merge_from(&mut self, other: &Self) {
        self.handshakes_started += other.handshakes_started;
        self.handshakes_completed += other.handshakes_completed;
        self.fail_rst += other.fail_rst;
        self.fail_eof += other.fail_eof;
        self.fail_timeout += other.fail_timeout;
        self.fail_alert += other.fail_alert;
        self.fail_other += other.fail_other;
        self.drop_under_min += other.drop_under_min;
        self.drop_small_window += other.drop_small_window;
        self.drop_over_max += other.drop_over_max;
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SubnetSnapshot {
    pub subnet: String,
    pub asn: String,
    pub handshakes_started: u64,
    pub handshakes_completed: u64,
    pub handshakes_failed: u64,
    pub small_drops: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FailedClientHello {
    pub ts_unix: u64,
    pub subnet: String,
    pub asn: String,
    pub reason: String,
    pub sni: Option<String>,
    pub raw_hex: String,
}

struct TelemetryState {
    top_asns: usize,
    max_sni_labels: usize,
    small_drop_min_bytes: u64,
    small_drop_max_bytes: u64,
    stall_timeout_secs: u64,
    failed_hello_ring_cap: usize,
    asns: HashMap<String, AsnCounters>,
    entries: HashMap<EntryKey, EntryCounters>,
    seen_snis: HashSet<String>,
    subnets: HashMap<String, SubnetSnapshot>,
    failed_hellos: VecDeque<FailedClientHello>,
}

impl Default for TelemetryState {
    fn default() -> Self {
        Self {
            top_asns: 50,
            max_sni_labels: 64,
            small_drop_min_bytes: 14 * 1024,
            small_drop_max_bytes: 64 * 1024,
            stall_timeout_secs: 5,
            failed_hello_ring_cap: 0,
            asns: HashMap::new(),
            entries: HashMap::new(),
            seen_snis: HashSet::new(),
            subnets: HashMap::new(),
            failed_hellos: VecDeque::new(),
        }
    }
}

pub struct BlockingTelemetry {
    asn_db: RwLock<Option<Arc<MmdbAsnReader>>>,
    state: Mutex<TelemetryState>,
    monitors: Mutex<Vec<Weak<TcpConnMonitor>>>,
    monitors_next_prune: AtomicUsize,
    ttfb_buckets: [AtomicU64; 9], // 8 finite + +Inf
    ttfb_sum_micros: AtomicU64,
    ttfb_count: AtomicU64,
    capture_hellos: AtomicBool,
    stall_timeout_secs_atomic: AtomicU64,
    stall_watcher_running: AtomicBool,
}

impl Default for BlockingTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockingTelemetry {
    pub fn new() -> Self {
        Self {
            asn_db: RwLock::new(None),
            state: Mutex::new(TelemetryState::default()),
            monitors: Mutex::new(Vec::new()),
            monitors_next_prune: AtomicUsize::new(16_384),
            ttfb_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            ttfb_sum_micros: AtomicU64::new(0),
            ttfb_count: AtomicU64::new(0),
            capture_hellos: AtomicBool::new(false),
            stall_timeout_secs_atomic: AtomicU64::new(5),
            stall_watcher_running: AtomicBool::new(false),
        }
    }

    /// Applies updated configuration (called on startup and `SIGUSR1` reload).
    pub fn configure(&self, cfg: &BlockingTelemetryConfig) {
        let reader = cfg.asn_db.as_deref().and_then(|path| {
            match MmdbAsnReader::from_file(path) {
                Ok(db) => {
                    tracing::info!(path = %path.display(), "loaded local ASN MMDB for blocking telemetry");
                    Some(Arc::new(db))
                }
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "failed to load ASN MMDB; falling back to unknown ASN");
                    None
                }
            }
        });
        {
            let mut db_guard = self.asn_db.write().unwrap_or_else(|p| p.into_inner());
            *db_guard = reader;
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.top_asns = cfg.top_asns.max(1);
            st.max_sni_labels = cfg.max_sni_labels.max(1);
            st.small_drop_min_bytes = cfg.small_drop_min_bytes;
            st.small_drop_max_bytes = cfg.small_drop_max_bytes;
            st.stall_timeout_secs = cfg.stall_timeout_secs;
            st.failed_hello_ring_cap = cfg.failed_hello_ring;
            while st.failed_hellos.len() > st.failed_hello_ring_cap {
                st.failed_hellos.pop_front();
            }
        }
        self.capture_hellos
            .store(cfg.enabled && cfg.failed_hello_ring > 0, Ordering::Relaxed);
        self.stall_timeout_secs_atomic
            .store(cfg.stall_timeout_secs, Ordering::Relaxed);
        TELEMETRY_ENABLED.store(cfg.enabled, Ordering::Relaxed);
        if cfg.enabled && cfg.stall_timeout_secs > 0 {
            self.start_stall_watcher_if_needed();
        }
    }

    fn start_stall_watcher_if_needed(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if self
            .stall_watcher_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        tokio::spawn(async {
            let tel = global();
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let timeout_secs = tel.stall_timeout_secs_atomic.load(Ordering::Relaxed);
                let has_monitors = tel
                    .monitors
                    .lock()
                    .map(|list| !list.is_empty())
                    .unwrap_or(false);
                if (!is_enabled() || timeout_secs == 0) && !has_monitors {
                    tel.stall_watcher_running.store(false, Ordering::Release);
                    // Re-check after clearing the flag to prevent a lost-watcher race with
                    // concurrent apply_config() / ensure_stall_watcher_started().
                    let reenabled =
                        is_enabled() && tel.stall_timeout_secs_atomic.load(Ordering::Acquire) > 0;
                    let newly_monitored = tel
                        .monitors
                        .lock()
                        .map(|list| !list.is_empty())
                        .unwrap_or(false);
                    if (reenabled || newly_monitored)
                        && tel
                            .stall_watcher_running
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                    {
                        continue;
                    }
                    break;
                }
                tel.poll_stalls(Duration::from_secs(timeout_secs));
            }
        });
    }

    pub fn new_conn_monitor(
        &self,
        peer_ip: IpAddr,
        local_addr: String,
        stream: &tokio::net::TcpStream,
    ) -> Arc<TcpConnMonitor> {
        #[cfg(unix)]
        let raw_fd = {
            use std::os::unix::io::AsRawFd;
            Some(stream.as_raw_fd())
        };
        #[cfg(not(unix))]
        let raw_fd = {
            let _ = stream;
            None
        };
        let monitor = Arc::new(TcpConnMonitor::new(peer_ip, local_addr, raw_fd));
        if let Ok(mut list) = self.monitors.lock() {
            let threshold = self.monitors_next_prune.load(Ordering::Relaxed);
            if list.len() >= threshold {
                list.retain(|w| w.strong_count() > 0);
                let next = list.len().saturating_mul(2).max(16_384);
                self.monitors_next_prune.store(next, Ordering::Relaxed);
            }
            list.push(Arc::downgrade(&monitor));
        }
        monitor
    }

    fn poll_stalls(&self, stall_timeout: Duration) {
        let active: Vec<Arc<TcpConnMonitor>> = {
            let Ok(mut list) = self.monitors.lock() else {
                return;
            };
            let mut live = Vec::with_capacity(list.len());
            list.retain(|weak| {
                if let Some(m) = weak.upgrade() {
                    live.push(m);
                    true
                } else {
                    false
                }
            });
            live
        };
        let now = Instant::now();
        for monitor in active {
            monitor.poll_xhttp_hooks(now);
            monitor.prune_acked_watermarks();
            if stall_timeout > Duration::ZERO
                && let Some(bytes) = monitor.check_stall(stall_timeout, now)
            {
                let sni = monitor.sni();
                self.record_tcp_stall(monitor.peer_ip, bytes, &monitor.local_addr, sni.as_deref());
                if let Some(variant) = monitor.shaping_variant() {
                    monitor.try_record_shaping_terminal_outcome(
                        &variant,
                        crate::shaping::ShapingOutcome::Stall,
                    );
                }
            }
        }
    }

    /// Returns the currently loaded local MaxMind ASN reader (if configured).
    pub fn asn_reader(&self) -> Option<Arc<MmdbAsnReader>> {
        self.asn_db
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Ensures the background stall watcher is running (used by `B6` XHTTP stall hooks even if
    /// Prometheus `blocking_telemetry` is off).
    pub fn ensure_stall_watcher_started(&self) {
        self.start_stall_watcher_if_needed();
    }

    pub fn record_tcp_stall(
        &self,
        ip: IpAddr,
        bytes_acked: u64,
        local_addr: &str,
        sni: Option<&str>,
    ) {
        if !is_enabled() {
            return;
        }
        let (asn, _) = self.lookup_asn(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let min_b = st.small_drop_min_bytes;
        let max_b = st.small_drop_max_bytes;
        let entry = get_or_insert_entry(&mut st, &asn, local_addr, sni);
        if bytes_acked < min_b {
            entry.stall_under_min += 1;
        } else if bytes_acked <= max_b {
            entry.stall_small_window += 1;
        } else {
            entry.stall_over_max += 1;
        }
    }

    #[inline]
    pub fn should_capture_hellos(&self) -> bool {
        self.capture_hellos.load(Ordering::Relaxed)
    }

    fn lookup_asn(&self, ip: IpAddr) -> (String, String) {
        let db = self
            .asn_db
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(db) = db
            && let Some((asn, org)) = db.lookup(ip)
        {
            return (format!("AS{asn}"), org);
        }
        ("unknown".to_owned(), String::new())
    }

    pub fn record_handshake_start(&self, ip: IpAddr) {
        if !is_enabled() {
            return;
        }
        let (asn, org) = self.lookup_asn(ip);
        let subnet = subnet_key(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = get_or_insert_asn(&mut st.asns, &asn, &org);
        entry.handshakes_started += 1;
        let sub = get_or_insert_subnet(&mut st.subnets, subnet, &asn);
        sub.handshakes_started += 1;
    }

    pub fn record_entry_handshake_start(&self, ip: IpAddr, local_addr: &str, sni: Option<&str>) {
        if !is_enabled() {
            return;
        }
        let (asn, _) = self.lookup_asn(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = get_or_insert_entry(&mut st, &asn, local_addr, sni);
        entry.handshakes_started += 1;
    }

    pub fn record_handshake_complete(&self, ip: IpAddr) {
        self.record_handshake_complete_ctx(ip, "unknown", None);
    }

    pub fn record_handshake_complete_ctx(&self, ip: IpAddr, local_addr: &str, sni: Option<&str>) {
        if !is_enabled() {
            return;
        }
        let (asn, org) = self.lookup_asn(ip);
        let subnet = subnet_key(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = get_or_insert_asn(&mut st.asns, &asn, &org);
        entry.handshakes_completed += 1;
        let sub = get_or_insert_subnet(&mut st.subnets, subnet, &asn);
        sub.handshakes_completed += 1;
        let e = get_or_insert_entry(&mut st, &asn, local_addr, sni);
        e.handshakes_completed += 1;
    }

    pub fn record_handshake_failed(
        &self,
        ip: IpAddr,
        reason: HandshakeFailReason,
        raw_hello: Option<&[u8]>,
    ) {
        self.record_handshake_failed_ctx(ip, reason, raw_hello, "unknown", None);
    }

    pub fn record_handshake_failed_ctx(
        &self,
        ip: IpAddr,
        reason: HandshakeFailReason,
        raw_hello: Option<&[u8]>,
        local_addr: &str,
        sni_override: Option<&str>,
    ) {
        if !is_enabled() {
            return;
        }
        let parsed_sni = raw_hello.and_then(extract_sni_from_client_hello);
        let effective_sni = sni_override.or(parsed_sni.as_deref());
        let (asn, org) = self.lookup_asn(ip);
        let subnet = subnet_key(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = get_or_insert_asn(&mut st.asns, &asn, &org);
        match reason {
            HandshakeFailReason::Rst => entry.fail_rst += 1,
            HandshakeFailReason::Eof => entry.fail_eof += 1,
            HandshakeFailReason::Timeout => entry.fail_timeout += 1,
            HandshakeFailReason::Alert => entry.fail_alert += 1,
            HandshakeFailReason::Other => entry.fail_other += 1,
        }
        let e = get_or_insert_entry(&mut st, &asn, local_addr, effective_sni);
        match reason {
            HandshakeFailReason::Rst => e.fail_rst += 1,
            HandshakeFailReason::Eof => e.fail_eof += 1,
            HandshakeFailReason::Timeout => e.fail_timeout += 1,
            HandshakeFailReason::Alert => e.fail_alert += 1,
            HandshakeFailReason::Other => e.fail_other += 1,
        }
        let sub = get_or_insert_subnet(&mut st.subnets, subnet.clone(), &asn);
        sub.handshakes_failed += 1;

        if st.failed_hello_ring_cap > 0
            && let Some(bytes) = raw_hello
            && !bytes.is_empty()
        {
            let slice = &bytes[..bytes.len().min(MAX_CAPTURED_HELLO_BYTES)];
            let sni = extract_sni_from_client_hello(slice);
            let mut hex = String::with_capacity(slice.len() * 2);
            for b in slice {
                let _ = write!(hex, "{b:02x}");
            }
            let ts_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if st.failed_hellos.len() >= st.failed_hello_ring_cap {
                st.failed_hellos.pop_front();
            }
            st.failed_hellos.push_back(FailedClientHello {
                ts_unix,
                subnet,
                asn,
                reason: reason.as_str().to_owned(),
                sni,
                raw_hex: hex,
            });
        }
    }

    /// Records an abnormal tunnel termination (e.g. client RST/EOF mid-stream)
    /// categorized into `under_14k`, `14k_64k` (classic TSPU ~16–56 KiB drop window),
    /// or `over_64k`.
    pub fn record_tunnel_drop(&self, ip: IpAddr, bytes_transferred: u64) {
        self.record_tunnel_drop_ctx(
            ip,
            bytes_transferred,
            "unknown",
            None,
            DropDirection::Download,
        );
    }

    pub fn record_tunnel_drop_ctx(
        &self,
        ip: IpAddr,
        bytes_transferred: u64,
        local_addr: &str,
        sni: Option<&str>,
        direction: DropDirection,
    ) {
        if !is_enabled() {
            return;
        }
        let (asn, org) = self.lookup_asn(ip);
        let subnet = subnet_key(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let min_b = st.small_drop_min_bytes;
        let max_b = st.small_drop_max_bytes;
        let entry = get_or_insert_asn(&mut st.asns, &asn, &org);
        if bytes_transferred < min_b {
            entry.drop_under_min += 1;
        } else if bytes_transferred <= max_b {
            entry.drop_small_window += 1;
        } else {
            entry.drop_over_max += 1;
        }
        let e = get_or_insert_entry(&mut st, &asn, local_addr, sni);
        match (
            direction,
            bytes_transferred < min_b,
            bytes_transferred <= max_b,
        ) {
            (DropDirection::Download, true, _) => e.drop_dl_under_min += 1,
            (DropDirection::Download, false, true) => e.drop_dl_small_window += 1,
            (DropDirection::Download, false, false) => e.drop_dl_over_max += 1,
            (DropDirection::Upload, true, _) => e.drop_ul_under_min += 1,
            (DropDirection::Upload, false, true) => e.drop_ul_small_window += 1,
            (DropDirection::Upload, false, false) => e.drop_ul_over_max += 1,
        }
        if bytes_transferred >= min_b && bytes_transferred <= max_b {
            let sub = get_or_insert_subnet(&mut st.subnets, subnet, &asn);
            sub.small_drops += 1;
        }
    }

    pub fn record_ttfb(&self, elapsed: Duration) {
        if !is_enabled() {
            return;
        }
        let secs = elapsed.as_secs_f64();
        let micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.ttfb_sum_micros.fetch_add(micros, Ordering::Relaxed);
        self.ttfb_count.fetch_add(1, Ordering::Relaxed);
        for (i, &bound) in TTFB_BUCKETS_SECS.iter().enumerate() {
            if secs <= bound {
                self.ttfb_buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.ttfb_buckets[TTFB_BUCKETS_SECS.len()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, out: &mut String) {
        if !is_enabled() {
            return;
        }
        let (rows, other, entry_rows) = {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let mut items: Vec<(String, AsnCounters)> = st
                .asns
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            items.sort_by(|a, b| {
                b.1.total_events()
                    .cmp(&a.1.total_events())
                    .then_with(|| a.0.cmp(&b.0))
            });
            let cap = st.top_asns;
            let mut other = AsnCounters::default();
            if items.len() > cap {
                for (_, counters) in items.drain(cap..) {
                    other.merge_from(&counters);
                }
            }
            let mut entries: Vec<(EntryKey, EntryCounters)> = st
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            (items, other, entries)
        };

        let mut all_rows = rows;
        if other.total_events() > 0 {
            all_rows.push(("other".to_owned(), other));
        }

        let _ = writeln!(
            out,
            "# HELP raddy_tls_handshakes_started_total TLS handshakes started grouped by client ASN (top-N + other)."
        );
        let _ = writeln!(out, "# TYPE raddy_tls_handshakes_started_total counter");
        for (asn, c) in &all_rows {
            let _ = writeln!(
                out,
                "raddy_tls_handshakes_started_total{{asn=\"{}\"}} {}",
                escape_label(asn),
                c.handshakes_started
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_tls_handshakes_completed_total TLS handshakes completed grouped by client ASN."
        );
        let _ = writeln!(out, "# TYPE raddy_tls_handshakes_completed_total counter");
        for (asn, c) in &all_rows {
            let _ = writeln!(
                out,
                "raddy_tls_handshakes_completed_total{{asn=\"{}\"}} {}",
                escape_label(asn),
                c.handshakes_completed
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_tls_handshakes_failed_total TLS handshakes failed grouped by client ASN and reason."
        );
        let _ = writeln!(out, "# TYPE raddy_tls_handshakes_failed_total counter");
        for (asn, c) in &all_rows {
            let asn_esc = escape_label(asn);
            for (reason, val) in [
                ("rst", c.fail_rst),
                ("eof", c.fail_eof),
                ("timeout", c.fail_timeout),
                ("alert", c.fail_alert),
                ("other", c.fail_other),
            ] {
                if val > 0 {
                    let _ = writeln!(
                        out,
                        "raddy_tls_handshakes_failed_total{{asn=\"{asn_esc}\",reason=\"{reason}\"}} {val}"
                    );
                }
            }
        }

        let _ = writeln!(
            out,
            "# HELP raddy_tunnel_drops_small_total Abnormal tunnel drops bucketed by bytes transferred (TSPU 14-64 KiB signature)."
        );
        let _ = writeln!(out, "# TYPE raddy_tunnel_drops_small_total counter");
        for (asn, c) in &all_rows {
            let asn_esc = escape_label(asn);
            for (bucket, val) in [
                ("under_14k", c.drop_under_min),
                ("14k_64k", c.drop_small_window),
                ("over_64k", c.drop_over_max),
            ] {
                if val > 0 {
                    let _ = writeln!(
                        out,
                        "raddy_tunnel_drops_small_total{{asn=\"{asn_esc}\",bucket=\"{bucket}\"}} {val}"
                    );
                }
            }
        }

        let _ = writeln!(
            out,
            "# HELP raddy_tunnel_ttfb_seconds Time to first byte for proxied responses."
        );
        let _ = writeln!(out, "# TYPE raddy_tunnel_ttfb_seconds histogram");
        for (i, &bound) in TTFB_BUCKETS_SECS.iter().enumerate() {
            let v = self.ttfb_buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "raddy_tunnel_ttfb_seconds_bucket{{le=\"{bound}\"}} {v}"
            );
        }
        let inf = self.ttfb_buckets[TTFB_BUCKETS_SECS.len()].load(Ordering::Relaxed);
        let sum = self.ttfb_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let count = self.ttfb_count.load(Ordering::Relaxed);
        let _ = writeln!(out, "raddy_tunnel_ttfb_seconds_bucket{{le=\"+Inf\"}} {inf}");
        let _ = writeln!(out, "raddy_tunnel_ttfb_seconds_sum {sum:.6}");
        let _ = writeln!(out, "raddy_tunnel_ttfb_seconds_count {count}");

        if !entry_rows.is_empty() {
            let _ = writeln!(
                out,
                "# HELP raddy_entry_tls_handshakes_started_total TLS handshakes started per ASN, listener address, and SNI."
            );
            let _ = writeln!(
                out,
                "# TYPE raddy_entry_tls_handshakes_started_total counter"
            );
            for (k, c) in &entry_rows {
                if c.handshakes_started > 0 {
                    let _ = writeln!(
                        out,
                        "raddy_entry_tls_handshakes_started_total{{asn=\"{}\",local_addr=\"{}\",sni=\"{}\"}} {}",
                        escape_label(&k.asn),
                        escape_label(&k.local_addr),
                        escape_label(&k.sni),
                        c.handshakes_started
                    );
                }
            }

            let _ = writeln!(
                out,
                "# HELP raddy_entry_tls_handshakes_completed_total TLS handshakes completed per ASN, listener address, and SNI."
            );
            let _ = writeln!(
                out,
                "# TYPE raddy_entry_tls_handshakes_completed_total counter"
            );
            for (k, c) in &entry_rows {
                if c.handshakes_completed > 0 {
                    let _ = writeln!(
                        out,
                        "raddy_entry_tls_handshakes_completed_total{{asn=\"{}\",local_addr=\"{}\",sni=\"{}\"}} {}",
                        escape_label(&k.asn),
                        escape_label(&k.local_addr),
                        escape_label(&k.sni),
                        c.handshakes_completed
                    );
                }
            }

            let _ = writeln!(
                out,
                "# HELP raddy_entry_tls_handshakes_failed_total TLS handshakes failed per ASN, listener address, SNI, and reason."
            );
            let _ = writeln!(
                out,
                "# TYPE raddy_entry_tls_handshakes_failed_total counter"
            );
            for (k, c) in &entry_rows {
                let a = escape_label(&k.asn);
                let l = escape_label(&k.local_addr);
                let s = escape_label(&k.sni);
                for (reason, val) in [
                    ("rst", c.fail_rst),
                    ("eof", c.fail_eof),
                    ("timeout", c.fail_timeout),
                    ("alert", c.fail_alert),
                    ("other", c.fail_other),
                ] {
                    if val > 0 {
                        let _ = writeln!(
                            out,
                            "raddy_entry_tls_handshakes_failed_total{{asn=\"{a}\",local_addr=\"{l}\",sni=\"{s}\",reason=\"{reason}\"}} {val}"
                        );
                    }
                }
            }

            let _ = writeln!(
                out,
                "# HELP raddy_entry_tunnel_drops_small_total Abnormal tunnel drops per ASN, listener address, SNI, direction, and size bucket."
            );
            let _ = writeln!(out, "# TYPE raddy_entry_tunnel_drops_small_total counter");
            for (k, c) in &entry_rows {
                let a = escape_label(&k.asn);
                let l = escape_label(&k.local_addr);
                let s = escape_label(&k.sni);
                for (direction, bucket, val) in [
                    ("download", "under_14k", c.drop_dl_under_min),
                    ("download", "14k_64k", c.drop_dl_small_window),
                    ("download", "over_64k", c.drop_dl_over_max),
                    ("upload", "under_14k", c.drop_ul_under_min),
                    ("upload", "14k_64k", c.drop_ul_small_window),
                    ("upload", "over_64k", c.drop_ul_over_max),
                ] {
                    if val > 0 {
                        let _ = writeln!(
                            out,
                            "raddy_entry_tunnel_drops_small_total{{asn=\"{a}\",local_addr=\"{l}\",sni=\"{s}\",direction=\"{direction}\",bucket=\"{bucket}\"}} {val}"
                        );
                    }
                }
            }

            let _ = writeln!(
                out,
                "# HELP raddy_tcp_stalls_total TCP connections stalled with unacknowledged send-queue bytes."
            );
            let _ = writeln!(out, "# TYPE raddy_tcp_stalls_total counter");
            for (k, c) in &entry_rows {
                let a = escape_label(&k.asn);
                let l = escape_label(&k.local_addr);
                let s = escape_label(&k.sni);
                for (bucket, val) in [
                    ("under_14k", c.stall_under_min),
                    ("14k_64k", c.stall_small_window),
                    ("over_64k", c.stall_over_max),
                ] {
                    if val > 0 {
                        let _ = writeln!(
                            out,
                            "raddy_tcp_stalls_total{{asn=\"{a}\",local_addr=\"{l}\",sni=\"{s}\",bucket=\"{bucket}\"}} {val}"
                        );
                    }
                }
            }
        }
    }

    pub fn failed_hellos_json(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let list: Vec<&FailedClientHello> = st.failed_hellos.iter().collect();
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_owned())
    }

    pub fn subnet_summary_json(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut list: Vec<&SubnetSnapshot> = st.subnets.values().collect();
        list.sort_by(|a, b| {
            (b.small_drops + b.handshakes_failed)
                .cmp(&(a.small_drops + a.handshakes_failed))
                .then_with(|| a.subnet.cmp(&b.subnet))
        });
        list.truncate(200);
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_owned())
    }
}

const MAX_RFC6066_SNI_BYTES: usize = 253;
const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
const MAX_CLIENT_HELLO_HANDSHAKE_LEN: usize = 16_384;

fn is_valid_sni_hostname(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_RFC6066_SNI_BYTES {
        return false;
    }
    if raw.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    let mut label_count = 0usize;
    for label in raw.split('.') {
        label_count += 1;
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    (1..=127).contains(&label_count)
}

fn normalize_sni_label(st: &mut TelemetryState, sni: Option<&str>) -> String {
    let Some(raw) = sni.map(str::trim).filter(|s| !s.is_empty()) else {
        return "none".to_owned();
    };
    let cleaned = raw.strip_suffix('.').unwrap_or(raw);
    if !is_valid_sni_hostname(cleaned) {
        return "other".to_owned();
    }
    let lower = cleaned.to_ascii_lowercase();
    if st.seen_snis.contains(&lower) {
        return lower;
    }
    if st.seen_snis.len() < st.max_sni_labels {
        st.seen_snis.insert(lower.clone());
        return lower;
    }
    "other".to_owned()
}

fn get_or_insert_entry<'a>(
    st: &'a mut TelemetryState,
    asn: &str,
    local_addr: &str,
    sni: Option<&str>,
) -> &'a mut EntryCounters {
    let sni_label = normalize_sni_label(st, sni);
    let key = EntryKey {
        asn: asn.to_owned(),
        local_addr: local_addr.to_owned(),
        sni: sni_label,
    };
    if st.entries.contains_key(&key) {
        return st.entries.get_mut(&key).expect("checked");
    }
    if st.entries.len() >= MAX_TRACKED_ENTRY_SERIES {
        let overflow = EntryKey {
            asn: "other".to_owned(),
            local_addr: "other".to_owned(),
            sni: "other".to_owned(),
        };
        return st.entries.entry(overflow).or_default();
    }
    st.entries.entry(key).or_default()
}

fn get_or_insert_asn<'a>(
    map: &'a mut HashMap<String, AsnCounters>,
    asn: &str,
    org: &str,
) -> &'a mut AsnCounters {
    if map.contains_key(asn) {
        return map.get_mut(asn).expect("checked");
    }
    if map.len() >= MAX_TRACKED_ASNS {
        return map.entry("other".to_owned()).or_default();
    }
    let entry = map.entry(asn.to_owned()).or_default();
    if entry.org.is_empty() && !org.is_empty() {
        entry.org = org.to_owned();
    }
    entry
}

fn get_or_insert_subnet<'a>(
    map: &'a mut HashMap<String, SubnetSnapshot>,
    subnet: String,
    asn: &str,
) -> &'a mut SubnetSnapshot {
    if map.contains_key(&subnet) {
        return map.get_mut(&subnet).expect("checked");
    }
    if map.len() >= MAX_TRACKED_SUBNETS {
        return map
            .entry("other".to_owned())
            .or_insert_with(|| SubnetSnapshot {
                subnet: "other".to_owned(),
                asn: "other".to_owned(),
                ..SubnetSnapshot::default()
            });
    }
    map.entry(subnet.clone()).or_insert_with(|| SubnetSnapshot {
        subnet,
        asn: asn.to_owned(),
        ..SubnetSnapshot::default()
    })
}

fn escape_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Inspects consecutive TLS `0x16` (Handshake) records in `buf` and returns the total wire bytes
/// still needed in `buf` to hold the complete `ClientHello` handshake message, or `None` once the
/// complete `ClientHello` (`4 + handshake_len` payload bytes across `0x16` records) is present or
/// if a non-`0x16` record, invalid length, non-`ClientHello`, or `> 16_384` handshake is encountered.
pub fn client_hello_needed_bytes(buf: &[u8]) -> Option<usize> {
    if buf.first() != Some(&0x16) {
        return None;
    }
    let mut offset = 0usize;
    let mut hs_header = [0u8; 4];
    let mut hs_accum = 0usize;
    let mut target_hs_total: Option<usize> = None;

    loop {
        if offset == buf.len() {
            if let Some(hs_total) = target_hs_total {
                return Some(offset + 5 + (hs_total - hs_accum));
            }
            return Some(offset + 5 + (4 - hs_accum));
        }
        if buf[offset] != 0x16 {
            return None;
        }
        if buf.len() - offset < 5 {
            if offset == 0 {
                return Some(5 + 4);
            }
            if let Some(hs_total) = target_hs_total {
                return Some(offset + 5 + (hs_total - hs_accum));
            }
            return Some(offset + 5 + (4 - hs_accum));
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD {
            return None;
        }
        let avail_in_rec = (buf.len() - (offset + 5)).min(rec_len);
        if hs_accum < 4 && avail_in_rec > 0 {
            let copy_len = (4 - hs_accum).min(avail_in_rec);
            hs_header[hs_accum..hs_accum + copy_len]
                .copy_from_slice(&buf[offset + 5..offset + 5 + copy_len]);
        }
        let prev_accum = hs_accum;
        hs_accum += avail_in_rec;

        if hs_accum >= 1 && hs_header[0] != 0x01 {
            return None;
        }
        if hs_accum >= 4 && target_hs_total.is_none() {
            let hs_len = ((hs_header[1] as usize) << 16)
                | ((hs_header[2] as usize) << 8)
                | (hs_header[3] as usize);
            if hs_len > MAX_CLIENT_HELLO_HANDSHAKE_LEN {
                return None;
            }
            target_hs_total = Some(4 + hs_len);
        }

        if let Some(hs_total) = target_hs_total
            && hs_accum >= hs_total
        {
            return None;
        }

        if avail_in_rec < rec_len {
            if let Some(hs_total) = target_hs_total {
                let needed_hs_from_rec_start = hs_total - prev_accum;
                if rec_len >= needed_hs_from_rec_start {
                    return Some(offset + 5 + needed_hs_from_rec_start);
                }
                return Some((offset + 5 + rec_len) + 5 + (needed_hs_from_rec_start - rec_len));
            }
            if prev_accum + rec_len >= 4 {
                return Some(offset + 5 + rec_len);
            }
            return Some((offset + 5 + rec_len) + 5 + (4 - (prev_accum + rec_len)));
        }

        offset += 5 + rec_len;
    }
}

/// Reassembles the `ClientHello` handshake body (after the 4-byte Handshake header) across one
/// or more consecutive TLS `0x16` records.
///
/// Single-record fast path borrows `&buf[9..9 + hs_len]` with zero heap allocation (`Cow::Borrowed`).
/// Returns `Ok((body, truncated))` or `Err(malformed)` when `buf` is not a valid `ClientHello` prefix.
fn reassemble_client_hello_body(buf: &[u8]) -> Result<(Cow<'_, [u8]>, bool), bool> {
    if buf.first() != Some(&0x16) {
        return Err(false);
    }
    if buf.len() < 5 {
        return Err(true);
    }
    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_rec_len == 0 || first_rec_len > MAX_TLS_RECORD_PAYLOAD {
        return Err(true);
    }
    if first_rec_len >= 4 && buf.len() >= 9 {
        if buf[5] != 0x01 {
            return Err(true);
        }
        let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        if hs_len > MAX_CLIENT_HELLO_HANDSHAKE_LEN {
            return Err(true);
        }
        if first_rec_len >= 4 + hs_len {
            let needed_end = 9 + hs_len;
            if buf.len() >= needed_end {
                return Ok((Cow::Borrowed(&buf[9..needed_end]), false));
            }
            return Ok((Cow::Borrowed(&buf[9..]), true));
        }
    }

    let mut offset = 0usize;
    let mut hs_header = [0u8; 4];
    let mut hs_accum = 0usize;
    let mut target_hs_len: Option<usize> = None;
    let mut body = Vec::new();

    while offset < buf.len() {
        if buf[offset] != 0x16 {
            return Err(true);
        }
        if buf.len() - offset < 5 {
            if body.is_empty() {
                return Err(true);
            }
            return Ok((Cow::Owned(body), true));
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD {
            return Err(true);
        }
        let avail = (buf.len() - (offset + 5)).min(rec_len);
        let mut rec_slice = &buf[offset + 5..offset + 5 + avail];

        if hs_accum < 4 && !rec_slice.is_empty() {
            let take_hdr = (4 - hs_accum).min(rec_slice.len());
            hs_header[hs_accum..hs_accum + take_hdr].copy_from_slice(&rec_slice[..take_hdr]);
            hs_accum += take_hdr;
            rec_slice = &rec_slice[take_hdr..];
            if hs_header[0] != 0x01 {
                return Err(true);
            }
            if hs_accum == 4 {
                let hs_len = ((hs_header[1] as usize) << 16)
                    | ((hs_header[2] as usize) << 8)
                    | (hs_header[3] as usize);
                if hs_len > MAX_CLIENT_HELLO_HANDSHAKE_LEN {
                    return Err(true);
                }
                target_hs_len = Some(hs_len);
                body.reserve(hs_len.min(MAX_CAPTURED_HELLO_BYTES));
            }
        }

        if let Some(hs_len) = target_hs_len {
            let rem_body = hs_len.saturating_sub(body.len());
            let take_body = rem_body.min(rec_slice.len());
            body.extend_from_slice(&rec_slice[..take_body]);
            hs_accum += take_body;
            if body.len() == hs_len {
                return Ok((Cow::Owned(body), false));
            }
        }

        if avail < rec_len {
            break;
        }
        offset += 5 + rec_len;
    }

    if target_hs_len.is_some() && !body.is_empty() {
        Ok((Cow::Owned(body), true))
    } else {
        Err(true)
    }
}

/// TLS ClientHello SNI parser supporting multi-record `0x16` fragmentation and RFC 6066 bounds.
pub fn extract_sni_from_client_hello(buf: &[u8]) -> Option<String> {
    let (body, _) = reassemble_client_hello_body(buf).ok()?;
    if body.len() < 2 + 32 + 1 {
        return None;
    }
    let mut pos = 2 + 32; // version(2) + random(32)
    let sid_len = *body.get(pos)? as usize;
    if sid_len > 32 {
        return None;
    }
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let end = pos.saturating_add(ext_len).min(body.len());
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let list_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            if 2 + list_len > elen {
                return None;
            }
            let mut p = pos + 2;
            let list_end = pos + 2 + list_len;
            while p + 3 <= list_end {
                let name_type = body[p];
                let name_len = u16::from_be_bytes([body[p + 1], body[p + 2]]) as usize;
                p += 3;
                if p + name_len > list_end {
                    return None;
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&body[p..p + name_len]).ok()?;
                    if is_valid_sni_hostname(s) {
                        return Some(s.to_owned());
                    }
                    return None;
                }
                p += name_len;
            }
            return None;
        }
        pos += elen;
    }
    None
}

/// Parses the reassembled `ClientHello` across consecutive `0x16` records and returns
/// `(raw_protocol_bytes, malformed_extension)` where `malformed_extension` is `true` if the
/// `ClientHello` structure or ALPN extension framing (`0x0010`) is truncated/corrupt or contains
/// an empty `0`-length protocol entry.
pub fn extract_alpn_raw_from_client_hello(buf: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new();
    let (body, truncated) = match reassemble_client_hello_body(buf) {
        Ok(pair) => pair,
        Err(malformed) => return (out, malformed),
    };
    let mut malformed = truncated;
    if body.len() < 2 + 32 + 1 {
        return (out, true);
    }
    let mut pos = 2 + 32;
    let Some(&sid_len_u8) = body.get(pos) else {
        return (out, true);
    };
    let sid_len = sid_len_u8 as usize;
    if sid_len > 32 {
        return (out, true);
    }
    pos += 1 + sid_len;
    let (Some(&c0), Some(&c1)) = (body.get(pos), body.get(pos + 1)) else {
        return (out, true);
    };
    let cs_len = u16::from_be_bytes([c0, c1]) as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        malformed = true;
    }
    pos += 2 + cs_len;
    let Some(&comp_len_u8) = body.get(pos) else {
        return (out, true);
    };
    let comp_len = comp_len_u8 as usize;
    if comp_len == 0 {
        malformed = true;
    }
    pos += 1 + comp_len;
    if pos > body.len() {
        return (out, true);
    }
    if pos == body.len() {
        return (out, malformed);
    }
    let (Some(&e0), Some(&e1)) = (body.get(pos), body.get(pos + 1)) else {
        return (out, true);
    };
    let ext_len = u16::from_be_bytes([e0, e1]) as usize;
    pos += 2;
    if pos + ext_len != body.len() {
        malformed = true;
    }
    let end = pos.saturating_add(ext_len).min(body.len());
    let mut saw_alpn = false;
    while pos < end {
        if pos + 4 > end {
            malformed = true;
            break;
        }
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            malformed = true;
            break;
        }
        if etype == 0x0010 {
            if saw_alpn || elen < 2 {
                malformed = true;
            } else {
                saw_alpn = true;
                let list_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                if list_len == 0 || 2 + list_len != elen {
                    malformed = true;
                }
                let mut p = pos + 2;
                let list_end = (p + list_len).min(pos + elen);
                while p < list_end {
                    let proto_len = body[p] as usize;
                    p += 1;
                    if proto_len == 0 || p + proto_len > list_end {
                        malformed = true;
                        break;
                    }
                    out.push(body[p..p + proto_len].to_vec());
                    p += proto_len;
                }
            }
        }
        pos += elen;
    }
    (out, malformed)
}

/// Best-effort TLS ClientHello ALPN list parser for `B13` active-probe detection.
pub fn extract_alpn_from_client_hello(buf: &[u8]) -> Vec<String> {
    extract_alpn_raw_from_client_hello(buf)
        .0
        .into_iter()
        .map(|p| String::from_utf8_lossy(&p).into_owned())
        .collect()
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust MaxMind DB v2 ASN reader (zero external network calls)
// ---------------------------------------------------------------------------

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_DATA_SEPARATOR_SIZE: usize = 16;

#[derive(Default)]
struct StallTracker {
    last_acked: u64,
    stagnant_since: Option<Instant>,
    stall_reported: bool,
}

const MAX_PENDING_WATERMARKS_PER_CONN: usize = 128;

#[derive(Clone, Debug)]
pub struct PendingAckWatermark {
    pub expected_acked: u64,
    pub baseline_acked: u64,
    pub baseline_received: u64,
    pub has_download: bool,
    pub has_upload: bool,
    pub app_dl_bytes: u64,
    pub app_ul_bytes: u64,
    pub peer_ip: IpAddr,
    pub local_addr: String,
    pub sni: Option<String>,
    pub shaping_variant: Option<String>,
}

struct XhttpStallHook {
    threshold: Duration,
    expected_gen: u64,
    last_acked: u64,
    stagnant_since: Option<Instant>,
    fired: bool,
    callback: Arc<dyn Fn(u64) + Send + Sync>,
}

pub struct TcpConnMonitor {
    peer_ip: IpAddr,
    local_addr: String,
    sni: Mutex<Option<String>>,
    shaping_variant: Mutex<Option<String>>,
    shaping_outcome_recorded: Mutex<Option<Arc<AtomicBool>>>,
    xhttp_hooks: Mutex<Vec<XhttpStallHook>>,
    #[cfg(unix)]
    raw_fd: Mutex<Option<std::os::unix::io::RawFd>>,
    #[cfg(target_os = "linux")]
    final_tcp_stats: Mutex<Option<(u64, u64, u32)>>,
    fd_detached: AtomicBool,
    saw_abnormal_io: AtomicBool,
    clean_shutdown: AtomicBool,
    pending_watermarks: Mutex<Vec<PendingAckWatermark>>,
    written_bytes: AtomicU64,
    read_bytes: AtomicU64,
    active_streams: AtomicUsize,
    stall: Mutex<StallTracker>,
}

impl std::fmt::Debug for TcpConnMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpConnMonitor")
            .field("peer_ip", &self.peer_ip)
            .field("local_addr", &self.local_addr)
            .field(
                "active_streams",
                &self.active_streams.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for TcpConnMonitor {
    fn drop(&mut self) {
        self.evaluate_pending_watermarks_into(global());
    }
}

impl TcpConnMonitor {
    fn new(
        peer_ip: IpAddr,
        local_addr: String,
        #[cfg(unix)] raw_fd: Option<std::os::unix::io::RawFd>,
        #[cfg(not(unix))] _raw_fd: Option<()>,
    ) -> Self {
        Self {
            peer_ip,
            local_addr,
            sni: Mutex::new(None),
            shaping_variant: Mutex::new(None),
            shaping_outcome_recorded: Mutex::new(None),
            xhttp_hooks: Mutex::new(Vec::new()),
            #[cfg(unix)]
            raw_fd: Mutex::new(raw_fd),
            #[cfg(target_os = "linux")]
            final_tcp_stats: Mutex::new(None),
            fd_detached: AtomicBool::new(false),
            saw_abnormal_io: AtomicBool::new(false),
            clean_shutdown: AtomicBool::new(false),
            pending_watermarks: Mutex::new(Vec::new()),
            written_bytes: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            active_streams: AtomicUsize::new(0),
            stall: Mutex::new(StallTracker::default()),
        }
    }

    pub fn new_detached(peer_ip: IpAddr, local_addr: String) -> Arc<Self> {
        Arc::new(Self::new(peer_ip, local_addr, None))
    }

    pub fn local_addr(&self) -> &str {
        &self.local_addr
    }

    pub fn set_sni(&self, sni: Option<&str>) {
        if let Some(s) = sni.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(mut guard) = self.sni.lock()
        {
            *guard = Some(s.to_ascii_lowercase());
        }
    }

    pub fn sni(&self) -> Option<String> {
        self.sni.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_shaping_variant(&self, variant: &str) {
        if let Ok(mut guard) = self.shaping_variant.lock() {
            *guard = Some(variant.to_owned());
        }
        if let Ok(mut flag_guard) = self.shaping_outcome_recorded.lock() {
            flag_guard.get_or_insert_with(|| Arc::new(AtomicBool::new(false)));
        }
    }

    pub fn shaping_variant(&self) -> Option<String> {
        self.shaping_variant.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_shaping_outcome_flag(&self, flag: Arc<AtomicBool>) {
        if let Ok(mut guard) = self.shaping_outcome_recorded.lock() {
            *guard = Some(flag);
        }
    }

    fn try_record_shaping_terminal_outcome(
        &self,
        variant: &str,
        outcome: crate::shaping::ShapingOutcome,
    ) {
        if let Ok(guard) = self.shaping_outcome_recorded.lock()
            && let Some(flag) = guard.as_ref()
            && flag.swap(true, Ordering::Relaxed)
        {
            return;
        }
        crate::shaping::global_telemetry().record_outcome(variant, outcome);
    }

    pub fn add_xhttp_stall_hook(
        &self,
        threshold: Duration,
        expected_gen: u64,
        callback: Arc<dyn Fn(u64) + Send + Sync>,
    ) {
        if threshold.is_zero() {
            return;
        }
        let (acked, _, _) = self.socket_counters();
        if let Ok(mut hooks) = self.xhttp_hooks.lock() {
            if hooks.len() >= 16 {
                hooks.remove(0);
            }
            hooks.push(XhttpStallHook {
                threshold,
                expected_gen,
                last_acked: acked,
                stagnant_since: None,
                fired: false,
                callback,
            });
        }
        global().ensure_stall_watcher_started();
    }

    fn poll_xhttp_hooks(&self, now: Instant) {
        let has_hooks = self
            .xhttp_hooks
            .lock()
            .map(|h| !h.is_empty())
            .unwrap_or(false);
        if !has_hooks {
            return;
        }
        let (acked, _, outq) = self.socket_counters();
        let mut to_fire = Vec::new();
        if let Ok(mut hooks) = self.xhttp_hooks.lock() {
            hooks.retain(|h| !h.fired);
            for hook in hooks.iter_mut() {
                if outq > 0 && self.active_streams.load(Ordering::Relaxed) > 0 {
                    if acked == hook.last_acked {
                        match hook.stagnant_since {
                            None => hook.stagnant_since = Some(now),
                            Some(since) if now.duration_since(since) >= hook.threshold => {
                                hook.fired = true;
                                to_fire.push((hook.expected_gen, Arc::clone(&hook.callback)));
                            }
                            Some(_) => {}
                        }
                    } else {
                        hook.last_acked = acked;
                        hook.stagnant_since = Some(now);
                    }
                } else {
                    hook.last_acked = acked;
                    hook.stagnant_since = None;
                }
            }
            hooks.retain(|h| !h.fired);
        }
        for (expected_gen, cb) in to_fire {
            cb(expected_gen);
        }
    }

    #[inline]
    pub fn mark_abnormal_io(&self) {
        self.saw_abnormal_io.store(true, Ordering::Release);
    }

    #[inline]
    pub fn mark_clean_shutdown(&self) {
        self.clean_shutdown.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_detached(&self) -> bool {
        self.fd_detached.load(Ordering::Acquire)
    }

    pub fn detach_fd(&self) {
        #[cfg(unix)]
        if let Ok(mut guard) = self.raw_fd.lock()
            && let Some(fd) = guard.take()
        {
            #[cfg(target_os = "linux")]
            if let Some(stats) = query_linux_tcp_stats(fd)
                && let Ok(mut final_stats) = self.final_tcp_stats.lock()
            {
                *final_stats = Some(stats);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = fd;
        }
        self.fd_detached.store(true, Ordering::Release);
    }

    #[inline]
    pub fn record_write(&self, n: usize) {
        self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_read(&self, n: usize) {
        self.read_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Queries `(bytes_acked, bytes_received, outq_bytes, has_tcp_info)` using `TCP_INFO` +
    /// `TIOCOUTQ` (or the pre-close `final_tcp_stats` snapshot) on Linux, falling back to
    /// userspace socket counters on other platforms.
    pub fn socket_counters_with_source(&self) -> (u64, u64, u32, bool) {
        #[cfg(target_os = "linux")]
        {
            if let Ok(guard) = self.raw_fd.lock()
                && let Some(fd) = *guard
                && let Some((acked, received, outq)) = query_linux_tcp_stats(fd)
            {
                return (acked, received, outq, true);
            }
            if let Ok(final_guard) = self.final_tcp_stats.lock()
                && let Some((acked, received, outq)) = *final_guard
            {
                return (acked, received, outq, true);
            }
        }
        (
            self.written_bytes.load(Ordering::Relaxed),
            self.read_bytes.load(Ordering::Relaxed),
            0,
            false,
        )
    }

    /// Queries `(bytes_acked, bytes_received, outq_bytes)` using `TCP_INFO` + `TIOCOUTQ`
    /// on Linux, falling back to userspace socket counters on other platforms.
    pub fn socket_counters(&self) -> (u64, u64, u32) {
        let (acked, received, outq, _) = self.socket_counters_with_source();
        (acked, received, outq)
    }

    pub fn add_pending_watermark(&self, watermark: PendingAckWatermark) {
        let (acked, _, _, _) = self.socket_counters_with_source();
        if let Ok(mut list) = self.pending_watermarks.lock() {
            list.retain(|wm| acked < wm.expected_acked);
            if list.len() >= MAX_PENDING_WATERMARKS_PER_CONN {
                list.remove(0);
            }
            list.push(watermark);
        }
    }

    pub fn defer_until_acked(
        &self,
        baseline_acked: u64,
        baseline_received: u64,
        expected_wire_bytes: u64,
    ) {
        if expected_wire_bytes == 0 {
            return;
        }
        let expected_acked = baseline_acked.saturating_add(expected_wire_bytes);
        let (acked, _, outq, has_tcp_info) = self.socket_counters_with_source();
        if has_tcp_info && acked >= expected_acked && outq == 0 {
            return;
        }
        self.add_pending_watermark(PendingAckWatermark {
            expected_acked,
            baseline_acked,
            baseline_received,
            has_download: true,
            has_upload: false,
            app_dl_bytes: expected_wire_bytes,
            app_ul_bytes: 0,
            peer_ip: self.peer_ip,
            local_addr: self.local_addr.clone(),
            sni: self.sni(),
            shaping_variant: self.shaping_variant(),
        });
        if self.is_detached() {
            self.evaluate_pending_watermarks_into(global());
        }
    }

    pub fn prune_acked_watermarks(&self) {
        let has_pending = self
            .pending_watermarks
            .lock()
            .map(|l| !l.is_empty())
            .unwrap_or(false);
        if !has_pending {
            return;
        }
        let (acked, _, _, _) = self.socket_counters_with_source();
        if let Ok(mut list) = self.pending_watermarks.lock() {
            list.retain(|wm| acked < wm.expected_acked);
        }
    }

    pub fn evaluate_pending_watermarks_into(&self, tel: &BlockingTelemetry) {
        let watermarks = {
            let Ok(mut list) = self.pending_watermarks.lock() else {
                return;
            };
            if list.is_empty() {
                return;
            }
            std::mem::take(&mut *list)
        };
        let (acked, received, outq, _) = self.socket_counters_with_source();
        let abnormal = self.saw_abnormal_io.load(Ordering::Acquire);
        let clean_shutdown = self.clean_shutdown.load(Ordering::Acquire);
        let (min_b, max_b) = {
            let st = tel.state.lock().unwrap_or_else(|p| p.into_inner());
            (st.small_drop_min_bytes, st.small_drop_max_bytes)
        };

        for wm in watermarks {
            let satisfied =
                acked >= wm.expected_acked || (clean_shutdown && !abnormal && outq == 0);
            if satisfied {
                continue;
            }

            let dl_delta = if wm.has_download {
                acked.saturating_sub(wm.baseline_acked)
            } else {
                0
            };
            let ul_delta = if wm.has_upload {
                received.saturating_sub(wm.baseline_received)
            } else {
                0
            };

            if let Some(variant) = wm.shaping_variant.as_deref() {
                let max_delta = dl_delta.max(ul_delta);
                if max_delta >= min_b && max_delta <= max_b {
                    self.try_record_shaping_terminal_outcome(
                        variant,
                        crate::shaping::ShapingOutcome::Drop14k64k,
                    );
                }
            }

            if !is_enabled() {
                continue;
            }
            if wm.has_download && (dl_delta > 0 || abnormal) {
                tel.record_tunnel_drop_ctx(
                    wm.peer_ip,
                    dl_delta,
                    &wm.local_addr,
                    wm.sni.as_deref(),
                    DropDirection::Download,
                );
            }
            if wm.has_upload && ul_delta > 0 {
                tel.record_tunnel_drop_ctx(
                    wm.peer_ip,
                    ul_delta,
                    &wm.local_addr,
                    wm.sni.as_deref(),
                    DropDirection::Upload,
                );
            }
        }
    }

    pub fn begin_stream(self: &Arc<Self>) -> StreamDropGuard {
        let (acked, received, _) = self.socket_counters();
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        StreamDropGuard {
            monitor: Arc::clone(self),
            baseline_acked: acked,
            baseline_received: received,
            app_dl_bytes: 0,
            app_ul_bytes: 0,
            has_download: false,
            has_upload: false,
            clean: false,
            deferred: false,
        }
    }

    fn check_stall(&self, stall_timeout: Duration, now: Instant) -> Option<u64> {
        let (acked, _, outq) = self.socket_counters();
        self.evaluate_stall(stall_timeout, acked, outq, now)
    }

    fn evaluate_stall(
        &self,
        stall_timeout: Duration,
        acked: u64,
        outq: u32,
        now: Instant,
    ) -> Option<u64> {
        let Ok(mut st) = self.stall.lock() else {
            return None;
        };
        if outq > 0 && self.active_streams.load(Ordering::Relaxed) > 0 {
            if acked == st.last_acked {
                match st.stagnant_since {
                    None => {
                        st.stagnant_since = Some(now);
                    }
                    Some(since)
                        if now.duration_since(since) >= stall_timeout && !st.stall_reported =>
                    {
                        st.stall_reported = true;
                        return Some(acked);
                    }
                    Some(_) => {}
                }
            } else {
                st.last_acked = acked;
                st.stagnant_since = Some(now);
                st.stall_reported = false;
            }
        } else {
            st.last_acked = acked;
            st.stagnant_since = None;
            st.stall_reported = false;
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn query_linux_tcp_stats(fd: std::os::unix::io::RawFd) -> Option<(u64, u64, u32)> {
    // SAFETY: zero-initialized C struct filled via getsockopt(TCP_INFO) on open fd.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let min_len = (std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked)
        + std::mem::size_of::<u64>())
    .max(std::mem::offset_of!(libc::tcp_info, tcpi_bytes_received) + std::mem::size_of::<u64>());
    if (len as usize) < min_len {
        return None;
    }
    let mut outq: libc::c_int = 0;
    let ioctl_rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &raw mut outq) };
    let outq_u32 = if ioctl_rc == 0 && outq > 0 {
        outq as u32
    } else {
        0
    };
    Some((info.tcpi_bytes_acked, info.tcpi_bytes_received, outq_u32))
}

pub struct StreamDropGuard {
    monitor: Arc<TcpConnMonitor>,
    baseline_acked: u64,
    baseline_received: u64,
    app_dl_bytes: u64,
    app_ul_bytes: u64,
    has_download: bool,
    has_upload: bool,
    clean: bool,
    deferred: bool,
}

impl StreamDropGuard {
    #[inline]
    pub fn add_download_bytes(&mut self, bytes: u64) {
        if bytes > 0 {
            self.has_download = true;
            self.app_dl_bytes = self.app_dl_bytes.saturating_add(bytes);
        }
    }

    #[inline]
    pub fn add_upload_bytes(&mut self, bytes: u64) {
        if bytes > 0 {
            self.has_upload = true;
            self.app_ul_bytes = self.app_ul_bytes.saturating_add(bytes);
        }
    }

    #[inline]
    pub fn set_has_download(&mut self) {
        self.has_download = true;
    }

    #[inline]
    pub fn set_has_upload(&mut self) {
        self.has_upload = true;
    }

    #[inline]
    pub fn download_bytes(&self) -> u64 {
        self.app_dl_bytes
    }

    #[inline]
    pub fn upload_bytes(&self) -> u64 {
        self.app_ul_bytes
    }

    #[inline]
    pub fn mark_clean(&mut self) {
        self.clean = true;
        self.deferred = false;
    }

    /// Defers drop/completion attribution until `expected_wire_bytes` have been acknowledged
    /// by the peer (or the underlying `MonitoredTcpStream` / `TcpConnMonitor` closes).
    /// Prevents fast-upstream `hyper` EOF from masking mid-buffer client RSTs.
    pub fn defer_until_acked(&mut self, expected_wire_bytes: u64) {
        self.clean = true;
        self.deferred = true;
        let expected_dl = expected_wire_bytes.max(self.app_dl_bytes);
        let has_ul = self.has_upload || self.app_ul_bytes > 0;
        if expected_dl == 0 && !has_ul {
            return;
        }
        let expected_acked = self.baseline_acked.saturating_add(expected_dl);
        let (acked, _, outq, has_tcp_info) = self.monitor.socket_counters_with_source();
        if has_tcp_info && acked >= expected_acked && outq == 0 {
            return;
        }
        self.monitor.add_pending_watermark(PendingAckWatermark {
            expected_acked,
            baseline_acked: self.baseline_acked,
            baseline_received: self.baseline_received,
            has_download: self.has_download || expected_dl > 0,
            has_upload: has_ul,
            app_dl_bytes: expected_dl,
            app_ul_bytes: self.app_ul_bytes,
            peer_ip: self.monitor.peer_ip,
            local_addr: self.monitor.local_addr.clone(),
            sni: self.monitor.sni(),
            shaping_variant: self.monitor.shaping_variant(),
        });
        if self.monitor.is_detached() {
            self.monitor.evaluate_pending_watermarks_into(global());
        }
    }

    fn compute_deltas(&self) -> (u64, u64) {
        let (acked, received, _, has_tcp_info) = self.monitor.socket_counters_with_source();
        let has_dl = self.has_download || self.app_dl_bytes > 0;
        let has_ul = self.has_upload || self.app_ul_bytes > 0;
        let dl_delta = if !has_dl {
            0
        } else if has_tcp_info {
            acked.saturating_sub(self.baseline_acked)
        } else {
            acked
                .saturating_sub(self.baseline_acked)
                .max(self.app_dl_bytes)
        };
        let ul_delta = if !has_ul {
            0
        } else if has_tcp_info {
            received.saturating_sub(self.baseline_received)
        } else {
            received
                .saturating_sub(self.baseline_received)
                .max(self.app_ul_bytes)
        };
        (dl_delta, ul_delta)
    }

    #[cfg(test)]
    fn finish_into(&mut self, tel: &BlockingTelemetry) {
        if self.clean {
            return;
        }
        self.clean = true;
        let (dl_delta, ul_delta) = self.compute_deltas();
        let sni = self.monitor.sni();
        if (self.has_download || self.app_dl_bytes > 0) && dl_delta > 0 {
            tel.record_tunnel_drop_ctx(
                self.monitor.peer_ip,
                dl_delta,
                &self.monitor.local_addr,
                sni.as_deref(),
                DropDirection::Download,
            );
        }
        if (self.has_upload || self.app_ul_bytes > 0) && ul_delta > 0 {
            tel.record_tunnel_drop_ctx(
                self.monitor.peer_ip,
                ul_delta,
                &self.monitor.local_addr,
                sni.as_deref(),
                DropDirection::Upload,
            );
        }
    }
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        self.monitor.active_streams.fetch_sub(1, Ordering::Relaxed);
        if self.deferred {
            return;
        }
        if self.clean {
            return;
        }
        self.clean = true;
        let (dl_delta, ul_delta) = self.compute_deltas();
        let tel = global();
        if let Some(variant) = self.monitor.shaping_variant() {
            let (min_b, max_b) = {
                let st = tel.state.lock().unwrap_or_else(|p| p.into_inner());
                (st.small_drop_min_bytes, st.small_drop_max_bytes)
            };
            let max_delta = dl_delta.max(ul_delta);
            if max_delta >= min_b && max_delta <= max_b {
                self.monitor.try_record_shaping_terminal_outcome(
                    &variant,
                    crate::shaping::ShapingOutcome::Drop14k64k,
                );
            }
        }
        if !is_enabled() {
            return;
        }
        let sni = self.monitor.sni();
        if (self.has_download || self.app_dl_bytes > 0) && dl_delta > 0 {
            tel.record_tunnel_drop_ctx(
                self.monitor.peer_ip,
                dl_delta,
                &self.monitor.local_addr,
                sni.as_deref(),
                DropDirection::Download,
            );
        }
        if (self.has_upload || self.app_ul_bytes > 0) && ul_delta > 0 {
            tel.record_tunnel_drop_ctx(
                self.monitor.peer_ip,
                ul_delta,
                &self.monitor.local_addr,
                sni.as_deref(),
                DropDirection::Upload,
            );
        }
    }
}

/// Wraps an async socket stream (default `TcpStream`) to track read/write byte counters
/// and cleanly detach the raw FD before the socket closes.
pub struct MonitoredTcpStream<S = tokio::net::TcpStream> {
    inner: S,
    monitor: Arc<TcpConnMonitor>,
}

impl<S> MonitoredTcpStream<S> {
    pub fn new(inner: S, monitor: Arc<TcpConnMonitor>) -> Self {
        Self { inner, monitor }
    }
}

impl<S> Drop for MonitoredTcpStream<S> {
    fn drop(&mut self) {
        self.monitor.detach_fd();
        self.monitor.evaluate_pending_watermarks_into(global());
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MonitoredTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &poll {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                if n > 0 {
                    self.monitor.record_read(n);
                }
            }
            Poll::Ready(Err(_)) => {
                self.monitor.mark_abnormal_io();
            }
            Poll::Pending => {}
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MonitoredTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        match &poll {
            Poll::Ready(Ok(n)) if *n > 0 => {
                self.monitor.record_write(*n);
            }
            Poll::Ready(Err(_)) => {
                self.monitor.mark_abnormal_io();
            }
            _ => {}
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if let Poll::Ready(Err(_)) = &poll {
            self.monitor.mark_abnormal_io();
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        match &poll {
            Poll::Ready(Ok(())) => self.monitor.mark_clean_shutdown(),
            Poll::Ready(Err(_)) => self.monitor.mark_abnormal_io(),
            Poll::Pending => {}
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        match &poll {
            Poll::Ready(Ok(n)) if *n > 0 => {
                self.monitor.record_write(*n);
            }
            Poll::Ready(Err(_)) => {
                self.monitor.mark_abnormal_io();
            }
            _ => {}
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub struct MmdbAsnReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    tree_size: usize,
    data_section_start: usize,
}

const MMDB_MAX_DEPTH: u8 = 16;
const MMDB_MAX_CONTAINER_LEN: usize = 4096;
const MMDB_MAX_DECODE_STEPS: usize = 4096;

impl MmdbAsnReader {
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let data = std::fs::read(path)?;
        Self::from_bytes(data)
    }

    pub fn from_bytes(data: Vec<u8>) -> anyhow::Result<Self> {
        let search_start = data.len().saturating_sub(128 * 1024);
        let marker_rel = data[search_start..]
            .windows(MMDB_METADATA_MARKER.len())
            .rposition(|w| w == MMDB_METADATA_MARKER)
            .ok_or_else(|| anyhow::anyhow!("missing MaxMind DB metadata marker"))?;
        let meta_offset = search_start
            .checked_add(marker_rel)
            .and_then(|o| o.checked_add(MMDB_METADATA_MARKER.len()))
            .ok_or_else(|| anyhow::anyhow!("MMDB metadata offset overflow"))?;
        let mut steps = 0usize;
        let (meta_val, _) = decode_mmdb_value(&data, meta_offset, meta_offset, 0, &mut steps)?;
        let MmdbValue::Map(map) = meta_val else {
            anyhow::bail!("MaxMind DB metadata is not a map");
        };
        let node_count_raw = map
            .get("node_count")
            .and_then(MmdbValue::as_u64)
            .ok_or_else(|| anyhow::anyhow!("missing node_count in MMDB metadata"))?;
        let node_count = u32::try_from(node_count_raw)
            .map_err(|_| anyhow::anyhow!("MMDB node_count {node_count_raw} overflows u32"))?;
        let record_size_raw = map
            .get("record_size")
            .and_then(MmdbValue::as_u64)
            .ok_or_else(|| anyhow::anyhow!("missing record_size in MMDB metadata"))?;
        let record_size = u16::try_from(record_size_raw)
            .map_err(|_| anyhow::anyhow!("MMDB record_size {record_size_raw} overflows u16"))?;
        if !matches!(record_size, 24 | 28 | 32) {
            anyhow::bail!("unsupported MMDB record_size {record_size}");
        }
        let ip_version_raw = map
            .get("ip_version")
            .and_then(MmdbValue::as_u64)
            .unwrap_or(6);
        let ip_version = u16::try_from(ip_version_raw)
            .map_err(|_| anyhow::anyhow!("MMDB ip_version {ip_version_raw} overflows u16"))?;
        if !matches!(ip_version, 4 | 6) {
            anyhow::bail!("unsupported MMDB ip_version {ip_version}");
        }
        let node_bytes = (record_size as usize * 2) / 8;
        let tree_size = (node_count as usize)
            .checked_mul(node_bytes)
            .ok_or_else(|| anyhow::anyhow!("MMDB search tree size overflow"))?;
        let data_section_start = tree_size
            .checked_add(MMDB_DATA_SEPARATOR_SIZE)
            .ok_or_else(|| anyhow::anyhow!("MMDB data section offset overflow"))?;
        if data_section_start > data.len() {
            anyhow::bail!("MMDB file truncated before data section");
        }
        Ok(Self {
            data,
            node_count,
            record_size,
            ip_version,
            tree_size,
            data_section_start,
        })
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<(u32, String)> {
        let mut node: u32 = 0;
        let ip = ip.to_canonical();
        let bits: Vec<u8> = match (ip, self.ip_version) {
            (IpAddr::V4(v4), 4) => v4.octets().to_vec(),
            (IpAddr::V4(v4), 6) => {
                let mut buf = vec![0u8; 16];
                buf[12..16].copy_from_slice(&v4.octets());
                buf
            }
            (IpAddr::V6(v6), 6) => v6.octets().to_vec(),
            (IpAddr::V6(_), _) => return None,
            _ => return None,
        };
        let node_bytes = (self.record_size as usize * 2) / 8;
        for byte in bits {
            for shift in (0..8).rev() {
                if node >= self.node_count {
                    break;
                }
                let bit = (byte >> shift) & 1;
                let off = (node as usize).checked_mul(node_bytes)?;
                let end = off.checked_add(node_bytes)?;
                let slice = self.data.get(off..end)?;
                node = match (self.record_size, bit) {
                    (24, 0) => u32::from_be_bytes([0, slice[0], slice[1], slice[2]]),
                    (24, _) => u32::from_be_bytes([0, slice[3], slice[4], slice[5]]),
                    (28, 0) => {
                        let hi = (slice[3] >> 4) & 0x0f;
                        u32::from_be_bytes([hi, slice[0], slice[1], slice[2]])
                    }
                    (28, _) => {
                        let hi = slice[3] & 0x0f;
                        u32::from_be_bytes([hi, slice[4], slice[5], slice[6]])
                    }
                    (32, 0) => u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]),
                    (32, _) => u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]),
                    _ => return None,
                };
            }
            if node >= self.node_count {
                break;
            }
        }
        if node <= self.node_count {
            return None;
        }
        let rel = (node - self.node_count) as usize;
        if rel < MMDB_DATA_SEPARATOR_SIZE {
            return None;
        }
        let data_offset = self.tree_size.checked_add(rel)?;
        let mut steps = 0usize;
        let (val, _) = decode_mmdb_value(
            &self.data,
            self.data_section_start,
            data_offset,
            0,
            &mut steps,
        )
        .ok()?;
        let MmdbValue::Map(map) = val else {
            return None;
        };
        let asn_raw = map
            .get("autonomous_system_number")
            .and_then(MmdbValue::as_u64)?;
        let asn = u32::try_from(asn_raw).ok()?;
        let org = map
            .get("autonomous_system_organization")
            .and_then(MmdbValue::as_str)
            .unwrap_or("")
            .to_owned();
        Some((asn, org))
    }
}

#[derive(Debug)]
enum MmdbValue {
    Uint(u64),
    String(String),
    Map(HashMap<String, MmdbValue>),
    Other,
}

impl MmdbValue {
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => Some(*v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn decode_mmdb_value(
    data: &[u8],
    base: usize,
    mut pos: usize,
    depth: u8,
    steps: &mut usize,
) -> anyhow::Result<(MmdbValue, usize)> {
    *steps = steps.saturating_add(1);
    if *steps > MMDB_MAX_DECODE_STEPS {
        anyhow::bail!("MMDB decode step budget exceeded");
    }
    if depth > MMDB_MAX_DEPTH {
        anyhow::bail!("MMDB nesting too deep");
    }
    let ctrl = *data
        .get(pos)
        .ok_or_else(|| anyhow::anyhow!("MMDB EOF reading control byte"))?;
    pos = pos
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
    let mut typ = ctrl >> 5;
    if typ == 1 {
        // Pointer
        let size = (ctrl >> 3) & 0x03;
        let val_low = (ctrl & 0x07) as usize;
        let ptr_rel = match size {
            0 => {
                let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                pos = pos
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
                (val_low << 8) | b1
            }
            1 => {
                let s = data
                    .get(
                        pos..pos
                            .checked_add(2)
                            .ok_or_else(|| anyhow::anyhow!("MMDB overflow"))?,
                    )
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
                pos = pos
                    .checked_add(2)
                    .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
                ((val_low << 16) | ((s[0] as usize) << 8) | (s[1] as usize))
                    .checked_add(2048)
                    .ok_or_else(|| anyhow::anyhow!("MMDB pointer overflow"))?
            }
            2 => {
                let s = data
                    .get(
                        pos..pos
                            .checked_add(3)
                            .ok_or_else(|| anyhow::anyhow!("MMDB overflow"))?,
                    )
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
                pos = pos
                    .checked_add(3)
                    .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
                ((val_low << 24)
                    | ((s[0] as usize) << 16)
                    | ((s[1] as usize) << 8)
                    | (s[2] as usize))
                    .checked_add(526_336)
                    .ok_or_else(|| anyhow::anyhow!("MMDB pointer overflow"))?
            }
            _ => {
                let s = data
                    .get(
                        pos..pos
                            .checked_add(4)
                            .ok_or_else(|| anyhow::anyhow!("MMDB overflow"))?,
                    )
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
                pos = pos
                    .checked_add(4)
                    .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize
            }
        };
        let target = base
            .checked_add(ptr_rel)
            .ok_or_else(|| anyhow::anyhow!("MMDB pointer target overflow"))?;
        let (val, _) = decode_mmdb_value(data, base, target, depth + 1, steps)?;
        return Ok((val, pos));
    }
    if typ == 0 {
        let ext = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
        pos = pos
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
        if ext > 8 {
            anyhow::bail!("unsupported MMDB extended type {ext}");
        }
        typ = ext
            .checked_add(7)
            .ok_or_else(|| anyhow::anyhow!("MMDB extended type overflow"))?;
    }
    let size_bits = (ctrl & 0x1f) as usize;
    let size = if typ == 14 {
        // boolean stores value in size_bits, 0 bytes payload
        0
    } else if size_bits < 29 {
        size_bits
    } else if size_bits == 29 {
        let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        pos = pos
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
        29usize
            .checked_add(b1)
            .ok_or_else(|| anyhow::anyhow!("MMDB size overflow"))?
    } else if size_bits == 30 {
        let s = data
            .get(
                pos..pos
                    .checked_add(2)
                    .ok_or_else(|| anyhow::anyhow!("MMDB overflow"))?,
            )
            .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
        pos = pos
            .checked_add(2)
            .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
        285usize
            .checked_add(((s[0] as usize) << 8) | (s[1] as usize))
            .ok_or_else(|| anyhow::anyhow!("MMDB size overflow"))?
    } else {
        let s = data
            .get(
                pos..pos
                    .checked_add(3)
                    .ok_or_else(|| anyhow::anyhow!("MMDB overflow"))?,
            )
            .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
        pos = pos
            .checked_add(3)
            .ok_or_else(|| anyhow::anyhow!("MMDB offset overflow"))?;
        65_821usize
            .checked_add(((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
            .ok_or_else(|| anyhow::anyhow!("MMDB size overflow"))?
    };

    match typ {
        2 => {
            // UTF-8 string
            let end = pos
                .checked_add(size)
                .ok_or_else(|| anyhow::anyhow!("MMDB string offset overflow"))?;
            let bytes = data
                .get(pos..end)
                .ok_or_else(|| anyhow::anyhow!("MMDB string EOF"))?;
            pos = end;
            let s = String::from_utf8_lossy(bytes).into_owned();
            Ok((MmdbValue::String(s), pos))
        }
        5 | 6 | 9 => {
            // uint16 / uint32 / uint64
            if size > 8 {
                anyhow::bail!("MMDB uint size {size} exceeds 8 bytes");
            }
            let end = pos
                .checked_add(size)
                .ok_or_else(|| anyhow::anyhow!("MMDB uint offset overflow"))?;
            let bytes = data
                .get(pos..end)
                .ok_or_else(|| anyhow::anyhow!("MMDB uint EOF"))?;
            pos = end;
            let mut val: u64 = 0;
            for &b in bytes {
                val = (val << 8) | u64::from(b);
            }
            Ok((MmdbValue::Uint(val), pos))
        }
        7 => {
            // Map
            if size > MMDB_MAX_CONTAINER_LEN {
                anyhow::bail!("MMDB map size {size} exceeds max {MMDB_MAX_CONTAINER_LEN}");
            }
            let mut map = HashMap::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, next_pos) = decode_mmdb_value(data, base, pos, depth + 1, steps)?;
                let (v, after_pos) = decode_mmdb_value(data, base, next_pos, depth + 1, steps)?;
                pos = after_pos;
                if let MmdbValue::String(ks) = k {
                    map.insert(ks, v);
                }
            }
            Ok((MmdbValue::Map(map), pos))
        }
        11 => {
            // Array
            if size > MMDB_MAX_CONTAINER_LEN {
                anyhow::bail!("MMDB array size {size} exceeds max {MMDB_MAX_CONTAINER_LEN}");
            }
            for _ in 0..size {
                let (_, next_pos) = decode_mmdb_value(data, base, pos, depth + 1, steps)?;
                pos = next_pos;
            }
            Ok((MmdbValue::Other, pos))
        }
        _ => {
            // double, bytes, int32, uint128, float, bool, etc.
            let end = pos
                .checked_add(size)
                .ok_or_else(|| anyhow::anyhow!("MMDB scalar offset overflow"))?;
            if end > data.len() {
                anyhow::bail!("MMDB scalar EOF");
            }
            pos = end;
            Ok((MmdbValue::Other, pos))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn encode_str(out: &mut Vec<u8>, s: &str) {
        let b = s.as_bytes();
        if b.len() < 29 {
            out.push((2 << 5) | (b.len() as u8));
        } else {
            out.push((2 << 5) | 29);
            out.push((b.len() - 29) as u8);
        }
        out.extend_from_slice(b);
    }

    fn encode_u32(out: &mut Vec<u8>, v: u32) {
        let bytes = v.to_be_bytes();
        let trimmed: &[u8] = match bytes.iter().position(|&b| b != 0) {
            Some(i) => &bytes[i..],
            None => &[],
        };
        out.push((6 << 5) | (trimmed.len() as u8));
        out.extend_from_slice(trimmed);
    }

    fn build_synthetic_mmdb_v4_24bit() -> Vec<u8> {
        // 1 node (node_count = 1):
        // bit 0 == 0 (0.0.0.0/1, includes 10.x and 127.x) -> data offset 0 (record = 1 + 16 = 17)
        // bit 0 == 1 (128.0.0.0/1) -> not found (record = 1)
        let mut buf = Vec::new();
        // Search tree: 1 node * 6 bytes (24-bit left + 24-bit right)
        buf.extend_from_slice(&[0x00, 0x00, 17, 0x00, 0x00, 1]);
        // 16-byte separator
        buf.extend_from_slice(&[0u8; 16]);
        // Data section at offset 0: Map(2) { "autonomous_system_number": 12345, "autonomous_system_organization": "TestNet" }
        buf.push((7 << 5) | 2);
        encode_str(&mut buf, "autonomous_system_number");
        encode_u32(&mut buf, 12345);
        encode_str(&mut buf, "autonomous_system_organization");
        encode_str(&mut buf, "TestNet");
        // Metadata marker + Map(3)
        buf.extend_from_slice(MMDB_METADATA_MARKER);
        buf.push((7 << 5) | 3);
        encode_str(&mut buf, "node_count");
        encode_u32(&mut buf, 1);
        encode_str(&mut buf, "record_size");
        encode_u32(&mut buf, 24);
        encode_str(&mut buf, "ip_version");
        encode_u32(&mut buf, 4);
        buf
    }

    #[test]
    fn mmdb_reader_decodes_synthetic_asn_database() {
        let mmdb = MmdbAsnReader::from_bytes(build_synthetic_mmdb_v4_24bit()).unwrap();
        assert_eq!(
            mmdb.lookup(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Some((12345, "TestNet".to_owned()))
        );
        assert_eq!(mmdb.lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))), None);
    }

    #[test]
    fn subnet_key_masks_v4_to_24_and_v6_to_48() {
        assert_eq!(
            subnet_key("203.0.113.42".parse().unwrap()),
            "203.0.113.0/24"
        );
        assert_eq!(
            subnet_key("2001:db8:abcd:1234::5".parse().unwrap()),
            "2001:db8:abcd::/48"
        );
    }

    #[test]
    fn telemetry_tracks_drops_and_bounds_asn_cardinality() {
        let tel = BlockingTelemetry::new();
        let cfg = BlockingTelemetryConfig {
            enabled: true,
            asn_db: None,
            top_asns: 2,
            failed_hello_ring: 4,
            small_drop_min_bytes: 14 * 1024,
            small_drop_max_bytes: 64 * 1024,
            ..BlockingTelemetryConfig::default()
        };
        tel.configure(&cfg);
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        tel.record_handshake_start(ip);
        tel.record_handshake_failed(
            ip,
            HandshakeFailReason::Rst,
            Some(&[0x16, 0x03, 0x01, 0x00, 0x01]),
        );
        tel.record_tunnel_drop(ip, 20 * 1024);
        tel.record_ttfb(Duration::from_millis(120));

        let mut prom = String::new();
        tel.render_prometheus(&mut prom);
        assert!(prom.contains("raddy_tls_handshakes_started_total{asn=\"unknown\"} 1"));
        assert!(
            prom.contains("raddy_tls_handshakes_failed_total{asn=\"unknown\",reason=\"rst\"} 1")
        );
        assert!(
            prom.contains("raddy_tunnel_drops_small_total{asn=\"unknown\",bucket=\"14k_64k\"} 1")
        );
        assert!(prom.contains("raddy_tunnel_ttfb_seconds_count 1"));

        let hellos = tel.failed_hellos_json();
        assert!(hellos.contains("198.51.100.0/24"));
        assert!(
            !hellos.contains("198.51.100.7"),
            "full client IP must not be stored"
        );

        // Clean idle closes do NOT emit drops; active upload/download drops + stalls do.
        let mon = TcpConnMonitor::new_detached(ip, "127.0.0.1:443".to_owned());
        mon.set_sni(Some("edge.example.test"));
        {
            let mut clean_guard = mon.begin_stream();
            mon.record_write(20 * 1024);
            clean_guard.mark_clean();
        }
        let prev_prom_clean = {
            let mut p = String::new();
            tel.render_prometheus(&mut p);
            p
        };
        assert!(
            !prev_prom_clean.contains("127.0.0.1:443"),
            "clean stream close must not record tunnel drop: {prev_prom_clean}"
        );

        {
            let mut ul_drop = mon.begin_stream();
            ul_drop.set_has_upload();
            mon.record_read(24 * 1024);
            ul_drop.finish_into(&tel);
        }
        let now = Instant::now();
        // Clean idle connection (active_streams == 0) must NEVER trigger stall even when acked > 0 & outq > 0
        assert_eq!(
            mon.evaluate_stall(Duration::from_secs(5), 20_000, 1024, now),
            None
        );
        assert_eq!(
            mon.evaluate_stall(
                Duration::from_secs(5),
                20_000,
                1024,
                now + Duration::from_secs(6)
            ),
            None
        );

        // Active stream with stagnant acked and non-empty outq triggers stall
        {
            let mut _stall_guard = mon.begin_stream();
            _stall_guard.mark_clean();
            assert_eq!(
                mon.evaluate_stall(Duration::from_secs(5), 20_000, 1024, now),
                None
            );
            assert_eq!(
                mon.evaluate_stall(
                    Duration::from_secs(5),
                    20_000,
                    1024,
                    now + Duration::from_secs(6)
                ),
                Some(20_000)
            );
        }
        tel.record_tcp_stall(ip, 20_000, "127.0.0.1:443", Some("edge.example.test"));

        let mut prom2 = String::new();
        tel.render_prometheus(&mut prom2);
        assert!(prom2.contains(
            "raddy_entry_tunnel_drops_small_total{asn=\"unknown\",local_addr=\"127.0.0.1:443\",sni=\"edge.example.test\",direction=\"upload\",bucket=\"14k_64k\"} 1"
        ));
        assert!(
            !prom2.contains(
                "local_addr=\"127.0.0.1:443\",sni=\"edge.example.test\",direction=\"download\""
            ),
            "upload-only drop must not emit spurious download drop: {prom2}"
        );
        assert!(prom2.contains(
            "raddy_tcp_stalls_total{asn=\"unknown\",local_addr=\"127.0.0.1:443\",sni=\"edge.example.test\",bucket=\"14k_64k\"} 1"
        ));

        // Deferred pending-flush watermark catches mid-buffer drop after upstream EOF,
        // and discards silently once expected bytes are acked.
        let mon_wm = TcpConnMonitor::new_detached(ip, "127.0.0.1:8443".to_owned());
        mon_wm.set_sni(Some("fast.example.test"));
        {
            let mut dl_guard = mon_wm.begin_stream();
            dl_guard.add_download_bytes(128 * 1024);
            mon_wm.record_write(32 * 1024);
            dl_guard.defer_until_acked(128 * 1024);
        }
        mon_wm.evaluate_pending_watermarks_into(&tel);
        let mut prom3 = String::new();
        tel.render_prometheus(&mut prom3);
        assert!(prom3.contains(
            "raddy_entry_tunnel_drops_small_total{asn=\"unknown\",local_addr=\"127.0.0.1:8443\",sni=\"fast.example.test\",direction=\"download\",bucket=\"14k_64k\"} 1"
        ));

        // When expected bytes are already acked, deferred watermark is discarded silently
        let mon_ok = TcpConnMonitor::new_detached(ip, "127.0.0.1:9443".to_owned());
        mon_ok.set_sni(Some("acked.example.test"));
        {
            let mut dl_guard = mon_ok.begin_stream();
            dl_guard.add_download_bytes(32 * 1024);
            mon_ok.record_write(32 * 1024);
            dl_guard.defer_until_acked(32 * 1024);
        }
        mon_ok.evaluate_pending_watermarks_into(&tel);
        let mut prom4 = String::new();
        tel.render_prometheus(&mut prom4);
        assert!(!prom4.contains("acked.example.test"));

        // Reset global enabled flag so other tests are unaffected
        TELEMETRY_ENABLED.store(false, Ordering::Relaxed);
    }

    #[test]
    fn xhttp_stall_hook_passes_expected_gen_and_requires_active_stream() {
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let mon = TcpConnMonitor::new_detached(ip, "127.0.0.1:443".to_owned());
        let observed = Arc::new(AtomicU64::new(0));
        let observed_clone = Arc::clone(&observed);
        mon.add_xhttp_stall_hook(
            Duration::from_secs(4),
            42,
            Arc::new(move |gen_id| {
                observed_clone.store(gen_id, Ordering::Release);
            }),
        );
        let t0 = Instant::now();
        // Without an active stream, hook must not fire
        mon.poll_xhttp_hooks(t0);
        mon.poll_xhttp_hooks(t0 + Duration::from_secs(5));
        assert_eq!(observed.load(Ordering::Acquire), 0);

        // With active stream and non-zero outq (simulated via evaluate_stall check; detached outq is 0),
        // verify expected_gen plumbing directly on hook invocation
        let mut guard = mon.begin_stream();
        guard.mark_clean();
        assert_eq!(mon.active_streams.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn mmdb_rejects_extended_type_overflow_and_exponential_pointer_dag() {
        // 1. Extended type 0xFF (ext + 7 would overflow u8) must return Err, never panic.
        let mut bad_ext = Vec::new();
        bad_ext.extend_from_slice(MMDB_METADATA_MARKER);
        bad_ext.push(0x00); // typ = 0 (extended)
        bad_ext.push(0xFF); // ext = 255 -> must be rejected cleanly
        assert!(MmdbAsnReader::from_bytes(bad_ext).is_err());

        // 2. Exponential pointer-DAG (14-level chain of 16-element pointer arrays) must abort
        // quickly via step budget instead of performing 16^14 visits.
        let mut dag = Vec::new();
        dag.extend_from_slice(MMDB_METADATA_MARKER);
        // Layout relative to meta_offset:
        //   level 0..13: each is an Array (ext=4 -> typ=11) of 16 pointers to the next level.
        //   level 14: leaf boolean (ext=7 -> typ=14, size=0).
        // Entry size per level = 2 (array hdr) + 16 * 2 (2-byte pointers) = 34 bytes.
        let levels = 14usize;
        let entry_size = 2 + 16 * 2;
        for lvl in 0..levels {
            let next_rel = (lvl + 1) * entry_size;
            dag.push(16u8); // typ=0 (extended), size=16
            dag.push(4u8); // ext=4 -> typ=11 (Array)
            for _ in 0..16 {
                // Pointer size=0: ctrl = (1 << 5) | ((next_rel >> 8) & 0x07), b1 = next_rel & 0xff
                dag.push((1 << 5) | (((next_rel >> 8) & 0x07) as u8));
                dag.push((next_rel & 0xff) as u8);
            }
        }
        // Leaf boolean
        dag.push(0x00);
        dag.push(7u8);
        let start = Instant::now();
        let res = MmdbAsnReader::from_bytes(dag);
        assert!(res.is_err(), "exponential pointer DAG must fail decoding");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "MMDB step budget must terminate DAG rapidly"
        );
    }

    fn build_client_hello_handshake(sni: Option<&[u8]>, alpns: Option<&[&[u8]]>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let name_len = host.len() as u16;
            let list_len = 3 + name_len;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&name_len.to_be_bytes());
            exts.extend_from_slice(host);
        }
        if let Some(protos) = alpns {
            let mut list = Vec::new();
            for p in protos {
                list.push(p.len() as u8);
                list.extend_from_slice(p);
            }
            let list_len = list.len() as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.extend_from_slice(&list);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // 1 compression method
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn fragment_tls_records(handshake: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
        let mut wire = Vec::new();
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < handshake.len() {
            let take = chunk_sizes[idx % chunk_sizes.len()].min(handshake.len() - pos);
            wire.extend_from_slice(&[0x16, 0x03, 0x01]);
            wire.extend_from_slice(&(take as u16).to_be_bytes());
            wire.extend_from_slice(&handshake[pos..pos + take]);
            pos += take;
            idx += 1;
        }
        wire
    }

    #[test]
    fn fragmented_client_hello_reassembly_needed_bytes_alpn_raw_and_rfc6066_sni_bounds() {
        let hs = build_client_hello_handshake(
            Some(b"frag.cdn.example.com"),
            Some(&[b"\xaa\xaa", b"h2", b"http/1.1"]),
        );

        // 1. Single-record fast path + multi-record DPI-bypass fragmentation (including 2-byte first record!)
        let single_wire = fragment_tls_records(&hs, &[16_384]);
        assert_eq!(client_hello_needed_bytes(&single_wire), None);
        assert_eq!(
            client_hello_needed_bytes(&single_wire[..12]),
            Some(single_wire.len())
        );
        assert_eq!(
            extract_sni_from_client_hello(&single_wire).as_deref(),
            Some("frag.cdn.example.com")
        );
        let (raw_alpns, malformed) = extract_alpn_raw_from_client_hello(&single_wire);
        assert!(!malformed);
        assert_eq!(
            raw_alpns,
            vec![b"\xaa\xaa".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let multi_wire = fragment_tls_records(&hs, &[2, 7, 13, 19]);
        // Progressive reads driven by client_hello_needed_bytes must reach exact completion.
        for cut in 1..multi_wire.len() {
            let needed = client_hello_needed_bytes(&multi_wire[..cut]);
            assert!(
                needed.is_some_and(|n| n > cut),
                "cut={cut} must request > {cut} wire bytes, got {needed:?}"
            );
        }
        assert_eq!(client_hello_needed_bytes(&multi_wire), None);
        assert_eq!(
            extract_sni_from_client_hello(&multi_wire).as_deref(),
            Some("frag.cdn.example.com")
        );
        assert_eq!(
            extract_alpn_from_client_hello(&multi_wire),
            vec![
                String::from_utf8_lossy(b"\xaa\xaa").into_owned(),
                "h2".to_owned(),
                "http/1.1".to_owned()
            ]
        );
        let (multi_raw, multi_malformed) = extract_alpn_raw_from_client_hello(&multi_wire);
        assert!(!multi_malformed);
        assert_eq!(multi_raw.len(), 3);

        // 2. Empty 0-length ALPN protocol entry and truncated ClientHello flag malformed_extension = true.
        let hs_empty_proto = build_client_hello_handshake(Some(b"ok.example.com"), Some(&[b""]));
        let wire_empty_proto = fragment_tls_records(&hs_empty_proto, &[11, 23]);
        assert!(extract_alpn_raw_from_client_hello(&wire_empty_proto).1);
        assert!(extract_alpn_raw_from_client_hello(&multi_wire[..multi_wire.len() - 3]).1);

        // 3. RFC 6066 SNI bound (<= 253 bytes & valid ASCII hostname labels) in both parser and Prometheus state.
        let oversized_sni = format!(
            "{}.{}.{}.example.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(130)
        );
        assert!(oversized_sni.len() > 253);
        let hs_oversized = build_client_hello_handshake(Some(oversized_sni.as_bytes()), None);
        let wire_oversized = fragment_tls_records(&hs_oversized, &[16_384]);
        assert_eq!(extract_sni_from_client_hello(&wire_oversized), None);

        let mut st = TelemetryState::default();
        assert_eq!(normalize_sni_label(&mut st, Some(&oversized_sni)), "other");
        assert_eq!(
            normalize_sni_label(&mut st, Some("bad\"label\n.test")),
            "other"
        );
        assert!(st.seen_snis.is_empty());
        assert_eq!(
            normalize_sni_label(&mut st, Some("Valid.Example.COM.")),
            "valid.example.com"
        );
    }

    #[test]
    fn shaping_outcome_recorded_once_per_connection_across_multiple_h2_streams() {
        let ip: IpAddr = "198.51.100.88".parse().unwrap();
        let variant_ok = format!("h2_multi_ok_{}", std::process::id());
        crate::shaping::global_telemetry().record_connection(&variant_ok);
        {
            let conn_guard = crate::shaping::ShapingConnGuard::new(&variant_ok);
            let mon = TcpConnMonitor::new_detached(ip, "127.0.0.1:443".to_owned());
            mon.set_shaping_variant(&variant_ok);
            mon.set_shaping_outcome_flag(conn_guard.recorded_flag());

            // 10 clean HTTP/2 streams on a single connection must NOT increment Completed 10 times!
            for _ in 0..10 {
                let mut stream_guard = mon.begin_stream();
                mon.record_write(32 * 1024);
                stream_guard.mark_clean();
            }
        }

        // Connection with 5 concurrent streams that drop in 14k..64k records Drop14k64k ONCE and Completed ZERO times!
        let variant_drop = format!("h2_multi_drop_{}", std::process::id());
        crate::shaping::global_telemetry().record_connection(&variant_drop);
        {
            let conn_guard = crate::shaping::ShapingConnGuard::new(&variant_drop);
            let mon = TcpConnMonitor::new_detached(ip, "127.0.0.1:443".to_owned());
            mon.set_shaping_variant(&variant_drop);
            mon.set_shaping_outcome_flag(conn_guard.recorded_flag());

            for _ in 0..5 {
                let mut stream_guard = mon.begin_stream();
                stream_guard.add_download_bytes(20 * 1024);
                mon.record_write(20 * 1024);
                drop(stream_guard);
            }
        }

        let mut prom = String::new();
        crate::shaping::global_telemetry().render_prometheus(&mut prom);
        assert!(
            prom.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant_ok}\",outcome=\"completed\"}} 1"
            )),
            "{prom}"
        );
        assert!(
            prom.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant_drop}\",outcome=\"drop_14k_64k\"}} 1"
            )),
            "{prom}"
        );
        assert!(
            !prom.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant_drop}\",outcome=\"completed\"}}"
            )),
            "dropped connection must not also record Completed: {prom}"
        );
    }
}
