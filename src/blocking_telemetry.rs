use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    net::{IpAddr, Ipv6Addr},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use crate::config::BlockingTelemetryConfig;

const MAX_TRACKED_ASNS: usize = 4096;
const MAX_TRACKED_SUBNETS: usize = 4096;
const MAX_CAPTURED_HELLO_BYTES: usize = 512;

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
    small_drop_min_bytes: u64,
    small_drop_max_bytes: u64,
    failed_hello_ring_cap: usize,
    asns: HashMap<String, AsnCounters>,
    subnets: HashMap<String, SubnetSnapshot>,
    failed_hellos: VecDeque<FailedClientHello>,
}

impl Default for TelemetryState {
    fn default() -> Self {
        Self {
            top_asns: 50,
            small_drop_min_bytes: 14 * 1024,
            small_drop_max_bytes: 64 * 1024,
            failed_hello_ring_cap: 0,
            asns: HashMap::new(),
            subnets: HashMap::new(),
            failed_hellos: VecDeque::new(),
        }
    }
}

pub struct BlockingTelemetry {
    asn_db: RwLock<Option<Arc<MmdbAsnReader>>>,
    state: Mutex<TelemetryState>,
    ttfb_buckets: [AtomicU64; 9], // 8 finite + +Inf
    ttfb_sum_micros: AtomicU64,
    ttfb_count: AtomicU64,
    capture_hellos: AtomicBool,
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
            ttfb_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            ttfb_sum_micros: AtomicU64::new(0),
            ttfb_count: AtomicU64::new(0),
            capture_hellos: AtomicBool::new(false),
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
            st.small_drop_min_bytes = cfg.small_drop_min_bytes;
            st.small_drop_max_bytes = cfg.small_drop_max_bytes;
            st.failed_hello_ring_cap = cfg.failed_hello_ring;
            while st.failed_hellos.len() > st.failed_hello_ring_cap {
                st.failed_hellos.pop_front();
            }
        }
        self.capture_hellos
            .store(cfg.enabled && cfg.failed_hello_ring > 0, Ordering::Relaxed);
        TELEMETRY_ENABLED.store(cfg.enabled, Ordering::Relaxed);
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

    pub fn record_handshake_complete(&self, ip: IpAddr) {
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
    }

    pub fn record_handshake_failed(
        &self,
        ip: IpAddr,
        reason: HandshakeFailReason,
        raw_hello: Option<&[u8]>,
    ) {
        if !is_enabled() {
            return;
        }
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
        let (rows, other) = {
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
            (items, other)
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

/// Best-effort TLS ClientHello SNI parser for failed-hello diagnostics.
fn extract_sni_from_client_hello(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // record(5) + handshake hdr(4) + version(2) + random(32)
    let sid_len = *buf.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *buf.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize;
    pos += 2;
    let end = (pos + ext_len).min(buf.len());
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let name_type = buf[pos + 2];
            let name_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if name_type == 0x00 && 5 + name_len <= elen {
                return std::str::from_utf8(&buf[pos + 5..pos + 5 + name_len])
                    .ok()
                    .map(ToOwned::to_owned);
            }
        }
        pos += elen;
    }
    None
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust MaxMind DB v2 ASN reader (zero external network calls)
// ---------------------------------------------------------------------------

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_DATA_SEPARATOR_SIZE: usize = 16;

pub struct MmdbAsnReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    tree_size: usize,
    data_section_start: usize,
}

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
        let meta_offset = search_start + marker_rel + MMDB_METADATA_MARKER.len();
        let (meta_val, _) = decode_mmdb_value(&data, meta_offset, meta_offset, 0)?;
        let MmdbValue::Map(map) = meta_val else {
            anyhow::bail!("MaxMind DB metadata is not a map");
        };
        let node_count = map
            .get("node_count")
            .and_then(MmdbValue::as_u64)
            .ok_or_else(|| anyhow::anyhow!("missing node_count in MMDB metadata"))?
            as u32;
        let record_size = map
            .get("record_size")
            .and_then(MmdbValue::as_u64)
            .ok_or_else(|| anyhow::anyhow!("missing record_size in MMDB metadata"))?
            as u16;
        if !matches!(record_size, 24 | 28 | 32) {
            anyhow::bail!("unsupported MMDB record_size {record_size}");
        }
        let ip_version = map
            .get("ip_version")
            .and_then(MmdbValue::as_u64)
            .unwrap_or(6) as u16;
        let node_bytes = (record_size as usize * 2) / 8;
        let tree_size = (node_count as usize)
            .checked_mul(node_bytes)
            .ok_or_else(|| anyhow::anyhow!("MMDB search tree size overflow"))?;
        let data_section_start = tree_size + MMDB_DATA_SEPARATOR_SIZE;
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
                let off = (node as usize) * node_bytes;
                let slice = self.data.get(off..off + node_bytes)?;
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
        let data_offset = self.tree_size + rel;
        let (val, _) =
            decode_mmdb_value(&self.data, self.data_section_start, data_offset, 0).ok()?;
        let MmdbValue::Map(map) = val else {
            return None;
        };
        let asn = map
            .get("autonomous_system_number")
            .and_then(MmdbValue::as_u64)? as u32;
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
) -> anyhow::Result<(MmdbValue, usize)> {
    if depth > 16 {
        anyhow::bail!("MMDB nesting too deep");
    }
    let ctrl = *data
        .get(pos)
        .ok_or_else(|| anyhow::anyhow!("MMDB EOF reading control byte"))?;
    pos += 1;
    let mut typ = ctrl >> 5;
    if typ == 1 {
        // Pointer
        let size = (ctrl >> 3) & 0x03;
        let val_low = (ctrl & 0x07) as usize;
        let ptr_rel = match size {
            0 => {
                let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                pos += 1;
                (val_low << 8) | b1
            }
            1 => {
                let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                let b2 = *data
                    .get(pos + 1)
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                pos += 2;
                ((val_low << 16) | (b1 << 8) | b2) + 2048
            }
            2 => {
                let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                let b2 = *data
                    .get(pos + 1)
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                let b3 = *data
                    .get(pos + 2)
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
                pos += 3;
                ((val_low << 24) | (b1 << 16) | (b2 << 8) | b3) + 526_336
            }
            _ => {
                let s = data
                    .get(pos..pos + 4)
                    .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
                pos += 4;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize
            }
        };
        let (val, _) = decode_mmdb_value(data, base, base + ptr_rel, depth + 1)?;
        return Ok((val, pos));
    }
    if typ == 0 {
        let ext = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))?;
        pos += 1;
        typ = ext + 7;
    }
    let size_bits = (ctrl & 0x1f) as usize;
    let size = if typ == 14 {
        // boolean stores value in size_bits, 0 bytes payload
        0
    } else if size_bits < 29 {
        size_bits
    } else if size_bits == 29 {
        let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        pos += 1;
        29 + b1
    } else if size_bits == 30 {
        let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        let b2 = *data
            .get(pos + 1)
            .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        pos += 2;
        285 + ((b1 << 8) | b2)
    } else {
        let b1 = *data.get(pos).ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        let b2 = *data
            .get(pos + 1)
            .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        let b3 = *data
            .get(pos + 2)
            .ok_or_else(|| anyhow::anyhow!("MMDB EOF"))? as usize;
        pos += 3;
        65_821 + ((b1 << 16) | (b2 << 8) | b3)
    };

    match typ {
        2 => {
            // UTF-8 string
            let bytes = data
                .get(pos..pos + size)
                .ok_or_else(|| anyhow::anyhow!("MMDB string EOF"))?;
            pos += size;
            let s = String::from_utf8_lossy(bytes).into_owned();
            Ok((MmdbValue::String(s), pos))
        }
        5 | 6 | 9 => {
            // uint16 / uint32 / uint64
            let bytes = data
                .get(pos..pos + size)
                .ok_or_else(|| anyhow::anyhow!("MMDB uint EOF"))?;
            pos += size;
            let mut val: u64 = 0;
            for &b in bytes {
                val = (val << 8) | u64::from(b);
            }
            Ok((MmdbValue::Uint(val), pos))
        }
        7 => {
            // Map
            let mut map = HashMap::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, next_pos) = decode_mmdb_value(data, base, pos, depth + 1)?;
                let (v, after_pos) = decode_mmdb_value(data, base, next_pos, depth + 1)?;
                pos = after_pos;
                if let MmdbValue::String(ks) = k {
                    map.insert(ks, v);
                }
            }
            Ok((MmdbValue::Map(map), pos))
        }
        11 => {
            // Array
            for _ in 0..size {
                let (_, next_pos) = decode_mmdb_value(data, base, pos, depth + 1)?;
                pos = next_pos;
            }
            Ok((MmdbValue::Other, pos))
        }
        _ => {
            // double, bytes, int32, uint128, float, bool, etc.
            if pos + size > data.len() {
                anyhow::bail!("MMDB scalar EOF");
            }
            pos += size;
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

        // Reset global enabled flag so other tests are unaffected
        TELEMETRY_ENABLED.store(false, Ordering::Relaxed);
    }
}
