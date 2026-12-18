use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    net::IpAddr,
    sync::{
        Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use base64::Engine as _;
use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::blocking_telemetry::MmdbAsnReader;

pub const DEFAULT_REPORT_PATH: &str = "/_raddy/report";
pub const MAX_REPORT_BODY_BYTES: usize = 4096;
pub const HEADER_REPORT_TS: &str = "x-raddy-report-ts";
pub const HEADER_REPORT_SIG: &str = "x-raddy-report-sig";

const DEFAULT_MAX_SNI_LABELS: usize = 64;
const MAX_LABEL_BYTES: usize = 253;
const MIN_HMAC_SECRET_BYTES: usize = 16;
const MAX_RAW_ASNS_TRACKED: usize = 4096;
const MAX_REPORT_SERIES_TRACKED: usize = 16_384;
const MAX_FAILING_ASNS_PER_ENTRY: usize = 4096;
const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;

static GLOBAL_CLIENT_REPORTS: OnceLock<ClientReportStore> = OnceLock::new();
static CLIENT_REPORTS_ENABLED: AtomicBool = AtomicBool::new(false);

/// Returns the process-wide [`ClientReportStore`] singleton.
#[inline]
pub fn global() -> &'static ClientReportStore {
    GLOBAL_CLIENT_REPORTS.get_or_init(ClientReportStore::disabled)
}

/// Fast lock-free check used on request hot paths before inspecting paths/headers.
#[inline]
pub fn is_enabled() -> bool {
    CLIENT_REPORTS_ENABLED.load(Ordering::Relaxed)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ClientReportsConfig {
    pub enabled: bool,
    pub path: String,
    pub hmac_secret: String,
    pub max_skew_secs: u64,
    pub top_asns: usize,
    pub max_entries: usize,
    pub ru_asn_alert_threshold: usize,
    pub failure_window_secs: u64,
}

impl Default for ClientReportsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: DEFAULT_REPORT_PATH.to_owned(),
            hmac_secret: String::new(),
            max_skew_secs: 300,
            top_asns: 32,
            max_entries: 128,
            ru_asn_alert_threshold: 3,
            failure_window_secs: 600,
        }
    }
}

impl ClientReportsConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let path = self.path.trim();
        if path.is_empty() || !path.starts_with('/') {
            bail!("client_reports.path must start with '/'");
        }
        if path.contains(['\r', '\n', '\0', ' ']) {
            bail!("client_reports.path contains invalid characters");
        }
        let secret = decode_hmac_secret(&self.hmac_secret)?;
        if secret.len() < MIN_HMAC_SECRET_BYTES {
            bail!(
                "client_reports.hmac_secret must be at least {MIN_HMAC_SECRET_BYTES} bytes when enabled"
            );
        }
        if self.top_asns == 0 || self.top_asns > 1024 {
            bail!("client_reports.top_asns must be between 1 and 1024");
        }
        if self.max_entries == 0 || self.max_entries > 4096 {
            bail!("client_reports.max_entries must be between 1 and 4096");
        }
        if self.ru_asn_alert_threshold == 0 {
            bail!("client_reports.ru_asn_alert_threshold must be >= 1");
        }
        if self.failure_window_secs == 0 {
            bail!("client_reports.failure_window_secs must be >= 1");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportOutcome {
    Ok,
    Silence,
    Rst,
    Stall,
    TlsError,
    Other,
}

impl ReportOutcome {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ok" => Self::Ok,
            "silence" => Self::Silence,
            "rst" => Self::Rst,
            "stall" => Self::Stall,
            "tls_error" | "tls-error" | "tlserror" => Self::TlsError,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Silence => "silence",
            Self::Rst => "rst",
            Self::Stall => "stall",
            Self::TlsError => "tls_error",
            Self::Other => "other",
        }
    }

    #[inline]
    pub fn is_failure(self) -> bool {
        !matches!(self, Self::Ok)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ClientReportPayload {
    #[serde(default)]
    pub entry: String,
    #[serde(default)]
    pub local_addr: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub stall_kb: Option<u64>,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecordedClientReport {
    pub entry: String,
    pub sni: String,
    pub asn: String,
    pub outcome: ReportOutcome,
    pub transport: String,
    pub stall_kb: Option<u64>,
    pub rtt_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportVerifyResult {
    Accepted(RecordedClientReport),
    /// Missing/invalid signature, stale timestamp, or disabled endpoint.
    /// Callers MUST fall through to normal site/decoy handling (zero probe oracle).
    Unauthorized,
    /// Authenticated request whose body exceeded 4096 bytes or failed JSON validation.
    InvalidPayload,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ClientReportMetricRow {
    pub entry: String,
    pub sni: String,
    pub asn: String,
    pub outcome: ReportOutcome,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct EntryFailureSummary {
    pub entry: String,
    pub failing_asns: usize,
    pub total_reports: u64,
    pub failure_reports: u64,
    pub alert_triggered: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ClientReportsSummary {
    pub enabled: bool,
    pub failure_window_secs: u64,
    pub ru_asn_alert_threshold: usize,
    pub entries: Vec<EntryFailureSummary>,
    pub counters: Vec<ClientReportMetricRow>,
}

#[derive(Clone)]
struct StoreRuntimeConfig {
    enabled: bool,
    path: String,
    hmac_key: Option<hmac::Key>,
    max_skew_secs: u64,
    top_asns: usize,
    max_entries: usize,
    max_sni_labels: usize,
    ru_asn_alert_threshold: usize,
    failure_window_secs: u64,
}

impl Default for StoreRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: DEFAULT_REPORT_PATH.to_owned(),
            hmac_key: None,
            max_skew_secs: 300,
            top_asns: 32,
            max_entries: 128,
            max_sni_labels: DEFAULT_MAX_SNI_LABELS,
            ru_asn_alert_threshold: 3,
            failure_window_secs: 600,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ReportSeriesKey {
    entry: String,
    sni: String,
    asn: String,
    outcome: ReportOutcome,
}

#[derive(Default)]
struct ReportStoreState {
    seen_entries: HashSet<String>,
    known_entry_labels: HashSet<String>,
    seen_snis: HashSet<String>,
    asn_totals: HashMap<String, u64>,
    counts: HashMap<ReportSeriesKey, u64>,
    failing_asns_by_entry: HashMap<String, HashMap<String, u64>>,
    /// Bounded replay-dedup cache mapping `(ts_secs, hmac_tag)` -> accepted `now_unix`.
    seen_replays: HashMap<(u64, [u8; 32]), u64>,
}

pub struct ClientReportStore {
    cfg: RwLock<StoreRuntimeConfig>,
    state: Mutex<ReportStoreState>,
}

impl ClientReportStore {
    pub fn disabled() -> Self {
        Self {
            cfg: RwLock::new(StoreRuntimeConfig::default()),
            state: Mutex::new(ReportStoreState::default()),
        }
    }

    pub fn new(config: &ClientReportsConfig) -> Result<Self> {
        Self::from_config(config)
    }

    pub fn configure(&self, config: &ClientReportsConfig) -> Result<()> {
        config.validate()?;
        let runtime = build_runtime_config(config)?;
        let enabled = runtime.enabled;
        {
            let mut guard = self.cfg.write().unwrap_or_else(|p| p.into_inner());
            *guard = runtime;
        }
        CLIENT_REPORTS_ENABLED.store(enabled, Ordering::Relaxed);
        Ok(())
    }

    /// Configures this store in-place while also updating the process-wide enabled flag only
    /// when called via [`global`]; local test stores can use [`Self::new`] without touching global state.
    pub fn from_config(config: &ClientReportsConfig) -> Result<Self> {
        config.validate()?;
        let runtime = build_runtime_config(config)?;
        Ok(Self {
            cfg: RwLock::new(runtime),
            state: Mutex::new(ReportStoreState::default()),
        })
    }

    pub fn with_max_sni_labels(self, max_sni_labels: usize) -> Self {
        self.set_max_sni_labels(max_sni_labels);
        self
    }

    pub fn set_max_sni_labels(&self, max_sni_labels: usize) {
        let mut guard = self.cfg.write().unwrap_or_else(|p| p.into_inner());
        guard.max_sni_labels = max_sni_labels.max(1);
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.read().unwrap_or_else(|p| p.into_inner()).enabled
    }

    pub fn path(&self) -> String {
        self.cfg
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .path
            .clone()
    }

    pub fn matches_path(&self, req_path: &str) -> bool {
        let guard = self.cfg.read().unwrap_or_else(|p| p.into_inner());
        guard.enabled && req_path == guard.path
    }

    /// Verifies headers and ingests a signed failure report using the current system clock.
    pub fn submit(
        &self,
        ts_header: Option<&str>,
        sig_header: Option<&str>,
        raw_body: &[u8],
        resolved_asn: Option<u32>,
    ) -> ReportVerifyResult {
        self.submit_at(
            ts_header,
            sig_header,
            raw_body,
            resolved_asn,
            current_unix_secs(),
        )
    }

    /// Verifies headers and ingests a signed failure report using `now_unix`.
    pub fn submit_at(
        &self,
        ts_header: Option<&str>,
        sig_header: Option<&str>,
        raw_body: &[u8],
        resolved_asn: Option<u32>,
        now_unix: u64,
    ) -> ReportVerifyResult {
        self.submit_inner(
            ts_header,
            sig_header,
            raw_body,
            resolved_asn,
            None,
            None,
            now_unix,
        )
    }

    /// Verifies headers and ingests a signed failure report, resolving `peer_ip` via `asn_db`
    /// only when the JSON payload omits `asn`. Never stores or logs `peer_ip`.
    pub fn submit_with_mmdb(
        &self,
        ts_header: Option<&str>,
        sig_header: Option<&str>,
        raw_body: &[u8],
        peer_ip: Option<IpAddr>,
        asn_db: Option<&MmdbAsnReader>,
    ) -> ReportVerifyResult {
        self.submit_with_mmdb_at(
            ts_header,
            sig_header,
            raw_body,
            peer_ip,
            asn_db,
            current_unix_secs(),
        )
    }

    pub fn submit_with_mmdb_at(
        &self,
        ts_header: Option<&str>,
        sig_header: Option<&str>,
        raw_body: &[u8],
        peer_ip: Option<IpAddr>,
        asn_db: Option<&MmdbAsnReader>,
        now_unix: u64,
    ) -> ReportVerifyResult {
        self.submit_inner(
            ts_header, sig_header, raw_body, None, peer_ip, asn_db, now_unix,
        )
    }

    /// Convenience wrapper extracting `X-Raddy-Report-Ts` and `X-Raddy-Report-Sig` from `http::HeaderMap`.
    pub fn submit_headers_at(
        &self,
        headers: &http::HeaderMap,
        raw_body: &[u8],
        resolved_asn: Option<u32>,
        now_unix: u64,
    ) -> ReportVerifyResult {
        let ts = headers.get(HEADER_REPORT_TS).and_then(|v| v.to_str().ok());
        let sig = headers.get(HEADER_REPORT_SIG).and_then(|v| v.to_str().ok());
        self.submit_at(ts, sig, raw_body, resolved_asn, now_unix)
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_inner(
        &self,
        ts_header: Option<&str>,
        sig_header: Option<&str>,
        raw_body: &[u8],
        resolved_asn: Option<u32>,
        peer_ip: Option<IpAddr>,
        asn_db: Option<&MmdbAsnReader>,
        now_unix: u64,
    ) -> ReportVerifyResult {
        let cfg = self.cfg.read().unwrap_or_else(|p| p.into_inner()).clone();
        if !cfg.enabled {
            return ReportVerifyResult::Unauthorized;
        }
        let Some(hmac_key) = cfg.hmac_key.as_ref() else {
            return ReportVerifyResult::Unauthorized;
        };
        let Some(ts_raw) = ts_header.map(str::trim).filter(|s| !s.is_empty()) else {
            return ReportVerifyResult::Unauthorized;
        };
        let Some(sig_raw) = sig_header.map(str::trim).filter(|s| !s.is_empty()) else {
            return ReportVerifyResult::Unauthorized;
        };
        let Some(sig_bytes) = decode_hex_32(sig_raw) else {
            return ReportVerifyResult::Unauthorized;
        };

        // Always perform constant-time HMAC verification before timestamp skew rejection
        // to avoid leaking whether signature vs timestamp check failed.
        let mut msg = Vec::with_capacity(ts_raw.len() + 1 + raw_body.len());
        msg.extend_from_slice(ts_raw.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(raw_body);
        if hmac::verify(hmac_key, &msg, &sig_bytes).is_err() {
            return ReportVerifyResult::Unauthorized;
        }

        let Ok(ts_secs) = ts_raw.parse::<u64>() else {
            return ReportVerifyResult::Unauthorized;
        };
        if now_unix.abs_diff(ts_secs) > cfg.max_skew_secs {
            return ReportVerifyResult::Unauthorized;
        }

        // Bounded replay deduplication within the timestamp skew window (MED-01).
        {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let replay_ttl = cfg.max_skew_secs.saturating_mul(2).max(1);
            let replay_key = (ts_secs, sig_bytes);
            if let Some(&seen_at) = st.seen_replays.get(&replay_key)
                && now_unix.saturating_sub(seen_at) <= replay_ttl
            {
                return ReportVerifyResult::Unauthorized;
            }
            if st.seen_replays.len() >= MAX_REPLAY_CACHE_ENTRIES {
                st.seen_replays
                    .retain(|_, &mut seen_at| now_unix.saturating_sub(seen_at) <= replay_ttl);
                if st.seen_replays.len() >= MAX_REPLAY_CACHE_ENTRIES {
                    // Evict oldest quarter to stay O(1) amortized under flood.
                    let mut entries: Vec<((u64, [u8; 32]), u64)> =
                        st.seen_replays.iter().map(|(&k, &v)| (k, v)).collect();
                    entries.sort_by_key(|(_, seen_at)| *seen_at);
                    let drop_n = (MAX_REPLAY_CACHE_ENTRIES / 4).max(1);
                    for (k, _) in entries.into_iter().take(drop_n) {
                        st.seen_replays.remove(&k);
                    }
                }
            }
            st.seen_replays.insert(replay_key, now_unix);
        }

        if raw_body.len() > MAX_REPORT_BODY_BYTES {
            return ReportVerifyResult::InvalidPayload;
        }
        let Ok(payload) = serde_json::from_slice::<ClientReportPayload>(raw_body) else {
            return ReportVerifyResult::InvalidPayload;
        };

        let raw_entry = payload.entry.trim();
        if raw_entry.is_empty() {
            return ReportVerifyResult::InvalidPayload;
        }

        // Resolve ASN from payload first, else optional pre-resolved ASN, else MMDB lookup.
        // Client IP is never stored or logged.
        let asn_num = payload
            .asn
            .or(resolved_asn)
            .or_else(|| peer_ip.and_then(|ip| asn_db.and_then(|db| db.lookup(ip).map(|(n, _)| n))));
        let raw_asn = match asn_num {
            Some(n) => format!("AS{n}"),
            None => "unknown".to_owned(),
        };

        let outcome = ReportOutcome::parse(&payload.outcome);
        let transport = payload.transport.trim().to_ascii_lowercase();

        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry_label = normalize_entry_label(&mut st, raw_entry, cfg.max_entries);
        let sni_label = normalize_sni_label(&mut st, &payload.sni, cfg.max_sni_labels);
        let asn_label = normalize_asn_label(&mut st.asn_totals, &raw_asn);

        let key = ReportSeriesKey {
            entry: entry_label.clone(),
            sni: sni_label.clone(),
            asn: asn_label.clone(),
            outcome,
        };
        let final_key =
            if st.counts.contains_key(&key) || st.counts.len() < MAX_REPORT_SERIES_TRACKED {
                key
            } else {
                ReportSeriesKey {
                    entry: entry_label.clone(),
                    sni: sni_label.clone(),
                    asn: "other".to_owned(),
                    outcome,
                }
            };
        *st.counts.entry(final_key).or_insert(0) += 1;

        if outcome.is_failure() {
            let map = st
                .failing_asns_by_entry
                .entry(entry_label.clone())
                .or_default();
            map.retain(|_, ts| now_unix.saturating_sub(*ts) <= cfg.failure_window_secs);
            if map.contains_key(&asn_label) || map.len() < MAX_FAILING_ASNS_PER_ENTRY {
                map.insert(asn_label.clone(), now_unix);
            } else {
                map.insert("other".to_owned(), now_unix);
            }
        }

        ReportVerifyResult::Accepted(RecordedClientReport {
            entry: entry_label,
            sni: sni_label,
            asn: asn_label,
            outcome,
            transport,
            stall_kb: payload.stall_kb,
            rtt_ms: payload.rtt_ms,
        })
    }

    pub fn failing_asn_count(&self, entry: &str, now_unix: u64) -> usize {
        let window = self
            .cfg
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .failure_window_secs;
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.failing_asns_by_entry
            .get(entry.trim())
            .map(|m| {
                m.values()
                    .filter(|&&ts| now_unix.saturating_sub(ts) <= window)
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn entries_exceeding_failure_threshold(&self, now_unix: u64) -> Vec<(String, usize)> {
        let summary = self.summary_at(now_unix);
        summary
            .entries
            .into_iter()
            .filter(|e| e.alert_triggered)
            .map(|e| (e.entry, e.failing_asns))
            .collect()
    }

    pub fn summary(&self) -> ClientReportsSummary {
        self.summary_at(current_unix_secs())
    }

    pub fn summary_at(&self, now_unix: u64) -> ClientReportsSummary {
        let cfg = self.cfg.read().unwrap_or_else(|p| p.into_inner()).clone();
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());

        let mut ranked_asns: Vec<(&String, &u64)> = st.asn_totals.iter().collect();
        ranked_asns.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let top_asn_set: HashSet<&str> = ranked_asns
            .into_iter()
            .take(cfg.top_asns)
            .map(|(asn, _)| asn.as_str())
            .collect();

        let mut aggregated: BTreeMap<(String, String, String, ReportOutcome), u64> =
            BTreeMap::new();
        let mut entry_totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();

        for label in &st.known_entry_labels {
            entry_totals.entry(label.clone()).or_insert((0, 0));
        }

        for (k, &count) in &st.counts {
            let asn = if top_asn_set.contains(k.asn.as_str()) {
                k.asn.clone()
            } else {
                "other".to_owned()
            };
            *aggregated
                .entry((k.entry.clone(), k.sni.clone(), asn, k.outcome))
                .or_insert(0) += count;

            let totals = entry_totals.entry(k.entry.clone()).or_insert((0, 0));
            totals.0 += count;
            if k.outcome.is_failure() {
                totals.1 += count;
            }
        }

        let entries = entry_totals
            .into_iter()
            .map(|(entry, (total_reports, failure_reports))| {
                let failing_asns = st
                    .failing_asns_by_entry
                    .get(&entry)
                    .map(|m| {
                        m.values()
                            .filter(|&&ts| now_unix.saturating_sub(ts) <= cfg.failure_window_secs)
                            .count()
                    })
                    .unwrap_or(0);
                EntryFailureSummary {
                    entry,
                    failing_asns,
                    total_reports,
                    failure_reports,
                    alert_triggered: failing_asns >= cfg.ru_asn_alert_threshold,
                }
            })
            .collect();

        let counters = aggregated
            .into_iter()
            .map(
                |((entry, sni, asn, outcome), count)| ClientReportMetricRow {
                    entry,
                    sni,
                    asn,
                    outcome,
                    count,
                },
            )
            .collect();

        ClientReportsSummary {
            enabled: cfg.enabled,
            failure_window_secs: cfg.failure_window_secs,
            ru_asn_alert_threshold: cfg.ru_asn_alert_threshold,
            entries,
            counters,
        }
    }

    pub fn summary_json(&self) -> String {
        self.summary_json_at(current_unix_secs())
    }

    pub fn summary_json_at(&self, now_unix: u64) -> String {
        serde_json::to_string(&self.summary_at(now_unix)).unwrap_or_else(|_| "{}".to_owned())
    }

    pub fn render_prometheus(&self, out: &mut String) {
        self.render_prometheus_at(out, current_unix_secs());
    }

    pub fn render_prometheus_at(&self, out: &mut String, now_unix: u64) {
        let summary = self.summary_at(now_unix);
        if !summary.enabled {
            return;
        }

        let _ = writeln!(
            out,
            "# HELP raddy_client_reports_total Signed client failure reports grouped by entry, SNI, ASN, and outcome."
        );
        let _ = writeln!(out, "# TYPE raddy_client_reports_total counter");
        for row in &summary.counters {
            let _ = writeln!(
                out,
                "raddy_client_reports_total{{entry=\"{}\",sni=\"{}\",asn=\"{}\",outcome=\"{}\"}} {}",
                escape_label(&row.entry),
                escape_label(&row.sni),
                escape_label(&row.asn),
                row.outcome.as_str(),
                row.count
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_client_entry_failing_asns Distinct ASNs reporting non-ok outcomes per entry within the failure window."
        );
        let _ = writeln!(out, "# TYPE raddy_client_entry_failing_asns gauge");
        for entry in &summary.entries {
            let _ = writeln!(
                out,
                "raddy_client_entry_failing_asns{{entry=\"{}\"}} {}",
                escape_label(&entry.entry),
                entry.failing_asns
            );
        }
    }
}

fn build_runtime_config(config: &ClientReportsConfig) -> Result<StoreRuntimeConfig> {
    let hmac_key = if config.enabled {
        let secret = decode_hmac_secret(&config.hmac_secret)?;
        Some(hmac::Key::new(hmac::HMAC_SHA256, &secret))
    } else {
        None
    };
    Ok(StoreRuntimeConfig {
        enabled: config.enabled,
        path: config.path.trim().to_owned(),
        hmac_key,
        max_skew_secs: config.max_skew_secs,
        top_asns: config.top_asns.max(1),
        max_entries: config.max_entries.max(1),
        max_sni_labels: DEFAULT_MAX_SNI_LABELS,
        ru_asn_alert_threshold: config.ru_asn_alert_threshold.max(1),
        failure_window_secs: config.failure_window_secs.max(1),
    })
}

fn decode_hmac_secret(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if let Some(hex_str) = trimmed.strip_prefix("hex:") {
        let bytes = decode_hex_bytes(hex_str.trim())
            .ok_or_else(|| anyhow::anyhow!("invalid hex: client_reports.hmac_secret"))?;
        return Ok(bytes);
    }
    if let Some(b64_str) = trimmed.strip_prefix("base64:") {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64_str.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64_str.trim()))
            .map_err(|err| anyhow::anyhow!("invalid base64: client_reports.hmac_secret: {err}"))?;
        return Ok(bytes);
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn truncate_label(raw: &str, max_bytes: usize) -> &str {
    if raw.len() <= max_bytes {
        return raw;
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    &raw[..end]
}

fn normalize_entry_label(st: &mut ReportStoreState, raw: &str, max_entries: usize) -> String {
    let trimmed = truncate_label(raw.trim(), MAX_LABEL_BYTES);
    if trimmed.is_empty() {
        st.known_entry_labels.insert("unknown".to_owned());
        return "unknown".to_owned();
    }
    if trimmed == "other" {
        st.known_entry_labels.insert("other".to_owned());
        return "other".to_owned();
    }
    let owned = trimmed.to_owned();
    if st.seen_entries.contains(&owned) {
        return owned;
    }
    if st.seen_entries.len() < max_entries {
        st.seen_entries.insert(owned.clone());
        st.known_entry_labels.insert(owned.clone());
        return owned;
    }
    st.known_entry_labels.insert("other".to_owned());
    "other".to_owned()
}

fn normalize_sni_label(st: &mut ReportStoreState, raw: &str, max_sni_labels: usize) -> String {
    let trimmed = truncate_label(raw.trim(), MAX_LABEL_BYTES);
    if trimmed.is_empty() {
        return "none".to_owned();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "none" || lower == "other" {
        return lower;
    }
    if st.seen_snis.contains(&lower) {
        return lower;
    }
    if st.seen_snis.len() < max_sni_labels {
        st.seen_snis.insert(lower.clone());
        return lower;
    }
    "other".to_owned()
}

fn normalize_asn_label(asn_totals: &mut HashMap<String, u64>, raw_asn: &str) -> String {
    if let Some(count) = asn_totals.get_mut(raw_asn) {
        *count += 1;
        return raw_asn.to_owned();
    }
    if asn_totals.len() < MAX_RAW_ASNS_TRACKED {
        asn_totals.insert(raw_asn.to_owned(), 1);
        return raw_asn.to_owned();
    }
    *asn_totals.entry("other".to_owned()).or_insert(0) += 1;
    "other".to_owned()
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

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sign_report(secret: &[u8], ts: u64, body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let mut msg = format!("{ts}.").into_bytes();
        msg.extend_from_slice(body);
        let tag = hmac::sign(&key, &msg);
        let mut hex = String::with_capacity(64);
        for b in tag.as_ref() {
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }

    fn encode_mmdb_str(out: &mut Vec<u8>, s: &str) {
        let b = s.as_bytes();
        if b.len() < 29 {
            out.push((2 << 5) | (b.len() as u8));
        } else {
            out.push((2 << 5) | 29);
            out.push((b.len() - 29) as u8);
        }
        out.extend_from_slice(b);
    }

    fn encode_mmdb_u32(out: &mut Vec<u8>, v: u32) {
        let bytes = v.to_be_bytes();
        let trimmed: &[u8] = match bytes.iter().position(|&b| b != 0) {
            Some(i) => &bytes[i..],
            None => &[],
        };
        out.push((6 << 5) | (trimmed.len() as u8));
        out.extend_from_slice(trimmed);
    }

    fn build_synthetic_mmdb(asn: u32) -> MmdbAsnReader {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x00, 17, 0x00, 0x00, 1]);
        buf.extend_from_slice(&[0u8; 16]);
        buf.push((7 << 5) | 2);
        encode_mmdb_str(&mut buf, "autonomous_system_number");
        encode_mmdb_u32(&mut buf, asn);
        encode_mmdb_str(&mut buf, "autonomous_system_organization");
        encode_mmdb_str(&mut buf, "TestASN");
        buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        buf.push((7 << 5) | 3);
        encode_mmdb_str(&mut buf, "node_count");
        encode_mmdb_u32(&mut buf, 1);
        encode_mmdb_str(&mut buf, "record_size");
        encode_mmdb_u32(&mut buf, 24);
        encode_mmdb_str(&mut buf, "ip_version");
        encode_mmdb_u32(&mut buf, 4);
        MmdbAsnReader::from_bytes(buf).unwrap()
    }

    fn test_config() -> ClientReportsConfig {
        ClientReportsConfig {
            enabled: true,
            hmac_secret: "super-secret-signing-key".to_owned(),
            ..ClientReportsConfig::default()
        }
    }

    #[test]
    fn accepts_valid_hmac_signature_and_normalizes_outcome() {
        let store = ClientReportStore::from_config(&test_config()).unwrap();
        let now = 1_760_000_000u64;
        let body = br#"{
            "entry": "de-1.example.com",
            "local_addr": "203.0.113.10:443",
            "sni": "CDN.Example.COM",
            "transport": "xhttp",
            "asn": 12389,
            "outcome": "silence",
            "stall_kb": 16,
            "rtt_ms": 42
        }"#;
        let sig = sign_report(b"super-secret-signing-key", now - 10, body);
        let ts = (now - 10).to_string();

        let res = store.submit_at(Some(&ts), Some(&sig), body, None, now);
        assert_eq!(
            res,
            ReportVerifyResult::Accepted(RecordedClientReport {
                entry: "de-1.example.com".to_owned(),
                sni: "cdn.example.com".to_owned(),
                asn: "AS12389".to_owned(),
                outcome: ReportOutcome::Silence,
                transport: "xhttp".to_owned(),
                stall_kb: Some(16),
                rtt_ms: Some(42),
            })
        );

        let mut prom = String::new();
        store.render_prometheus_at(&mut prom, now);
        assert!(prom.contains(
            "raddy_client_reports_total{entry=\"de-1.example.com\",sni=\"cdn.example.com\",asn=\"AS12389\",outcome=\"silence\"} 1"
        ));
        assert!(prom.contains("raddy_client_entry_failing_asns{entry=\"de-1.example.com\"} 1"));
    }

    #[test]
    fn invalid_signature_and_stale_timestamp_return_unauthorized_for_silent_fallthrough() {
        let store = ClientReportStore::from_config(&test_config()).unwrap();
        let now = 1_760_000_000u64;
        let body = br#"{"entry":"de-1.example.com","sni":"cdn.example.com","outcome":"rst"}"#;
        let valid_sig = sign_report(b"super-secret-signing-key", now, body);
        let ts_now = now.to_string();

        // Missing headers -> Unauthorized
        assert_eq!(
            store.submit_at(None, Some(&valid_sig), body, None, now),
            ReportVerifyResult::Unauthorized
        );
        assert_eq!(
            store.submit_at(Some(&ts_now), None, body, None, now),
            ReportVerifyResult::Unauthorized
        );

        // Wrong signature -> Unauthorized
        let bad_sig = sign_report(b"wrong-secret", now, body);
        assert_eq!(
            store.submit_at(Some(&ts_now), Some(&bad_sig), body, None, now),
            ReportVerifyResult::Unauthorized
        );

        // Tampered body -> Unauthorized
        assert_eq!(
            store.submit_at(
                Some(&ts_now),
                Some(&valid_sig),
                br#"{"entry":"tampered","outcome":"rst"}"#,
                None,
                now
            ),
            ReportVerifyResult::Unauthorized
        );

        // Stale timestamp (> max_skew_secs = 300) even with valid signature -> Unauthorized
        let stale_ts = now - 301;
        let stale_sig = sign_report(b"super-secret-signing-key", stale_ts, body);
        assert_eq!(
            store.submit_at(
                Some(&stale_ts.to_string()),
                Some(&stale_sig),
                body,
                None,
                now
            ),
            ReportVerifyResult::Unauthorized
        );

        // Future timestamp outside skew -> Unauthorized
        let future_ts = now + 301;
        let future_sig = sign_report(b"super-secret-signing-key", future_ts, body);
        assert_eq!(
            store.submit_at(
                Some(&future_ts.to_string()),
                Some(&future_sig),
                body,
                None,
                now
            ),
            ReportVerifyResult::Unauthorized
        );

        // Oversized body (> 4096) with valid HMAC returns InvalidPayload, invalid HMAC returns Unauthorized
        let oversized = vec![b'a'; MAX_REPORT_BODY_BYTES + 1];
        assert_eq!(
            store.submit_at(Some(&ts_now), Some(&bad_sig), &oversized, None, now),
            ReportVerifyResult::Unauthorized
        );
        let over_sig = sign_report(b"super-secret-signing-key", now, &oversized);
        assert_eq!(
            store.submit_at(Some(&ts_now), Some(&over_sig), &oversized, None, now),
            ReportVerifyResult::InvalidPayload
        );

        // Disabled store always returns Unauthorized
        let disabled = ClientReportStore::disabled();
        assert_eq!(
            disabled.submit_at(Some(&ts_now), Some(&valid_sig), body, None, now),
            ReportVerifyResult::Unauthorized
        );

        // Zero metrics recorded for any rejected probe
        let mut prom = String::new();
        store.render_prometheus_at(&mut prom, now);
        assert!(!prom.contains("de-1.example.com"));
    }

    #[test]
    fn bounds_entry_and_asn_cardinality_to_other() {
        let cfg = ClientReportsConfig {
            enabled: true,
            hmac_secret: "secret-signing-key-16b".to_owned(),
            max_entries: 2,
            top_asns: 2,
            ..ClientReportsConfig::default()
        };
        let store = ClientReportStore::from_config(&cfg).unwrap();
        let now = 1_760_000_000u64;

        let submit = |entry: &str, asn: u32, count: usize| {
            let body = format!(
                "{{\"entry\":\"{entry}\",\"sni\":\"cdn.example.com\",\"asn\":{asn},\"outcome\":\"stall\"}}"
            );
            for i in 0..count {
                let ts = now + i as u64;
                let sig = sign_report(b"secret-signing-key-16b", ts, body.as_bytes());
                let res = store.submit_at(
                    Some(&ts.to_string()),
                    Some(&sig),
                    body.as_bytes(),
                    None,
                    now,
                );
                assert!(matches!(res, ReportVerifyResult::Accepted(_)));
            }
        };

        // 3 distinct entries with max_entries = 2 -> e3 maps to "other"
        // 4 distinct ASNs with top_asns = 2 -> AS100 (5), AS200 (4) stay; AS300 (1), AS400 (1) fold to "other" (2)
        submit("e1", 100, 5);
        submit("e2", 200, 4);
        submit("e3", 300, 1);
        submit("e1", 400, 1);

        let mut prom = String::new();
        store.render_prometheus_at(&mut prom, now);
        assert!(prom.contains(
            "raddy_client_reports_total{entry=\"e1\",sni=\"cdn.example.com\",asn=\"AS100\",outcome=\"stall\"} 5"
        ));
        assert!(prom.contains(
            "raddy_client_reports_total{entry=\"e2\",sni=\"cdn.example.com\",asn=\"AS200\",outcome=\"stall\"} 4"
        ));
        assert!(prom.contains(
            "raddy_client_reports_total{entry=\"other\",sni=\"cdn.example.com\",asn=\"other\",outcome=\"stall\"} 1"
        ));
        assert!(prom.contains(
            "raddy_client_reports_total{entry=\"e1\",sni=\"cdn.example.com\",asn=\"other\",outcome=\"stall\"} 1"
        ));
        assert!(!prom.contains("entry=\"e3\""));
        assert!(!prom.contains("AS300"));
        assert!(!prom.contains("AS400"));
    }

    #[test]
    fn resolves_asn_from_mmdb_without_retaining_client_ip() {
        let store = ClientReportStore::from_config(&test_config()).unwrap();
        let mmdb = build_synthetic_mmdb(42610);
        let now = 1_760_000_000u64;
        let client_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let body = br#"{"entry":"fi-1.example.com","sni":"cdn.example.com","outcome":"tls_error"}"#;
        let sig = sign_report(b"super-secret-signing-key", now, body);

        let res = store.submit_with_mmdb_at(
            Some(&now.to_string()),
            Some(&sig),
            body,
            Some(client_ip),
            Some(&mmdb),
            now,
        );
        assert_eq!(
            res,
            ReportVerifyResult::Accepted(RecordedClientReport {
                entry: "fi-1.example.com".to_owned(),
                sni: "cdn.example.com".to_owned(),
                asn: "AS42610".to_owned(),
                outcome: ReportOutcome::TlsError,
                transport: String::new(),
                stall_kb: None,
                rtt_ms: None,
            })
        );

        let mut prom = String::new();
        store.render_prometheus_at(&mut prom, now);
        let json = store.summary_json_at(now);
        assert!(!prom.contains("10.20.30.40"));
        assert!(!prom.contains("10.20.30.0"));
        assert!(!json.contains("10.20.30.40"));
        assert!(!json.contains("10.20.30.0"));
        assert!(prom.contains("asn=\"AS42610\""));
    }

    #[test]
    fn tracks_distinct_failing_asns_in_sliding_window_and_fires_threshold() {
        let cfg = ClientReportsConfig {
            enabled: true,
            hmac_secret: "secret-signing-key-16b".to_owned(),
            ru_asn_alert_threshold: 3,
            failure_window_secs: 600,
            ..ClientReportsConfig::default()
        };
        let store = ClientReportStore::from_config(&cfg).unwrap();
        let t0 = 1_760_000_000u64;

        let submit_at = |asn: u32, outcome: &str, ts: u64| {
            let body = format!(
                "{{\"entry\":\"nl-1.example.com\",\"sni\":\"app.example.com\",\"asn\":{asn},\"outcome\":\"{outcome}\"}}"
            );
            let sig = sign_report(b"secret-signing-key-16b", ts, body.as_bytes());
            assert!(matches!(
                store.submit_at(Some(&ts.to_string()), Some(&sig), body.as_bytes(), None, ts,),
                ReportVerifyResult::Accepted(_)
            ));
        };

        // "ok" outcome does not increment failing ASNs
        submit_at(12389, "ok", t0);
        assert_eq!(store.failing_asn_count("nl-1.example.com", t0), 0);

        // Duplicate reports from the same ASN count once; 3 distinct failing ASNs trigger threshold
        submit_at(12389, "silence", t0);
        submit_at(12389, "rst", t0 + 10);
        submit_at(25513, "stall", t0 + 20);
        assert_eq!(store.failing_asn_count("nl-1.example.com", t0 + 20), 2);
        assert!(
            store
                .entries_exceeding_failure_threshold(t0 + 20)
                .is_empty()
        );

        submit_at(31133, "tls_error", t0 + 300);
        assert_eq!(store.failing_asn_count("nl-1.example.com", t0 + 300), 3);
        assert_eq!(
            store.entries_exceeding_failure_threshold(t0 + 300),
            vec![("nl-1.example.com".to_owned(), 3)]
        );

        let mut prom = String::new();
        store.render_prometheus_at(&mut prom, t0 + 300);
        assert!(prom.contains("raddy_client_entry_failing_asns{entry=\"nl-1.example.com\"} 3"));

        // After 600s window expires for first two ASNs (t0 + 621), only AS31133 remains active
        assert_eq!(store.failing_asn_count("nl-1.example.com", t0 + 621), 1);
        assert!(
            store
                .entries_exceeding_failure_threshold(t0 + 621)
                .is_empty()
        );
    }

    #[test]
    fn rejects_replayed_report_and_short_hmac_secret() {
        let short_cfg = ClientReportsConfig {
            enabled: true,
            hmac_secret: "too-short".to_owned(),
            ..ClientReportsConfig::default()
        };
        assert!(short_cfg.validate().is_err());

        let store = ClientReportStore::new(&test_config()).unwrap();
        let now = 1_760_000_000u64;
        let body =
            br#"{"entry":"de-1.example.com","sni":"cdn.example.com","asn":12389,"outcome":"rst"}"#;
        let sig = sign_report(b"super-secret-signing-key", now, body);
        let ts = now.to_string();

        assert!(matches!(
            store.submit_at(Some(&ts), Some(&sig), body, None, now),
            ReportVerifyResult::Accepted(_)
        ));
        // Replaying the exact same (ts, sig) within the skew window must be rejected.
        assert_eq!(
            store.submit_at(Some(&ts), Some(&sig), body, None, now + 1),
            ReportVerifyResult::Unauthorized
        );
    }
}
