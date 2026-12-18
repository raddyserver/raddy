use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt::{self, Write as _},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

const MAX_METRIC_SERIES: usize = 4096;
const MAX_METRIC_SNIS: usize = 64;
const MAX_SNI_LABEL_BYTES: usize = 253;
const DEFAULT_MAX_SUBNETS: usize = 16_384;
const DEFAULT_SNI_PAIR_WINDOW_MS: u64 = 10;
const DEFAULT_PATH_ENUM_THRESHOLD: u32 = 10;
const DEFAULT_PATH_ENUM_WINDOW_SECS: u64 = 60;
const MALFORMED_ALPN_MASK_THRESHOLD: usize = 3;
const MALFORMED_ALPN_WINDOW_SECS: u64 = 60;
const SUBNET_ESCALATION_DISTINCT_IPS: usize = 3;

static GLOBAL_DETECTOR: OnceLock<ProbeDetector> = OnceLock::new();

fn default_sni_pair_window_ms() -> u64 {
    DEFAULT_SNI_PAIR_WINDOW_MS
}

fn default_path_enum_threshold() -> u32 {
    DEFAULT_PATH_ENUM_THRESHOLD
}

fn default_path_enum_window_secs() -> u64 {
    DEFAULT_PATH_ENUM_WINDOW_SECS
}

fn default_max_subnets() -> usize {
    DEFAULT_MAX_SUBNETS
}

/// Configuration for active probe detection and optional subnet auto-masking (`B13`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeDetectorConfig {
    pub enabled: bool,
    #[serde(default = "default_sni_pair_window_ms")]
    pub sni_pair_window_ms: u64,
    #[serde(default = "default_path_enum_threshold")]
    pub path_enum_threshold: u32,
    #[serde(default = "default_path_enum_window_secs")]
    pub path_enum_window_secs: u64,
    pub mask_duration_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_paths: Vec<String>,
    #[serde(default = "default_max_subnets")]
    pub max_subnets: usize,
}

impl Default for ProbeDetectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sni_pair_window_ms: default_sni_pair_window_ms(),
            path_enum_threshold: default_path_enum_threshold(),
            path_enum_window_secs: default_path_enum_window_secs(),
            mask_duration_secs: 0,
            protected_paths: Vec::new(),
            max_subnets: default_max_subnets(),
        }
    }
}

impl ProbeDetectorConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.sni_pair_window_ms == 0 {
            anyhow::bail!("probe_detector.sni_pair_window_ms must be positive");
        }
        if self.path_enum_threshold == 0 {
            anyhow::bail!("probe_detector.path_enum_threshold must be positive");
        }
        if self.path_enum_window_secs == 0 {
            anyhow::bail!("probe_detector.path_enum_window_secs must be positive");
        }
        if self.max_subnets == 0 {
            anyhow::bail!("probe_detector.max_subnets must be positive");
        }
        for path in &self.protected_paths {
            if !path.starts_with('/') || path.contains(['\r', '\n', '\0', ' ']) {
                anyhow::bail!("probe_detector.protected_paths entry {path:?} must start with '/'");
            }
        }
        Ok(())
    }
}

/// Probe pattern classification emitted in `raddy_probes_detected_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbePattern {
    SniNoSniPair,
    PathEnum,
    MalformedAlpn,
}

impl ProbePattern {
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SniNoSniPair => "sni_nosni_pair",
            Self::PathEnum => "path_enum",
            Self::MalformedAlpn => "malformed_alpn",
        }
    }
}

impl fmt::Display for ProbePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SubnetPrefix {
    V4([u8; 3]),
    V6([u16; 3]),
}

impl SubnetPrefix {
    fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                Self::V4([a, b, c])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self::V6([s[0], s[1], s[2]])
            }
        }
    }
}

impl fmt::Display for SubnetPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4([a, b, c]) => write!(f, "{a}.{b}.{c}.0/24"),
            Self::V6([s0, s1, s2]) => {
                let addr = Ipv6Addr::new(*s0, *s1, *s2, 0, 0, 0, 0, 0);
                write!(f, "{addr}/48")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct MetricKey {
    local_addr: String,
    sni: String,
    pattern: &'static str,
}

struct HostState {
    last_seen: Instant,
    last_seq: u64,
    last_sni: Option<(Instant, String)>,
    last_nosni: Option<Instant>,
    recent_malformed: VecDeque<Instant>,
    recent_4xx_paths: HashMap<u64, Instant>,
    masked_until: Option<Instant>,
}

impl HostState {
    fn new(now: Instant, seq: u64) -> Self {
        Self {
            last_seen: now,
            last_seq: seq,
            last_sni: None,
            last_nosni: None,
            recent_malformed: VecDeque::new(),
            recent_4xx_paths: HashMap::new(),
            masked_until: None,
        }
    }

    fn is_currently_masked(&self, now: Instant) -> bool {
        self.masked_until.is_some_and(|until| now < until)
    }
}

struct SubnetEscalationState {
    last_seen: Instant,
    last_seq: u64,
    offending_ips: HashMap<IpAddr, Instant>,
    masked_until: Option<Instant>,
}

impl SubnetEscalationState {
    fn new(now: Instant, seq: u64) -> Self {
        Self {
            last_seen: now,
            last_seq: seq,
            offending_ips: HashMap::new(),
            masked_until: None,
        }
    }

    fn is_currently_masked(&self, now: Instant) -> bool {
        self.masked_until.is_some_and(|until| now < until)
    }
}

struct DetectorState {
    config: ProbeDetectorConfig,
    seq: u64,
    hosts: HashMap<IpAddr, HostState>,
    subnets: HashMap<SubnetPrefix, SubnetEscalationState>,
    seen_snis: HashSet<String>,
    detections: BTreeMap<MetricKey, u64>,
}

impl DetectorState {
    fn new(config: ProbeDetectorConfig) -> Self {
        Self {
            config,
            seq: 0,
            hosts: HashMap::new(),
            subnets: HashMap::new(),
            seen_snis: HashSet::new(),
            detections: BTreeMap::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn touch_host(&mut self, ip: IpAddr, now: Instant) -> Option<&mut HostState> {
        let seq = self.next_seq();
        if !self.hosts.contains_key(&ip) && !self.evict_hosts_if_full(now) {
            return None;
        }
        let entry = self
            .hosts
            .entry(ip)
            .or_insert_with(|| HostState::new(now, seq));
        entry.last_seen = now;
        entry.last_seq = seq;
        Some(entry)
    }

    /// Ensures room for a new host entry without evicting actively masked hosts.
    /// Returns `false` if all `cap` slots are currently actively masked.
    fn evict_hosts_if_full(&mut self, now: Instant) -> bool {
        let cap = self.config.max_subnets.max(1);
        if self.hosts.len() < cap {
            return true;
        }

        let idle_ttl = Duration::from_secs(self.config.path_enum_window_secs.max(60));
        self.hosts.retain(|_, st| {
            st.is_currently_masked(now) || now.saturating_duration_since(st.last_seen) < idle_ttl
        });

        while self.hosts.len() >= cap {
            // Only evict unmasked entries so a spray cannot self-evict active masks.
            let victim = self
                .hosts
                .iter()
                .filter(|(_, st)| !st.is_currently_masked(now))
                .min_by_key(|(_, st)| st.last_seq)
                .map(|(k, _)| *k);
            let Some(victim_key) = victim else {
                return false;
            };
            self.hosts.remove(&victim_key);
        }
        true
    }

    fn evict_subnets_if_full(&mut self, now: Instant) -> bool {
        let cap = self.config.max_subnets.max(1);
        if self.subnets.len() < cap {
            return true;
        }

        let idle_ttl = Duration::from_secs(self.config.mask_duration_secs.max(60));
        self.subnets.retain(|_, st| {
            st.is_currently_masked(now) || now.saturating_duration_since(st.last_seen) < idle_ttl
        });

        while self.subnets.len() >= cap {
            let victim = self
                .subnets
                .iter()
                .filter(|(_, st)| !st.is_currently_masked(now))
                .min_by_key(|(_, st)| st.last_seq)
                .map(|(k, _)| *k);
            let Some(victim_key) = victim else {
                return false;
            };
            self.subnets.remove(&victim_key);
        }
        true
    }

    fn record_detection(
        &mut self,
        local_addr: SocketAddr,
        sni: Option<&str>,
        pattern: ProbePattern,
    ) {
        let sni_label = match sni.map(str::trim).filter(|s| !s.is_empty()) {
            None => "none".to_owned(),
            Some(raw) => {
                let lowered = truncate_label(raw, MAX_SNI_LABEL_BYTES).to_ascii_lowercase();
                if self.seen_snis.contains(&lowered) {
                    lowered
                } else if self.seen_snis.len() < MAX_METRIC_SNIS {
                    self.seen_snis.insert(lowered.clone());
                    lowered
                } else {
                    "other".to_owned()
                }
            }
        };

        let key = MetricKey {
            local_addr: local_addr.to_string(),
            sni: sni_label,
            pattern: pattern.as_str(),
        };

        if let Some(count) = self.detections.get_mut(&key) {
            *count = count.saturating_add(1);
            return;
        }
        if self.detections.len() >= MAX_METRIC_SERIES {
            let overflow = MetricKey {
                local_addr: "other".to_owned(),
                sni: "other".to_owned(),
                pattern: pattern.as_str(),
            };
            let count = self.detections.entry(overflow).or_insert(0);
            *count = count.saturating_add(1);
            return;
        }
        self.detections.insert(key, 1);
    }

    /// Masks the individual IP (`/32` or `/128`) and escalates to the `/24` (`/48`) subnet
    /// only once `SUBNET_ESCALATION_DISTINCT_IPS` distinct IPs in that subnet have triggered.
    fn apply_mask(&mut self, ip: IpAddr, now: Instant) -> usize {
        if self.config.mask_duration_secs == 0 {
            return 0;
        }
        let duration = Duration::from_secs(self.config.mask_duration_secs);
        let until = now + duration;
        if let Some(st) = self.hosts.get_mut(&ip) {
            st.masked_until = Some(match st.masked_until {
                Some(prev) if prev > until => prev,
                _ => until,
            });
        }

        let prefix = SubnetPrefix::from_ip(ip);
        let seq = self.next_seq();
        if self.subnets.contains_key(&prefix) || self.evict_subnets_if_full(now) {
            let sub = self
                .subnets
                .entry(prefix)
                .or_insert_with(|| SubnetEscalationState::new(now, seq));
            sub.last_seen = now;
            sub.last_seq = seq;
            sub.offending_ips
                .retain(|_, ts| now.saturating_duration_since(*ts) <= duration);
            sub.offending_ips.insert(ip, now);
            if sub.offending_ips.len() >= SUBNET_ESCALATION_DISTINCT_IPS {
                sub.masked_until = Some(match sub.masked_until {
                    Some(prev) if prev > until => prev,
                    _ => until,
                });
            }
        }
        self.count_active_masks(now)
    }

    fn count_active_masks(&self, now: Instant) -> usize {
        let host_masks = self
            .hosts
            .values()
            .filter(|st| st.is_currently_masked(now))
            .count();
        let subnet_masks = self
            .subnets
            .values()
            .filter(|st| st.is_currently_masked(now))
            .count();
        host_masks.saturating_add(subnet_masks)
    }

    fn prune_expired_masks(&mut self, now: Instant) -> usize {
        let mut active = 0usize;
        for st in self.hosts.values_mut() {
            if let Some(until) = st.masked_until {
                if now < until {
                    active += 1;
                } else {
                    st.masked_until = None;
                }
            }
        }
        for st in self.subnets.values_mut() {
            if let Some(until) = st.masked_until {
                if now < until {
                    active += 1;
                } else {
                    st.masked_until = None;
                }
            }
        }
        active
    }
}

/// Bounded active-probe detector and optional per-IP/subnet auto-masker (`B13`).
pub struct ProbeDetector {
    enabled: AtomicBool,
    active_masked_count: AtomicUsize,
    state: Mutex<DetectorState>,
}

impl Default for ProbeDetector {
    fn default() -> Self {
        Self::new(ProbeDetectorConfig::default())
    }
}

impl ProbeDetector {
    /// Returns the process-wide [`ProbeDetector`] singleton.
    #[inline]
    pub fn global() -> &'static ProbeDetector {
        GLOBAL_DETECTOR.get_or_init(ProbeDetector::default)
    }

    pub fn new(config: ProbeDetectorConfig) -> Self {
        let enabled = config.enabled;
        Self {
            enabled: AtomicBool::new(enabled),
            active_masked_count: AtomicUsize::new(0),
            state: Mutex::new(DetectorState::new(config)),
        }
    }

    /// Replaces the detector configuration (called on startup and `SIGUSR1` reload).
    pub fn configure(&self, mut config: ProbeDetectorConfig) {
        config.max_subnets = config.max_subnets.max(1);
        let enabled = config.enabled;
        let active_masks = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.config = config;
            if st.config.mask_duration_secs == 0 {
                for h in st.hosts.values_mut() {
                    h.masked_until = None;
                }
                for sub in st.subnets.values_mut() {
                    sub.masked_until = None;
                }
            }
            let now = Instant::now();
            while st.hosts.len() > st.config.max_subnets {
                let victim = st
                    .hosts
                    .iter()
                    .min_by_key(|(_, s)| (s.is_currently_masked(now), s.last_seq))
                    .map(|(k, _)| *k);
                let Some(k) = victim else {
                    break;
                };
                st.hosts.remove(&k);
            }
            while st.subnets.len() > st.config.max_subnets {
                let victim = st
                    .subnets
                    .iter()
                    .min_by_key(|(_, s)| (s.is_currently_masked(now), s.last_seq))
                    .map(|(k, _)| *k);
                let Some(k) = victim else {
                    break;
                };
                st.subnets.remove(&k);
            }
            st.prune_expired_masks(now)
        };
        self.active_masked_count
            .store(active_masks, Ordering::Release);
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Records an incoming TLS ClientHello observation and returns a [`ProbePattern`] if a probe
    /// pattern (`sni_nosni_pair` or `malformed_alpn`) was triggered.
    pub fn record_tls_hello(
        &self,
        peer_ip: IpAddr,
        local_addr: SocketAddr,
        sni: Option<&str>,
        alpn: &[&[u8]],
        malformed: bool,
    ) -> Option<ProbePattern> {
        self.record_tls_hello_at(peer_ip, local_addr, sni, alpn, malformed, Instant::now())
    }

    /// Time-injectable variant of [`Self::record_tls_hello`] for deterministic testing.
    pub fn record_tls_hello_at(
        &self,
        peer_ip: IpAddr,
        local_addr: SocketAddr,
        sni: Option<&str>,
        alpn: &[&[u8]],
        malformed: bool,
        now: Instant,
    ) -> Option<ProbePattern> {
        if !self.is_enabled() {
            return None;
        }
        let ip = peer_ip.to_canonical();
        let norm_sni = sni
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let bad_alpn = malformed || alpn.iter().any(|proto| !is_standard_alpn(proto));

        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let sni_window = Duration::from_millis(st.config.sni_pair_window_ms);
        let malformed_window = Duration::from_secs(MALFORMED_ALPN_WINDOW_SECS);

        let mut paired_sni: Option<String> = None;
        let mut malformed_reached_threshold = false;
        if let Some(host) = st.touch_host(ip, now) {
            match norm_sni.as_deref() {
                Some(sni_val) => {
                    if let Some(nosni_ts) = host.last_nosni
                        && now.saturating_duration_since(nosni_ts) <= sni_window
                    {
                        paired_sni = Some(sni_val.to_owned());
                        host.last_nosni = None;
                        host.last_sni = None;
                    } else {
                        host.last_sni = Some((now, sni_val.to_owned()));
                    }
                }
                None => {
                    if let Some((sni_ts, prev_sni)) = &host.last_sni
                        && now.saturating_duration_since(*sni_ts) <= sni_window
                    {
                        paired_sni = Some(prev_sni.clone());
                        host.last_sni = None;
                        host.last_nosni = None;
                    } else {
                        host.last_nosni = Some(now);
                    }
                }
            }
            if bad_alpn {
                while let Some(&front) = host.recent_malformed.front() {
                    if now.saturating_duration_since(front) > malformed_window {
                        host.recent_malformed.pop_front();
                    } else {
                        break;
                    }
                }
                host.recent_malformed.push_back(now);
                if host.recent_malformed.len() >= MALFORMED_ALPN_MASK_THRESHOLD {
                    malformed_reached_threshold = true;
                }
            }
        }

        if bad_alpn {
            let sni_label = norm_sni.as_deref().or(paired_sni.as_deref());
            st.record_detection(local_addr, sni_label, ProbePattern::MalformedAlpn);
            if let Some(ref psni) = paired_sni {
                st.record_detection(local_addr, Some(psni.as_str()), ProbePattern::SniNoSniPair);
            }
            if malformed_reached_threshold || paired_sni.is_some() {
                let active = st.apply_mask(ip, now);
                self.active_masked_count.store(active, Ordering::Release);
            }
            return Some(ProbePattern::MalformedAlpn);
        }

        if let Some(ref psni) = paired_sni {
            st.record_detection(local_addr, Some(psni.as_str()), ProbePattern::SniNoSniPair);
            let active = st.apply_mask(ip, now);
            self.active_masked_count.store(active, Ordering::Release);
            return Some(ProbePattern::SniNoSniPair);
        }

        None
    }

    /// Records an HTTP request outcome and returns a [`ProbePattern`] if `path_enum` or a
    /// malformed probe was detected.
    pub fn record_http_probe(
        &self,
        peer_ip: IpAddr,
        local_addr: SocketAddr,
        sni: Option<&str>,
        path: &str,
        status: u16,
        malformed: bool,
    ) -> Option<ProbePattern> {
        self.record_http_probe_at(
            peer_ip,
            local_addr,
            sni,
            path,
            status,
            malformed,
            Instant::now(),
        )
    }

    /// Time-injectable variant of [`Self::record_http_probe`] for deterministic testing.
    #[allow(clippy::too_many_arguments)]
    pub fn record_http_probe_at(
        &self,
        peer_ip: IpAddr,
        local_addr: SocketAddr,
        sni: Option<&str>,
        path: &str,
        status: u16,
        malformed: bool,
        now: Instant,
    ) -> Option<ProbePattern> {
        if !self.is_enabled() {
            return None;
        }
        let ip = peer_ip.to_canonical();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());

        if malformed {
            let malformed_window = Duration::from_secs(MALFORMED_ALPN_WINDOW_SECS);
            let mut reached = false;
            if let Some(host) = st.touch_host(ip, now) {
                while let Some(&front) = host.recent_malformed.front() {
                    if now.saturating_duration_since(front) > malformed_window {
                        host.recent_malformed.pop_front();
                    } else {
                        break;
                    }
                }
                host.recent_malformed.push_back(now);
                reached = host.recent_malformed.len() >= MALFORMED_ALPN_MASK_THRESHOLD;
            }
            st.record_detection(local_addr, sni, ProbePattern::MalformedAlpn);
            if reached {
                let active = st.apply_mask(ip, now);
                self.active_masked_count.store(active, Ordering::Release);
            }
            return Some(ProbePattern::MalformedAlpn);
        }

        if !matches!(status, 403 | 404) {
            return None;
        }

        let threshold = st.config.path_enum_threshold;
        let window_secs = st.config.path_enum_window_secs;
        if threshold == 0 || window_secs == 0 {
            return None;
        }
        let window = Duration::from_secs(window_secs);
        let clean_path = path.split(['?', '#']).next().unwrap_or(path);
        let path_hash = fnv1a_64(clean_path.as_bytes());
        let cap = (threshold as usize).saturating_mul(2).max(4);

        let triggered = if let Some(host) = st.touch_host(ip, now) {
            host.recent_4xx_paths
                .retain(|_, ts| now.saturating_duration_since(*ts) <= window);
            if !host.recent_4xx_paths.contains_key(&path_hash)
                && host.recent_4xx_paths.len() >= cap
                && let Some(oldest) = host
                    .recent_4xx_paths
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| *k)
            {
                host.recent_4xx_paths.remove(&oldest);
            }
            host.recent_4xx_paths.insert(path_hash, now);
            if host.recent_4xx_paths.len() >= threshold as usize {
                host.recent_4xx_paths.clear();
                true
            } else {
                false
            }
        } else {
            false
        };

        if triggered {
            st.record_detection(local_addr, sni, ProbePattern::PathEnum);
            let active = st.apply_mask(ip, now);
            self.active_masked_count.store(active, Ordering::Release);
            return Some(ProbePattern::PathEnum);
        }

        None
    }

    /// Returns `true` when `peer_ip` (or its escalated `/24`/`/48` subnet) is currently masked
    /// and `path` falls under `protected_paths` (or `protected_paths` is empty).
    pub fn is_masked(&self, peer_ip: IpAddr, path: &str) -> bool {
        self.is_masked_at(peer_ip, path, Instant::now())
    }

    /// Time-injectable variant of [`Self::is_masked`] for deterministic testing.
    pub fn is_masked_at(&self, peer_ip: IpAddr, path: &str, now: Instant) -> bool {
        if !self.is_enabled() || self.active_masked_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let ip = peer_ip.to_canonical();
        let prefix = SubnetPrefix::from_ip(ip);
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.config.mask_duration_secs == 0 {
            return false;
        }
        let mut expired_any = false;
        let host_masked = match st.hosts.get_mut(&ip) {
            Some(h) => match h.masked_until {
                Some(until) if now < until => true,
                Some(_) => {
                    h.masked_until = None;
                    expired_any = true;
                    false
                }
                None => false,
            },
            None => false,
        };
        let subnet_masked = if host_masked {
            false
        } else {
            match st.subnets.get_mut(&prefix) {
                Some(sub) => match sub.masked_until {
                    Some(until) if now < until => true,
                    Some(_) => {
                        sub.masked_until = None;
                        expired_any = true;
                        false
                    }
                    None => false,
                },
                None => false,
            }
        };
        if expired_any {
            let active = st.count_active_masks(now);
            self.active_masked_count.store(active, Ordering::Release);
        }
        if !host_masked && !subnet_masked {
            return false;
        }
        path_matches_protected(path, &st.config.protected_paths)
    }

    /// Number of currently masked hosts/subnets.
    pub fn masked_subnets_count(&self) -> usize {
        self.masked_subnets_count_at(Instant::now())
    }

    pub fn masked_subnets_count_at(&self, now: Instant) -> usize {
        if !self.is_enabled() {
            return 0;
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let active = st.prune_expired_masks(now);
        self.active_masked_count.store(active, Ordering::Release);
        active
    }

    /// Appends Prometheus `0.0.4` text format metrics (`raddy_probes_detected_total` and
    /// `raddy_probe_masked_subnets`) to `out`.
    pub fn render_prometheus(&self, out: &mut String) {
        if !self.is_enabled() {
            return;
        }
        let now = Instant::now();
        let (rows, masked_count) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let masked = st.prune_expired_masks(now);
            self.active_masked_count.store(masked, Ordering::Release);
            let rows: Vec<(MetricKey, u64)> =
                st.detections.iter().map(|(k, v)| (k.clone(), *v)).collect();
            (rows, masked)
        };

        let _ = writeln!(
            out,
            "# HELP raddy_probes_detected_total Active probes detected grouped by local_addr, SNI, and pattern."
        );
        let _ = writeln!(out, "# TYPE raddy_probes_detected_total counter");
        for (k, count) in &rows {
            let _ = writeln!(
                out,
                "raddy_probes_detected_total{{local_addr=\"{}\",sni=\"{}\",pattern=\"{}\"}} {}",
                escape_prom_label(&k.local_addr),
                escape_prom_label(&k.sni),
                escape_prom_label(k.pattern),
                count
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_probe_masked_subnets Hosts or subnets currently masked due to active probing."
        );
        let _ = writeln!(out, "# TYPE raddy_probe_masked_subnets gauge");
        let _ = writeln!(out, "raddy_probe_masked_subnets {masked_count}");
    }

    pub fn render_prometheus_string(&self) -> String {
        let mut out = String::new();
        self.render_prometheus(&mut out);
        out
    }

    /// Returns a JSON snapshot of probe detector state and counters.
    pub fn snapshot_json(&self) -> serde_json::Value {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let masked_subnets = st.prune_expired_masks(now);
        self.active_masked_count
            .store(masked_subnets, Ordering::Release);
        let tracked_subnets = st.hosts.len();
        let total_detections: u64 = st.detections.values().copied().sum();
        let detections: Vec<serde_json::Value> = st
            .detections
            .iter()
            .map(|(k, count)| {
                serde_json::json!({
                    "local_addr": k.local_addr,
                    "sni": k.sni,
                    "pattern": k.pattern,
                    "count": count,
                })
            })
            .collect();
        serde_json::json!({
            "enabled": self.is_enabled(),
            "tracked_subnets": tracked_subnets,
            "masked_subnets": masked_subnets,
            "total_detections": total_detections,
            "detections": detections,
        })
    }

    pub fn render_json(&self) -> String {
        self.snapshot_json().to_string()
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

fn is_standard_alpn(proto: &[u8]) -> bool {
    matches!(proto, b"h2" | b"http/1.1" | b"http/1.0" | b"acme-tls/1")
}

fn path_matches_protected(path: &str, protected_paths: &[String]) -> bool {
    if protected_paths.is_empty() {
        return true;
    }
    let raw_clean = path.split(['?', '#']).next().unwrap_or(path);
    let normalized = crate::server::normalize_match_path(raw_clean);
    let lower_path = normalized.to_ascii_lowercase();
    let trimmed_path = if lower_path == "/" {
        "/"
    } else {
        lower_path.trim_end_matches('/')
    };
    protected_paths.iter().any(|raw| {
        let pat_raw = raw.trim();
        if pat_raw.is_empty() {
            return false;
        }
        let pat_norm = crate::server::normalize_match_path(pat_raw);
        let pat_lower = pat_norm.to_ascii_lowercase();
        let pat = if pat_lower == "/" {
            "/"
        } else {
            pat_lower.trim_end_matches('/')
        };
        if pat.is_empty() {
            return false;
        }
        if pat == "/" {
            return true;
        }
        if trimmed_path == pat {
            true
        } else {
            trimmed_path
                .strip_prefix(pat)
                .is_some_and(|rest| rest.starts_with('/'))
        }
    })
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn escape_prom_label(s: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn local_v4() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443))
    }

    fn enabled_cfg() -> ProbeDetectorConfig {
        ProbeDetectorConfig {
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn sni_nosni_pair_masks_per_ip_without_cross_nat_lockout_and_escalates_on_3_ips() {
        let detector = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            sni_pair_window_ms: 10,
            mask_duration_secs: 600,
            protected_paths: vec!["/xhttp/".to_owned()],
            ..Default::default()
        });
        let t0 = Instant::now();
        let local = local_v4();
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let ip_c = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 150));
        let ip_bystander = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));

        // Coincidental SNI + no-SNI from DIFFERENT IPs in the same /24 must NOT pair or mask!
        assert_eq!(
            detector.record_tls_hello_at(
                ip_a,
                local,
                Some("cdn.example.com"),
                &[b"h2", b"http/1.1"],
                false,
                t0,
            ),
            None
        );
        assert_eq!(
            detector.record_tls_hello_at(
                ip_b,
                local,
                None,
                &[],
                false,
                t0 + Duration::from_millis(5),
            ),
            None
        );
        assert!(!detector.is_masked_at(ip_a, "/xhttp", t0 + Duration::from_millis(6)));
        assert!(!detector.is_masked_at(ip_b, "/xhttp", t0 + Duration::from_millis(6)));

        // Same-IP SNI + no-SNI within 10ms triggers per-IP masking WITHOUT locking out /24 neighbors!
        assert_eq!(
            detector.record_tls_hello_at(
                ip_a,
                local,
                None,
                &[],
                false,
                t0 + Duration::from_millis(8),
            ),
            Some(ProbePattern::SniNoSniPair)
        );
        // Trailing-slash normalization (MED-04): protected_paths=["/xhttp/"] matches "/xhttp" & "//xhttp/sub"
        assert!(detector.is_masked_at(ip_a, "/xhttp", t0 + Duration::from_millis(10)));
        assert!(detector.is_masked_at(ip_a, "//xhttp/session-1", t0 + Duration::from_millis(10)));
        assert!(detector.is_masked_at(ip_a, "/%78http/sub", t0 + Duration::from_millis(10)));
        assert!(!detector.is_masked_at(ip_a, "/index.html", t0 + Duration::from_millis(10)));
        assert!(
            !detector.is_masked_at(
                ip_bystander,
                "/xhttp/session-1",
                t0 + Duration::from_millis(10)
            ),
            "single offending IP must not lock out unrelated neighbor in same /24"
        );

        // Escalate to /24 subnet mask only once 3 distinct IPs trigger detections.
        let t1 = t0 + Duration::from_secs(1);
        for offending in [ip_b, ip_c] {
            let _ = detector.record_tls_hello_at(
                offending,
                local,
                Some("cdn.example.com"),
                &[b"h2"],
                false,
                t1,
            );
            assert_eq!(
                detector.record_tls_hello_at(
                    offending,
                    local,
                    None,
                    &[],
                    false,
                    t1 + Duration::from_millis(4),
                ),
                Some(ProbePattern::SniNoSniPair)
            );
        }
        assert!(
            detector.is_masked_at(
                ip_bystander,
                "/xhttp/session-1",
                t1 + Duration::from_millis(10)
            ),
            "3 distinct offending IPs in /24 should escalate to /24 subnet mask"
        );

        // Reverse order over IPv6 on the SAME IP: no-SNI first, then SNI within 5ms
        let v6_a: IpAddr = "2001:db8:abcd:1::10".parse().unwrap();
        let v6_neighbor: IpAddr = "2001:db8:abcd:ffff::99".parse().unwrap();
        assert_eq!(
            detector.record_tls_hello_at(v6_a, local, None, &[], false, t0),
            None
        );
        assert_eq!(
            detector.record_tls_hello_at(
                v6_a,
                local,
                Some("cdn.example.com"),
                &[b"h2"],
                false,
                t0 + Duration::from_millis(5),
            ),
            Some(ProbePattern::SniNoSniPair)
        );
        assert!(detector.is_masked_at(v6_a, "/xhttp", t0 + Duration::from_millis(6)));
        assert!(!detector.is_masked_at(v6_neighbor, "/xhttp", t0 + Duration::from_millis(6)));

        // Separated by > 10ms on the same IP must NOT trigger
        let v4_sep = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            detector.record_tls_hello_at(
                v4_sep,
                local,
                Some("cdn.example.com"),
                &[b"h2"],
                false,
                t0,
            ),
            None
        );
        assert_eq!(
            detector.record_tls_hello_at(
                v4_sep,
                local,
                None,
                &[],
                false,
                t0 + Duration::from_millis(25),
            ),
            None
        );
    }

    #[test]
    fn path_enumeration_detects_distinct_403_404_and_ignores_repeats_or_200s() {
        let detector = ProbeDetector::new(enabled_cfg());
        let t0 = Instant::now();
        let local = local_v4();
        let scanner_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));

        // 50 repeated hits to the same 404 path (e.g. /favicon.ico) must NOT trigger
        for i in 0..50 {
            assert_eq!(
                detector.record_http_probe_at(
                    scanner_ip,
                    local,
                    Some("example.com"),
                    "/favicon.ico",
                    404,
                    false,
                    t0 + Duration::from_millis(i * 10),
                ),
                None
            );
        }

        // 50 distinct 200 OK paths must NOT trigger
        for i in 0..50 {
            assert_eq!(
                detector.record_http_probe_at(
                    scanner_ip,
                    local,
                    Some("example.com"),
                    &format!("/assets/chunk-{i}.js"),
                    200,
                    false,
                    t0 + Duration::from_secs(1),
                ),
                None
            );
        }

        // 9 distinct 403/404 paths -> still below threshold (10)
        for i in 0..8 {
            assert_eq!(
                detector.record_http_probe_at(
                    scanner_ip,
                    local,
                    Some("example.com"),
                    &format!("/probe-{i}"),
                    if i % 2 == 0 { 404 } else { 403 },
                    false,
                    t0 + Duration::from_secs(2),
                ),
                None
            );
        }

        // 10th distinct 4xx path (/favicon.ico already counted as 1, plus 8 /probe-* = 9 -> 10th)
        assert_eq!(
            detector.record_http_probe_at(
                scanner_ip,
                local,
                Some("example.com"),
                "/.env",
                403,
                false,
                t0 + Duration::from_secs(3),
            ),
            Some(ProbePattern::PathEnum)
        );
    }

    #[test]
    fn unusual_and_malformed_alpns_trigger_while_standard_alpns_pass() {
        let detector = ProbeDetector::new(enabled_cfg());
        let t0 = Instant::now();
        let local = local_v4();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5));

        for alpn in [
            &[b"h2".as_slice()][..],
            &[b"http/1.1".as_slice()][..],
            &[b"http/1.0".as_slice()][..],
            &[b"acme-tls/1".as_slice()][..],
            &[],
        ] {
            assert_eq!(
                detector.record_tls_hello_at(ip, local, Some("site.example"), alpn, false, t0),
                None
            );
        }

        assert_eq!(
            detector
                .record_tls_hello_at(ip, local, Some("site.example"), &[b"ssh/2.0"], false, t0,),
            Some(ProbePattern::MalformedAlpn)
        );
        assert_eq!(
            detector.record_tls_hello_at(
                ip,
                local,
                Some("site.example"),
                &[b"\x00\xff"],
                false,
                t0,
            ),
            Some(ProbePattern::MalformedAlpn)
        );
        assert_eq!(
            detector.record_tls_hello_at(ip, local, Some("site.example"), &[b""], false, t0),
            Some(ProbePattern::MalformedAlpn)
        );
        assert_eq!(
            detector.record_tls_hello_at(ip, local, Some("site.example"), &[], true, t0),
            Some(ProbePattern::MalformedAlpn)
        );
        assert_eq!(
            detector.record_http_probe_at(ip, local, Some("site.example"), "/", 400, true, t0),
            Some(ProbePattern::MalformedAlpn)
        );
    }

    #[test]
    fn masking_expires_after_configured_duration_and_respects_observe_only() {
        let observe_only = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            mask_duration_secs: 0,
            ..Default::default()
        });
        let t0 = Instant::now();
        let local = local_v4();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));
        assert_eq!(
            observe_only.record_tls_hello_at(
                ip,
                local,
                Some("cdn.example"),
                &[b"bogus"],
                false,
                t0,
            ),
            Some(ProbePattern::MalformedAlpn)
        );
        assert!(!observe_only.is_masked_at(ip, "/xhttp", t0));
        assert_eq!(observe_only.masked_subnets_count_at(t0), 0);

        let masking = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            mask_duration_secs: 300,
            protected_paths: vec!["/xhttp".to_owned()],
            ..Default::default()
        });
        let neighbor = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 45));
        // HIGH-09: 1 or 2 bogus ALPN packets must NOT immediately mask the IP or its /24!
        assert_eq!(
            masking.record_tls_hello_at(ip, local, Some("cdn.example"), &[b"bogus"], false, t0),
            Some(ProbePattern::MalformedAlpn)
        );
        assert!(!masking.is_masked_at(ip, "/xhttp", t0 + Duration::from_secs(1)));
        assert!(!masking.is_masked_at(neighbor, "/xhttp", t0 + Duration::from_secs(1)));
        assert_eq!(
            masking.record_tls_hello_at(ip, local, Some("cdn.example"), &[b"bogus"], false, t0),
            Some(ProbePattern::MalformedAlpn)
        );
        assert!(!masking.is_masked_at(ip, "/xhttp", t0 + Duration::from_secs(1)));

        // 3rd bogus ALPN from the same IP masks ONLY that IP (/32), not its /24 neighbor.
        assert_eq!(
            masking.record_tls_hello_at(ip, local, Some("cdn.example"), &[b"bogus"], false, t0),
            Some(ProbePattern::MalformedAlpn)
        );
        assert!(masking.is_masked_at(ip, "/xhttp", t0 + Duration::from_secs(10)));
        assert!(masking.is_masked_at(ip, "/xhttp/sub", t0 + Duration::from_secs(299)));
        assert!(!masking.is_masked_at(ip, "/xhttp-other", t0 + Duration::from_secs(10)));
        assert!(!masking.is_masked_at(neighbor, "/xhttp", t0 + Duration::from_secs(10)));
        assert_eq!(
            masking.masked_subnets_count_at(t0 + Duration::from_secs(10)),
            1
        );

        // Expired at t0 + 300s
        assert!(!masking.is_masked_at(ip, "/xhttp", t0 + Duration::from_secs(300)));
        assert_eq!(
            masking.masked_subnets_count_at(t0 + Duration::from_secs(300)),
            0
        );
    }

    #[test]
    fn bounded_lru_eviction_caps_subnets_at_max_subnets() {
        let detector = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            max_subnets: 8,
            ..Default::default()
        });
        let t0 = Instant::now();
        let local = local_v4();

        for i in 0..32u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, i, 1));
            let _ = detector.record_tls_hello_at(
                ip,
                local,
                Some("cdn.example"),
                &[b"h2"],
                false,
                t0 + Duration::from_millis(u64::from(i)),
            );
        }

        let snap = detector.snapshot_json();
        let tracked = snap["tracked_subnets"].as_u64().unwrap();
        assert!(tracked <= 8, "tracked_subnets={tracked} exceeded max 8");
    }

    #[test]
    fn zero_false_positives_across_1600_normal_browser_and_ferrum_connections() {
        let detector = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            sni_pair_window_ms: 10,
            path_enum_threshold: 10,
            path_enum_window_secs: 60,
            mask_duration_secs: 3600,
            protected_paths: vec!["/xhttp".to_owned()],
            max_subnets: 16_384,
        });
        let t0 = Instant::now();
        let local = local_v4();

        for idx in 0..1600u32 {
            let b = ((idx / 250) & 0xff) as u8;
            let c = (idx % 250) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(
                172,
                16 + (b % 16),
                c,
                ((idx % 200) + 1) as u8,
            ));
            let now = t0 + Duration::from_millis(u64::from(idx) * 20);
            let sni = if idx % 3 == 0 {
                "cdn-a.example.com"
            } else {
                "cdn-b.example.com"
            };

            assert_eq!(
                detector.record_tls_hello_at(
                    ip,
                    local,
                    Some(sni),
                    &[b"h2", b"http/1.1"],
                    false,
                    now,
                ),
                None
            );
            assert_eq!(
                detector.record_http_probe_at(
                    ip,
                    local,
                    Some(sni),
                    &format!("/xhttp/session-{idx}"),
                    200,
                    false,
                    now + Duration::from_millis(2),
                ),
                None
            );
            // Occasional legitimate /favicon.ico 404
            if idx % 10 == 0 {
                assert_eq!(
                    detector.record_http_probe_at(
                        ip,
                        local,
                        Some(sni),
                        "/favicon.ico",
                        404,
                        false,
                        now + Duration::from_millis(3),
                    ),
                    None
                );
            }
            assert!(!detector.is_masked_at(ip, "/xhttp/session", now + Duration::from_millis(5)));
        }

        let snap = detector.snapshot_json();
        assert_eq!(snap["total_detections"], 0);
        assert_eq!(snap["masked_subnets"], 0);
    }

    #[test]
    fn prometheus_and_json_render_expected_series_and_labels() {
        let detector = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            mask_duration_secs: 600,
            ..Default::default()
        });
        let t0 = Instant::now();
        let local = local_v4();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        // 3 malformed ALPN probes trigger per-IP masking; count reflects all 3 detections.
        for _ in 0..3 {
            let _ = detector.record_tls_hello_at(
                ip,
                local,
                Some("edge.example.com"),
                &[b"weird-proto"],
                false,
                t0,
            );
        }

        let prom = detector.render_prometheus_string();
        assert!(prom.contains("# TYPE raddy_probes_detected_total counter"));
        assert!(prom.contains(
            "raddy_probes_detected_total{local_addr=\"203.0.113.10:443\",sni=\"edge.example.com\",pattern=\"malformed_alpn\"} 3"
        ));
        assert!(prom.contains("# TYPE raddy_probe_masked_subnets gauge"));
        assert!(prom.contains("raddy_probe_masked_subnets 1"));

        let json: serde_json::Value = serde_json::from_str(&detector.render_json()).unwrap();
        assert_eq!(json["enabled"], true);
        assert_eq!(json["masked_subnets"], 1);
        assert_eq!(json["total_detections"], 3);
        assert_eq!(json["detections"][0]["pattern"], "malformed_alpn");
    }
}
