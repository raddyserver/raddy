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
const NUM_SHARDS: usize = 16;
const SWEEP_MIN_INTERVAL: Duration = Duration::from_secs(5);
const EVICT_SAMPLE_SIZE: usize = 8;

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

struct ShardState {
    config: ProbeDetectorConfig,
    shard_cap: usize,
    seq: u64,
    hosts: HashMap<IpAddr, HostState>,
    subnets: HashMap<SubnetPrefix, SubnetEscalationState>,
    active_masked_hosts: usize,
    active_masked_subnets: usize,
    published_masks: usize,
    last_host_sweep: Option<Instant>,
    last_subnet_sweep: Option<Instant>,
}

#[derive(Default)]
struct MetricsState {
    seen_snis: HashSet<String>,
    detections: BTreeMap<MetricKey, u64>,
}

fn subnet_hash(prefix: SubnetPrefix) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    match prefix {
        SubnetPrefix::V4([a, b, c]) => {
            for byte in [4u8, a, b, c] {
                h ^= u64::from(byte);
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        SubnetPrefix::V6([s0, s1, s2]) => {
            h ^= 6u64;
            h = h.wrapping_mul(0x100000001b3);
            for seg in [s0, s1, s2] {
                for byte in seg.to_be_bytes() {
                    h ^= u64::from(byte);
                    h = h.wrapping_mul(0x100000001b3);
                }
            }
        }
    }
    let mut z = h.wrapping_add(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

#[inline]
fn active_shard_count(total_max_subnets: usize) -> usize {
    total_max_subnets.clamp(1, NUM_SHARDS)
}

#[inline]
fn shard_index_for_prefix(prefix: SubnetPrefix, total_max_subnets: usize) -> usize {
    let count = active_shard_count(total_max_subnets);
    (subnet_hash(prefix) as usize) % count
}

#[inline]
fn shard_capacity_for(total_max_subnets: usize, shard_idx: usize) -> usize {
    let total = total_max_subnets.max(1);
    let count = active_shard_count(total);
    if shard_idx >= count {
        return 0;
    }
    (total / count) + usize::from(shard_idx < (total % count))
}

impl ShardState {
    fn new(config: ProbeDetectorConfig, shard_cap: usize) -> Self {
        Self {
            config,
            shard_cap,
            seq: 0,
            hosts: HashMap::new(),
            subnets: HashMap::new(),
            active_masked_hosts: 0,
            active_masked_subnets: 0,
            published_masks: 0,
            last_host_sweep: None,
            last_subnet_sweep: None,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn sync_published_masks(&mut self, global_counter: &AtomicUsize) {
        let current = self
            .active_masked_hosts
            .saturating_add(self.active_masked_subnets);
        if current > self.published_masks {
            global_counter.fetch_add(current - self.published_masks, Ordering::Release);
        } else if current < self.published_masks {
            global_counter.fetch_sub(self.published_masks - current, Ordering::Release);
        }
        self.published_masks = current;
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

    fn sweep_expired_hosts(&mut self, now: Instant) {
        self.last_host_sweep = Some(now);
        let idle_ttl = Duration::from_secs(self.config.path_enum_window_secs.max(60));
        let mut active_masked = 0usize;
        self.hosts.retain(|_, st| {
            if let Some(until) = st.masked_until {
                if now < until {
                    active_masked += 1;
                    return true;
                }
                st.masked_until = None;
            }
            now.saturating_duration_since(st.last_seen) < idle_ttl
        });
        self.active_masked_hosts = active_masked;
    }

    fn sweep_expired_subnets(&mut self, now: Instant) {
        self.last_subnet_sweep = Some(now);
        let idle_ttl = Duration::from_secs(self.config.mask_duration_secs.max(60));
        let mut active_masked = 0usize;
        self.subnets.retain(|_, st| {
            if let Some(until) = st.masked_until {
                if now < until {
                    active_masked += 1;
                    return true;
                }
                st.masked_until = None;
            }
            now.saturating_duration_since(st.last_seen) < idle_ttl
        });
        self.active_masked_subnets = active_masked;
    }

    /// Ensures room for a new host entry without evicting actively masked hosts, using a
    /// throttled expired sweep + bounded `<= EVICT_SAMPLE_SIZE` sample eviction (`O(1)`).
    fn evict_hosts_if_full(&mut self, now: Instant) -> bool {
        let cap = self.shard_cap;
        if cap == 0 {
            return false;
        }
        if self.hosts.len() < cap {
            return true;
        }

        if self
            .last_host_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= SWEEP_MIN_INTERVAL)
        {
            self.sweep_expired_hosts(now);
            if self.hosts.len() < cap {
                return true;
            }
        }

        while self.hosts.len() >= cap {
            if self.active_masked_hosts >= self.hosts.len() {
                if self.last_host_sweep != Some(now) {
                    self.sweep_expired_hosts(now);
                    if self.hosts.len() < cap {
                        return true;
                    }
                }
                if self.active_masked_hosts >= self.hosts.len() {
                    return false;
                }
            }
            let victim = self
                .hosts
                .iter()
                .filter(|(_, st)| !st.is_currently_masked(now))
                .take(EVICT_SAMPLE_SIZE)
                .min_by_key(|(_, st)| st.last_seq)
                .map(|(k, _)| *k);
            let Some(victim_key) = victim else {
                return false;
            };
            if let Some(removed) = self.hosts.remove(&victim_key)
                && removed.masked_until.is_some()
            {
                self.active_masked_hosts = self.active_masked_hosts.saturating_sub(1);
            }
        }
        true
    }

    fn evict_subnets_if_full(&mut self, now: Instant) -> bool {
        let cap = self.shard_cap;
        if cap == 0 {
            return false;
        }
        if self.subnets.len() < cap {
            return true;
        }

        if self
            .last_subnet_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= SWEEP_MIN_INTERVAL)
        {
            self.sweep_expired_subnets(now);
            if self.subnets.len() < cap {
                return true;
            }
        }

        while self.subnets.len() >= cap {
            if self.active_masked_subnets >= self.subnets.len() {
                if self.last_subnet_sweep != Some(now) {
                    self.sweep_expired_subnets(now);
                    if self.subnets.len() < cap {
                        return true;
                    }
                }
                if self.active_masked_subnets >= self.subnets.len() {
                    return false;
                }
            }
            let victim = self
                .subnets
                .iter()
                .filter(|(_, st)| !st.is_currently_masked(now))
                .take(EVICT_SAMPLE_SIZE)
                .min_by_key(|(_, st)| st.last_seq)
                .map(|(k, _)| *k);
            let Some(victim_key) = victim else {
                return false;
            };
            if let Some(removed) = self.subnets.remove(&victim_key)
                && removed.masked_until.is_some()
            {
                self.active_masked_subnets = self.active_masked_subnets.saturating_sub(1);
            }
        }
        true
    }

    /// Masks the individual IP (`/32` or `/128`) and escalates to the `/24` (`/48`) subnet
    /// only once `SUBNET_ESCALATION_DISTINCT_IPS` distinct IPs in that subnet have triggered.
    fn apply_mask(&mut self, ip: IpAddr, now: Instant) {
        if self.config.mask_duration_secs == 0 {
            return;
        }
        let duration = Duration::from_secs(self.config.mask_duration_secs);
        let until = now + duration;
        if let Some(st) = self.hosts.get_mut(&ip) {
            let was_none = st.masked_until.is_none();
            st.masked_until = Some(match st.masked_until {
                Some(prev) if prev > until => prev,
                _ => until,
            });
            if was_none {
                self.active_masked_hosts += 1;
            }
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
                let was_none = sub.masked_until.is_none();
                sub.masked_until = Some(match sub.masked_until {
                    Some(prev) if prev > until => prev,
                    _ => until,
                });
                if was_none {
                    self.active_masked_subnets += 1;
                }
            }
        }
    }

    fn is_ip_masked(&mut self, ip: IpAddr, prefix: SubnetPrefix, path: &str, now: Instant) -> bool {
        if self.config.mask_duration_secs == 0 {
            return false;
        }
        let host_masked = match self.hosts.get_mut(&ip) {
            Some(h) => match h.masked_until {
                Some(until) if now < until => true,
                Some(_) => {
                    h.masked_until = None;
                    self.active_masked_hosts = self.active_masked_hosts.saturating_sub(1);
                    false
                }
                None => false,
            },
            None => false,
        };
        let subnet_masked = if host_masked {
            false
        } else {
            match self.subnets.get_mut(&prefix) {
                Some(sub) => match sub.masked_until {
                    Some(until) if now < until => true,
                    Some(_) => {
                        sub.masked_until = None;
                        self.active_masked_subnets = self.active_masked_subnets.saturating_sub(1);
                        false
                    }
                    None => false,
                },
                None => false,
            }
        };
        if !host_masked && !subnet_masked {
            return false;
        }
        path_matches_protected(path, &self.config.protected_paths)
    }

    fn prune_expired_masks(&mut self, now: Instant) -> usize {
        let mut active_hosts = 0usize;
        for st in self.hosts.values_mut() {
            if let Some(until) = st.masked_until {
                if now < until {
                    active_hosts += 1;
                } else {
                    st.masked_until = None;
                }
            }
        }
        let mut active_subnets = 0usize;
        for st in self.subnets.values_mut() {
            if let Some(until) = st.masked_until {
                if now < until {
                    active_subnets += 1;
                } else {
                    st.masked_until = None;
                }
            }
        }
        self.active_masked_hosts = active_hosts;
        self.active_masked_subnets = active_subnets;
        active_hosts.saturating_add(active_subnets)
    }
}

impl MetricsState {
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
}

/// Bounded active-probe detector and optional per-IP/subnet auto-masker (`B13`).
pub struct ProbeDetector {
    enabled: AtomicBool,
    active_masked_count: AtomicUsize,
    total_max_subnets: AtomicUsize,
    shards: [Mutex<ShardState>; NUM_SHARDS],
    metrics: Mutex<MetricsState>,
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

    pub fn new(mut config: ProbeDetectorConfig) -> Self {
        config.max_subnets = config.max_subnets.max(1);
        let enabled = config.enabled;
        let total = config.max_subnets;
        let shards = std::array::from_fn(|idx| {
            Mutex::new(ShardState::new(
                config.clone(),
                shard_capacity_for(total, idx),
            ))
        });
        Self {
            enabled: AtomicBool::new(enabled),
            active_masked_count: AtomicUsize::new(0),
            total_max_subnets: AtomicUsize::new(total),
            shards,
            metrics: Mutex::new(MetricsState::default()),
        }
    }

    /// Replaces the detector configuration (called on startup and `SIGUSR1` reload).
    pub fn configure(&self, mut config: ProbeDetectorConfig) {
        config.max_subnets = config.max_subnets.max(1);
        let enabled = config.enabled;
        let new_total = config.max_subnets;
        let now = Instant::now();

        let mut guards: Vec<std::sync::MutexGuard<'_, ShardState>> = self
            .shards
            .iter()
            .map(|m| m.lock().unwrap_or_else(|p| p.into_inner()))
            .collect();
        self.total_max_subnets.store(new_total, Ordering::Release);

        // Redistribute any entries whose target shard changed (e.g. if max_subnets < NUM_SHARDS).
        let mut moved_hosts: Vec<(usize, IpAddr, HostState)> = Vec::new();
        let mut moved_subnets: Vec<(usize, SubnetPrefix, SubnetEscalationState)> = Vec::new();
        for (idx, st) in guards.iter_mut().enumerate() {
            let host_keys: Vec<IpAddr> = st
                .hosts
                .keys()
                .copied()
                .filter(|&ip| shard_index_for_prefix(SubnetPrefix::from_ip(ip), new_total) != idx)
                .collect();
            for ip in host_keys {
                if let Some(h) = st.hosts.remove(&ip) {
                    let dst = shard_index_for_prefix(SubnetPrefix::from_ip(ip), new_total);
                    moved_hosts.push((dst, ip, h));
                }
            }
            let sub_keys: Vec<SubnetPrefix> = st
                .subnets
                .keys()
                .copied()
                .filter(|&p| shard_index_for_prefix(p, new_total) != idx)
                .collect();
            for p in sub_keys {
                if let Some(sub) = st.subnets.remove(&p) {
                    let dst = shard_index_for_prefix(p, new_total);
                    moved_subnets.push((dst, p, sub));
                }
            }
        }
        for (dst, ip, h) in moved_hosts {
            guards[dst].hosts.entry(ip).or_insert(h);
        }
        for (dst, p, sub) in moved_subnets {
            guards[dst].subnets.entry(p).or_insert(sub);
        }

        let mut total_active_masks = 0usize;
        for (idx, st) in guards.iter_mut().enumerate() {
            st.config = config.clone();
            st.shard_cap = shard_capacity_for(new_total, idx);
            if st.config.mask_duration_secs == 0 {
                for h in st.hosts.values_mut() {
                    h.masked_until = None;
                }
                for sub in st.subnets.values_mut() {
                    sub.masked_until = None;
                }
            }
            while st.hosts.len() > st.shard_cap {
                let victim = st
                    .hosts
                    .iter()
                    .take(EVICT_SAMPLE_SIZE)
                    .min_by_key(|(_, s)| (s.is_currently_masked(now), s.last_seq))
                    .map(|(k, _)| *k);
                let Some(k) = victim else {
                    break;
                };
                st.hosts.remove(&k);
            }
            while st.subnets.len() > st.shard_cap {
                let victim = st
                    .subnets
                    .iter()
                    .take(EVICT_SAMPLE_SIZE)
                    .min_by_key(|(_, s)| (s.is_currently_masked(now), s.last_seq))
                    .map(|(k, _)| *k);
                let Some(k) = victim else {
                    break;
                };
                st.subnets.remove(&k);
            }
            let shard_active = st.prune_expired_masks(now);
            st.published_masks = shard_active;
            total_active_masks = total_active_masks.saturating_add(shard_active);
        }
        self.active_masked_count
            .store(total_active_masks, Ordering::Release);
        drop(guards);
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    #[inline]
    fn shard_for_prefix(&self, prefix: SubnetPrefix) -> &Mutex<ShardState> {
        let total = self.total_max_subnets.load(Ordering::Acquire);
        &self.shards[shard_index_for_prefix(prefix, total)]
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
        let prefix = SubnetPrefix::from_ip(ip);
        let norm_sni = sni
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let bad_alpn = malformed || alpn.iter().any(|proto| !is_standard_alpn(proto));

        let mut paired_sni: Option<String> = None;
        let mut malformed_reached_threshold = false;
        {
            let mut st = self
                .shard_for_prefix(prefix)
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let sni_window = Duration::from_millis(st.config.sni_pair_window_ms);
            let malformed_window = Duration::from_secs(MALFORMED_ALPN_WINDOW_SECS);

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

            if (bad_alpn && (malformed_reached_threshold || paired_sni.is_some()))
                || (!bad_alpn && paired_sni.is_some())
            {
                st.apply_mask(ip, now);
            }
            st.sync_published_masks(&self.active_masked_count);
        }

        if bad_alpn {
            let sni_label = norm_sni.as_deref().or(paired_sni.as_deref());
            let mut m = self.metrics.lock().unwrap_or_else(|p| p.into_inner());
            m.record_detection(local_addr, sni_label, ProbePattern::MalformedAlpn);
            if let Some(ref psni) = paired_sni {
                m.record_detection(local_addr, Some(psni.as_str()), ProbePattern::SniNoSniPair);
            }
            return Some(ProbePattern::MalformedAlpn);
        }

        if let Some(ref psni) = paired_sni {
            let mut m = self.metrics.lock().unwrap_or_else(|p| p.into_inner());
            m.record_detection(local_addr, Some(psni.as_str()), ProbePattern::SniNoSniPair);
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
        let prefix = SubnetPrefix::from_ip(ip);

        if malformed {
            {
                let mut st = self
                    .shard_for_prefix(prefix)
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if self.active_masked_count.load(Ordering::Acquire) > 0
                    && st.is_ip_masked(ip, prefix, path, now)
                {
                    st.sync_published_masks(&self.active_masked_count);
                    return None;
                }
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
                if reached {
                    st.apply_mask(ip, now);
                }
                st.sync_published_masks(&self.active_masked_count);
            }
            self.metrics
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .record_detection(local_addr, sni, ProbePattern::MalformedAlpn);
            return Some(ProbePattern::MalformedAlpn);
        }

        if !matches!(status, 403 | 404) {
            return None;
        }

        let clean_path = path.split(['?', '#']).next().unwrap_or(path);
        let path_hash = fnv1a_64(clean_path.as_bytes());

        let triggered = {
            let mut st = self
                .shard_for_prefix(prefix)
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if self.active_masked_count.load(Ordering::Acquire) > 0
                && st.is_ip_masked(ip, prefix, path, now)
            {
                st.sync_published_masks(&self.active_masked_count);
                return None;
            }
            let threshold = st.config.path_enum_threshold;
            let window_secs = st.config.path_enum_window_secs;
            if threshold == 0 || window_secs == 0 {
                return None;
            }
            let window = Duration::from_secs(window_secs);
            let cap = (threshold as usize).saturating_mul(2).max(4);

            let trig = if let Some(host) = st.touch_host(ip, now) {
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

            if trig {
                st.apply_mask(ip, now);
            }
            st.sync_published_masks(&self.active_masked_count);
            trig
        };

        if triggered {
            self.metrics
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .record_detection(local_addr, sni, ProbePattern::PathEnum);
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
        let mut st = self
            .shard_for_prefix(prefix)
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let res = st.is_ip_masked(ip, prefix, path, now);
        st.sync_published_masks(&self.active_masked_count);
        res
    }

    /// Number of currently masked hosts/subnets.
    pub fn masked_subnets_count(&self) -> usize {
        self.masked_subnets_count_at(Instant::now())
    }

    pub fn masked_subnets_count_at(&self, now: Instant) -> usize {
        if !self.is_enabled() {
            return 0;
        }
        let mut total = 0usize;
        for shard in &self.shards {
            let mut st = shard.lock().unwrap_or_else(|p| p.into_inner());
            let active = st.prune_expired_masks(now);
            st.sync_published_masks(&self.active_masked_count);
            total = total.saturating_add(active);
        }
        total
    }

    /// Appends Prometheus `0.0.4` text format metrics (`raddy_probes_detected_total` and
    /// `raddy_probe_masked_subnets`) to `out`.
    pub fn render_prometheus(&self, out: &mut String) {
        if !self.is_enabled() {
            return;
        }
        let now = Instant::now();
        let masked_count = self.masked_subnets_count_at(now);
        let rows: Vec<(MetricKey, u64)> = {
            let m = self.metrics.lock().unwrap_or_else(|p| p.into_inner());
            m.detections.iter().map(|(k, v)| (k.clone(), *v)).collect()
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
        let mut masked_subnets = 0usize;
        let mut tracked_subnets = 0usize;
        for shard in &self.shards {
            let mut st = shard.lock().unwrap_or_else(|p| p.into_inner());
            let active = st.prune_expired_masks(now);
            st.sync_published_masks(&self.active_masked_count);
            masked_subnets = masked_subnets.saturating_add(active);
            tracked_subnets = tracked_subnets.saturating_add(st.hosts.len());
        }
        let (total_detections, detections) = {
            let m = self.metrics.lock().unwrap_or_else(|p| p.into_inner());
            let total: u64 = m.detections.values().copied().sum();
            let list: Vec<serde_json::Value> = m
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
            (total, list)
        };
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
    if proto.len() == 2 && proto[0] == proto[1] && (proto[0] & 0x0f) == 0x0a {
        return true;
    }
    matches!(
        proto,
        b"h2" | b"http/1.1" | b"http/1.0" | b"http/0.9" | b"h3" | b"acme-tls/1"
    )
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

    #[test]
    fn grease_h3_http09_alpns_accepted_and_masked_http_probes_do_not_self_extend() {
        let detector = ProbeDetector::new(ProbeDetectorConfig {
            enabled: true,
            path_enum_threshold: 3,
            path_enum_window_secs: 60,
            mask_duration_secs: 300,
            protected_paths: vec!["/xhttp".to_owned()],
            max_subnets: 64,
            ..Default::default()
        });
        let t0 = Instant::now();
        let local = local_v4();
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

        // H-10: All 16 RFC 8701 GREASE 2-byte ALPN values plus h3 and http/0.9 pass cleanly.
        for hi in 0..=15u8 {
            let g = (hi << 4) | 0x0a;
            let grease = [g, g];
            assert_eq!(
                detector.record_tls_hello_at(
                    ip_a,
                    local,
                    Some("cdn.example.com"),
                    &[&grease, b"h3", b"h2", b"http/1.1", b"http/0.9"],
                    false,
                    t0,
                ),
                None
            );
        }
        // Non-GREASE 2-byte ALPN (different bytes or low nibble != 0x0a) still triggers MalformedAlpn.
        assert_eq!(
            detector.record_tls_hello_at(
                ip_b,
                local,
                Some("cdn.example.com"),
                &[b"\x1a\x2a"],
                false,
                t0,
            ),
            Some(ProbePattern::MalformedAlpn)
        );

        // H-09: Once ip_a is masked at t0, synthetic decoy 404/403 responses on protected paths
        // must return early without recording another detection or extending masked_until past t0 + 300s!
        assert_eq!(
            detector.record_http_probe_at(ip_a, local, None, "/xhttp/p1", 404, false, t0),
            None
        );
        assert_eq!(
            detector.record_http_probe_at(ip_a, local, None, "/xhttp/p2", 404, false, t0),
            None
        );
        assert_eq!(
            detector.record_http_probe_at(ip_a, local, None, "/xhttp/p3", 404, false, t0),
            Some(ProbePattern::PathEnum)
        );
        assert!(detector.is_masked_at(ip_a, "/xhttp/any", t0 + Duration::from_secs(1)));

        // Send 20 more 404s at t0 + 250s while still masked: must NOT re-trigger or extend mask!
        for idx in 0..20 {
            assert_eq!(
                detector.record_http_probe_at(
                    ip_a,
                    local,
                    None,
                    &format!("/xhttp/decoy-{idx}"),
                    404,
                    false,
                    t0 + Duration::from_secs(250),
                ),
                None
            );
        }
        assert!(
            !detector.is_masked_at(ip_a, "/xhttp/any", t0 + Duration::from_secs(300)),
            "masked decoy 404s must not extend masked_until beyond initial t0 + 300s"
        );
        let snap = detector.snapshot_json();
        // Only 1 MalformedAlpn (ip_b) + 1 PathEnum (ip_a) = 2 total detections!
        assert_eq!(snap["total_detections"], 2);

        // M-37: Sharded capacity bound across >= 16 shards (e.g. max_subnets = 32 across 16 shards).
        detector.configure(ProbeDetectorConfig {
            enabled: true,
            max_subnets: 32,
            ..Default::default()
        });
        for i in 0..200u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 1));
            let _ = detector.record_tls_hello_at(
                ip,
                local,
                Some("cdn.example.com"),
                &[b"h2"],
                false,
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        let tracked = detector.snapshot_json()["tracked_subnets"]
            .as_u64()
            .unwrap();
        assert!(tracked <= 32, "sharded tracked_subnets={tracked} > 32");
    }
}
