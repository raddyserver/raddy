use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::Config;

pub const ROOT_CA_CN: &str = "Raddy Local Authority - ECC Root";
pub const INTERMEDIATE_CA_CN: &str = "Raddy Local Authority - ECC Intermediate";
pub const LOCAL_CA_ORG: &str = "Raddy Local Authority";

const ROOT_VALIDITY_SECS: u64 = 3650 * 86_400;
const ROOT_RENEW_BEFORE_SECS: i64 = 90 * 86_400;
const INTERMEDIATE_VALIDITY_SECS: u64 = 60 * 86_400;
const INTERMEDIATE_RENEW_BEFORE_SECS: i64 = 20 * 86_400;
const LEAF_VALIDITY_SECS: u64 = 7 * 86_400;
const CLOCK_SKEW_BACKDATE_SECS: u64 = 3600;

pub const ON_DEMAND_CACHE_CAPACITY: usize = 1024;
const MIN_RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const MAX_RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NormalizedSan {
    Ip(IpAddr),
    Dns(String),
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn mutex_lock<T>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Derives the effective base data directory for persistent state (`<data_dir>/pki/local/...`).
///
/// Priority:
/// 1. `RADDY_DATA_DIR` environment variable (when set and non-empty).
/// 2. Explicit `data_dir` in config (`config.data_dir_explicit` or non-default `config.data_dir`).
/// 3. Systemd `STATE_DIRECTORY` environment variable (first non-empty path).
/// 4. `/var/lib/raddy` when writable (or creatable under writable `/var/lib`).
/// 5. `/data` when present and writable (official container image volume).
/// 6. `$XDG_DATA_HOME/raddy` or `$HOME/.local/share/raddy` when `$HOME` is set and usable.
/// 7. `config.data_dir` fallback (`./raddy-data`).
fn is_default_data_dir_path(path: &Path) -> bool {
    path == Path::new("./raddy-data") || path == Path::new("raddy-data")
}

pub fn resolve_effective_data_dir(config: &Config) -> PathBuf {
    if let Some(env_dir) = std::env::var_os("RADDY_DATA_DIR") {
        let path = PathBuf::from(env_dir);
        if !path.as_os_str().is_empty() {
            return path;
        }
    }
    if config.data_dir_explicit || !is_default_data_dir_path(&config.data_dir) {
        return config.data_dir.clone();
    }
    if let Some(state_raw) = std::env::var_os("STATE_DIRECTORY")
        && let Some(first) = std::env::split_paths(&state_raw).find(|p| !p.as_os_str().is_empty())
    {
        return first;
    }
    #[cfg(unix)]
    {
        let var_lib_raddy = Path::new("/var/lib/raddy");
        if crate::config::unix_dir_is_writable(var_lib_raddy)
            || (!var_lib_raddy.exists()
                && crate::config::unix_dir_is_writable(Path::new("/var/lib")))
        {
            return var_lib_raddy.to_path_buf();
        }
        let docker_data = Path::new("/data");
        if crate::config::unix_dir_is_writable(docker_data) {
            return docker_data.to_path_buf();
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        let xdg_path = PathBuf::from(xdg);
        if !xdg_path.as_os_str().is_empty() {
            return xdg_path.join("raddy");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(&home);
        if !home_path.as_os_str().is_empty()
            && home_path != Path::new("/")
            && home_path != Path::new("/nonexistent")
        {
            return home_path.join(".local").join("share").join("raddy");
        }
    }
    config.data_dir.clone()
}

/// Returns `<effective_data_dir>/pki/local`.
pub fn resolve_local_pki_dir(config: &Config) -> PathBuf {
    resolve_effective_data_dir(config).join("pki").join("local")
}

/// Parses and normalizes a configured host or IP literal into an X.509 SAN entry.
pub fn normalize_san_entry(raw: &str) -> Option<NormalizedSan> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(NormalizedSan::Ip(ip));
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return None;
    }
    let dns = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if !is_valid_dns_san_name(&dns, true) {
        return None;
    }
    rcgen::string::Ia5String::try_from(dns.as_str()).ok()?;
    Some(NormalizedSan::Dns(dns))
}

/// Validates an untrusted TLS ClientHello SNI hostname before minting an on-demand certificate.
/// Rejects empty strings, wildcards, IP literals, >253-byte names, and malformed DNS labels.
pub fn validate_on_demand_sni(raw_sni: &str) -> Option<String> {
    let trimmed = raw_sni.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !is_valid_dns_san_name(&lower, false) {
        return None;
    }
    rcgen::string::Ia5String::try_from(lower.as_str()).ok()?;
    Some(lower)
}

fn is_valid_dns_san_name(name: &str, allow_leading_wildcard: bool) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let domain = if allow_leading_wildcard {
        if let Some(rest) = name.strip_prefix("*.") {
            if rest.is_empty() || rest.contains('*') {
                return false;
            }
            rest
        } else if name.contains('*') {
            return false;
        } else {
            name
        }
    } else {
        if name.contains('*') {
            return false;
        }
        name
    };
    let mut label_count = 0usize;
    for label in domain.split('.') {
        label_count += 1;
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    (1..=127).contains(&label_count)
}

/// Pure offline check that all concrete (non-`*`) hosts in a `tls internal` site or stream
/// can be encoded as valid X.509 DNS or IP Subject Alternative Names.
pub fn validate_internal_hosts(hosts: &[String]) -> Result<()> {
    for host in hosts {
        let trimmed = host.trim();
        if trimmed == "*" {
            continue;
        }
        if normalize_san_entry(trimmed).is_none() {
            bail!("invalid host/SNI {host:?} for tls internal certificate");
        }
    }
    Ok(())
}

fn canonical_san_key(hosts: &[String], extra_ips: &[IpAddr]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for host in hosts {
        match normalize_san_entry(host) {
            Some(NormalizedSan::Ip(ip)) => {
                set.insert(ip.to_string());
            }
            Some(NormalizedSan::Dns(dns)) => {
                set.insert(dns);
            }
            None => {}
        }
    }
    for &ip in extra_ips {
        set.insert(ip.to_string());
    }
    if set.is_empty() {
        set.insert("localhost".to_owned());
        set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST).to_string());
        set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST).to_string());
    }
    set.into_iter().collect()
}

fn fallback_san_key(extra_hosts: &[String], extra_ips: &[IpAddr]) -> Vec<String> {
    let mut all_hosts = Vec::with_capacity(extra_hosts.len() + 3);
    all_hosts.push("localhost".to_owned());
    all_hosts.push("127.0.0.1".to_owned());
    all_hosts.push("::1".to_owned());
    for host in extra_hosts {
        if host != "*" {
            all_hosts.push(host.clone());
        }
    }
    canonical_san_key(&all_hosts, extra_ips)
}

struct AuthorityState {
    root_cert_pem: String,
    root_cert_der: CertificateDer<'static>,
    root_key_pem: String,
    root_not_after_unix: i64,
    intermediate_cert_pem: String,
    intermediate_cert_der: CertificateDer<'static>,
    intermediate_key_pem: String,
    intermediate_not_after_unix: i64,
    intermediate_renew_at_unix: i64,
    generation: u64,
}

#[derive(Clone)]
struct CachedLeaf {
    cert: Arc<CertifiedKey>,
    not_after_unix: i64,
    renew_at_unix: i64,
    intermediate_generation: u64,
}

struct OnDemandLru {
    capacity: usize,
    entries: HashMap<String, (CachedLeaf, u64)>,
}

impl OnDemandLru {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
        }
    }

    fn get(
        &mut self,
        sni: &str,
        now: i64,
        generation: u64,
        tick: u64,
    ) -> Option<Arc<CertifiedKey>> {
        if let Some((leaf, last_used)) = self.entries.get_mut(sni) {
            if leaf.intermediate_generation == generation && now < leaf.renew_at_unix {
                *last_used = tick;
                return Some(leaf.cert.clone());
            }
            self.entries.remove(sni);
        }
        None
    }

    fn insert(&mut self, sni: String, leaf: CachedLeaf, tick: u64) {
        if !self.entries.contains_key(&sni)
            && self.entries.len() >= self.capacity
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(sni, (leaf, tick));
    }

    fn retain_generation(&mut self, generation: u64, now: i64) {
        self.entries.retain(|_, (leaf, _)| {
            leaf.intermediate_generation == generation && now < leaf.renew_at_unix
        });
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

type OnRenewCallback = Arc<dyn Fn() + Send + Sync>;

pub struct LocalPki {
    configured_dir: PathBuf,
    persisted_dir: Option<PathBuf>,
    authority: RwLock<Arc<AuthorityState>>,
    static_leaves: RwLock<HashMap<Vec<String>, CachedLeaf>>,
    on_demand: Mutex<OnDemandLru>,
    refresh_lock: Mutex<()>,
    on_renew_callbacks: Mutex<Vec<(CancellationToken, OnRenewCallback)>>,
    next_tick: AtomicU64,
    intermediate_validity_secs: u64,
    leaf_validity_secs: u64,
}

impl std::fmt::Debug for LocalPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPki")
            .field("configured_dir", &self.configured_dir)
            .field("persisted_dir", &self.persisted_dir)
            .finish_non_exhaustive()
    }
}

impl LocalPki {
    /// Loads the persistent 2-tier Local PKI from `<effective_data_dir>/pki/local`,
    /// creating or rotating the Intermediate CA if needed, or automatically falling back
    /// to an ephemeral in-memory 2-tier CA when storage is read-only.
    pub async fn load_or_init(config: &Config) -> Result<Arc<Self>> {
        let target_dir = resolve_local_pki_dir(config);
        tokio::task::spawn_blocking(move || Self::load_or_init_sync(target_dir)).await?
    }

    /// Creates a purely in-memory ephemeral 2-tier Local PKI with zero filesystem access.
    pub fn ephemeral() -> Result<Arc<Self>> {
        Self::ephemeral_with_lifetimes(
            PathBuf::from("<ephemeral>"),
            INTERMEDIATE_VALIDITY_SECS,
            LEAF_VALIDITY_SECS,
        )
    }

    fn ephemeral_with_lifetimes(
        configured_dir: PathBuf,
        intermediate_validity_secs: u64,
        leaf_validity_secs: u64,
    ) -> Result<Arc<Self>> {
        let auth = generate_fresh_authority(intermediate_validity_secs, 1)?;
        Ok(Arc::new(Self {
            configured_dir,
            persisted_dir: None,
            authority: RwLock::new(Arc::new(auth)),
            static_leaves: RwLock::new(HashMap::new()),
            on_demand: Mutex::new(OnDemandLru::new(ON_DEMAND_CACHE_CAPACITY)),
            refresh_lock: Mutex::new(()),
            on_renew_callbacks: Mutex::new(Vec::new()),
            next_tick: AtomicU64::new(1),
            intermediate_validity_secs,
            leaf_validity_secs,
        }))
    }

    pub fn load_or_init_sync(target_dir: PathBuf) -> Result<Arc<Self>> {
        Self::load_or_init_with_lifetimes(
            target_dir,
            INTERMEDIATE_VALIDITY_SECS,
            LEAF_VALIDITY_SECS,
        )
    }

    fn load_or_init_with_lifetimes(
        target_dir: PathBuf,
        intermediate_validity_secs: u64,
        leaf_validity_secs: u64,
    ) -> Result<Arc<Self>> {
        match load_or_persist_authority(&target_dir, intermediate_validity_secs, 1) {
            Ok(auth) => {
                let root_path = target_dir.join("root.crt");
                info!(
                    root_ca = %root_path.display(),
                    intermediate_ca = %target_dir.join("intermediate.crt").display(),
                    "local PKI active for tls internal; trust root.crt in clients or system CA store"
                );
                Ok(Arc::new(Self {
                    configured_dir: target_dir.clone(),
                    persisted_dir: Some(target_dir),
                    authority: RwLock::new(Arc::new(auth)),
                    static_leaves: RwLock::new(HashMap::new()),
                    on_demand: Mutex::new(OnDemandLru::new(ON_DEMAND_CACHE_CAPACITY)),
                    refresh_lock: Mutex::new(()),
                    on_renew_callbacks: Mutex::new(Vec::new()),
                    next_tick: AtomicU64::new(1),
                    intermediate_validity_secs,
                    leaf_validity_secs,
                }))
            }
            Err(error) if is_storage_fallback_error(&error) => {
                warn!(
                    pki_dir = %target_dir.display(),
                    error = %format_args!("{error:#}"),
                    "local PKI directory is not writable; falling back to ephemeral in-memory CA for tls internal"
                );
                Self::ephemeral_with_lifetimes(
                    target_dir,
                    intermediate_validity_secs,
                    leaf_validity_secs,
                )
            }
            Err(error) => Err(error),
        }
    }

    /// Returns true if this `LocalPki` instance corresponds to the same resolved `pki/local`
    /// directory, allowing `SIGUSR1` reloads to preserve the active CA and cached leaf certificates.
    pub fn matches_config(&self, config: &Config) -> bool {
        self.configured_dir == resolve_local_pki_dir(config)
    }

    /// Path to persisted `root.crt` on disk, if backed by writable storage.
    pub fn root_cert_path(&self) -> Option<PathBuf> {
        self.persisted_dir.as_ref().map(|d| d.join("root.crt"))
    }

    /// PEM-encoded Root CA certificate (`Raddy Local Authority - ECC Root`).
    pub fn root_cert_pem(&self) -> String {
        read_lock(&self.authority).root_cert_pem.clone()
    }

    /// PEM-encoded Intermediate CA certificate (`Raddy Local Authority - ECC Intermediate`).
    pub fn intermediate_cert_pem(&self) -> String {
        read_lock(&self.authority).intermediate_cert_pem.clone()
    }

    pub fn root_not_after_unix(&self) -> i64 {
        read_lock(&self.authority).root_not_after_unix
    }

    pub fn intermediate_not_after_unix(&self) -> i64 {
        read_lock(&self.authority).intermediate_not_after_unix
    }

    /// Mints or returns a cached ECDSA P-256 end-entity leaf certificate (with `[leaf, intermediate]`
    /// full chain) covering `hosts` + `extra_ips`. If `hosts` contains only `*` or is empty,
    /// mints the default fallback leaf (`localhost`, `127.0.0.1`, `::1`, plus `extra_ips`).
    pub fn leaf_for_hosts(
        &self,
        hosts: &[String],
        extra_ips: &[IpAddr],
    ) -> Result<(Arc<CertifiedKey>, i64)> {
        let key = canonical_san_key(hosts, extra_ips);
        self.leaf_for_canonical_key(&key)
    }

    /// Mints or returns a cached fallback leaf covering `localhost`, `127.0.0.1`, `::1`,
    /// plus any `extra_hosts` and `extra_ips`.
    pub fn fallback_leaf(
        &self,
        extra_hosts: &[String],
        extra_ips: &[IpAddr],
    ) -> Result<(Arc<CertifiedKey>, i64)> {
        let key = fallback_san_key(extra_hosts, extra_ips);
        self.leaf_for_canonical_key(&key)
    }

    fn leaf_for_canonical_key(&self, key: &[String]) -> Result<(Arc<CertifiedKey>, i64)> {
        let now = unix_now();
        let auth = read_lock(&self.authority).clone();
        if let Some(cached) = read_lock(&self.static_leaves).get(key)
            && cached.intermediate_generation == auth.generation
            && now < cached.renew_at_unix
        {
            return Ok((cached.cert.clone(), cached.not_after_unix));
        }

        let minted = mint_leaf_certified_key(&auth, key, self.leaf_validity_secs)?;
        let ret = (minted.cert.clone(), minted.not_after_unix);
        write_lock(&self.static_leaves).insert(key.to_vec(), minted);
        Ok(ret)
    }

    /// Mints or retrieves a per-SNI leaf certificate from the bounded 1,024-entry LRU cache.
    /// Returns `None` if `raw_sni` is not a valid DNS hostname (e.g. IP literal or malformed SNI).
    pub fn resolve_on_demand(&self, raw_sni: &str) -> Option<Arc<CertifiedKey>> {
        let sni = validate_on_demand_sni(raw_sni)?;
        let now = unix_now();
        let auth = read_lock(&self.authority).clone();
        let tick = self.next_tick.fetch_add(1, Ordering::Relaxed);
        {
            let mut cache = mutex_lock(&self.on_demand);
            if let Some(hit) = cache.get(&sni, now, auth.generation, tick) {
                return Some(hit);
            }
        }
        // Mint outside the LRU mutex so cache misses never stall concurrent cached handshakes.
        let minted =
            mint_leaf_certified_key(&auth, std::slice::from_ref(&sni), self.leaf_validity_secs)
                .ok()?;
        let cert = minted.cert.clone();
        let insert_tick = self.next_tick.fetch_add(1, Ordering::Relaxed);
        mutex_lock(&self.on_demand).insert(sni, minted, insert_tick);
        Some(cert)
    }

    /// Registers a callback to be invoked whenever [`Self::refresh_renewals`] rotates the
    /// Intermediate CA or renews cached static leaf certificates, automatically pruning the
    /// callback once `stop` is cancelled.
    pub fn register_on_renew<F>(&self, stop: CancellationToken, on_renew: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut list = mutex_lock(&self.on_renew_callbacks);
        list.retain(|(tok, _)| !tok.is_cancelled());
        if !stop.is_cancelled() {
            list.push((stop, Arc::new(on_renew)));
        }
    }

    /// Checks whether the Intermediate CA or any cached static leaf certificate has entered its
    /// renewal window, rotating them in place (serialized across concurrent callers) and invoking
    /// all active renewal callbacks whenever any certificate was rotated.
    pub fn refresh_renewals(&self) -> Result<bool> {
        let rotated = {
            let _refresh_guard = mutex_lock(&self.refresh_lock);
            let now = unix_now();
            let mut rotated = false;

            let mut auth = read_lock(&self.authority).clone();
            if now >= auth.intermediate_renew_at_unix {
                let next_gen = auth.generation + 1;
                let next_auth = if let Some(dir) = &self.persisted_dir {
                    rotate_persisted_intermediate(
                        dir,
                        &auth,
                        self.intermediate_validity_secs,
                        next_gen,
                    )?
                } else {
                    rotate_in_memory_intermediate(&auth, self.intermediate_validity_secs, next_gen)?
                };
                auth = Arc::new(next_auth);
                *write_lock(&self.authority) = auth.clone();
                mutex_lock(&self.on_demand).retain_generation(auth.generation, now);
                rotated = true;
                info!(
                    generation = auth.generation,
                    "rotated local PKI intermediate CA certificate"
                );
            }

            let keys_to_renew: Vec<Vec<String>> = {
                let guard = read_lock(&self.static_leaves);
                guard
                    .iter()
                    .filter(|(_, leaf)| {
                        leaf.intermediate_generation != auth.generation || now >= leaf.renew_at_unix
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            };

            if !keys_to_renew.is_empty() {
                let mut minted_updates = Vec::with_capacity(keys_to_renew.len());
                for key in keys_to_renew {
                    let leaf = mint_leaf_certified_key(&auth, &key, self.leaf_validity_secs)?;
                    minted_updates.push((key, leaf));
                }
                let mut guard = write_lock(&self.static_leaves);
                for (key, leaf) in minted_updates {
                    guard.insert(key, leaf);
                }
                rotated = true;
            }
            rotated
        };

        if rotated {
            let callbacks: Vec<OnRenewCallback> = {
                let mut list = mutex_lock(&self.on_renew_callbacks);
                list.retain(|(tok, _)| !tok.is_cancelled());
                list.iter().map(|(_, cb)| Arc::clone(cb)).collect()
            };
            for cb in callbacks {
                cb();
            }
        }

        Ok(rotated)
    }

    pub fn next_renewal_delay(&self) -> Duration {
        let now = unix_now();
        let mut earliest = read_lock(&self.authority).intermediate_renew_at_unix;
        for leaf in read_lock(&self.static_leaves).values() {
            earliest = earliest.min(leaf.renew_at_unix);
        }
        let secs = earliest.saturating_sub(now).max(0) as u64;
        Duration::from_secs(secs).clamp(MIN_RENEWAL_CHECK_INTERVAL, MAX_RENEWAL_CHECK_INTERVAL)
    }

    /// Spawns a background renewal loop that rotates the Intermediate CA and cached leaf
    /// certificates before expiry and triggers `on_renew` (e.g. to refresh `CertificateStore`
    /// slots and `raddy_cert_expiry_seconds`).
    pub fn spawn_renewals<F>(self: &Arc<Self>, stop: CancellationToken, on_renew: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.register_on_renew(stop.clone(), on_renew);
        let pki = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(strong) = pki.upgrade() else {
                    break;
                };
                let delay = strong.next_renewal_delay();
                drop(strong);
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep(delay) => {}
                }
                if stop.is_cancelled() {
                    break;
                }
                let Some(strong) = pki.upgrade() else {
                    break;
                };
                let res = tokio::task::spawn_blocking({
                    let strong = strong.clone();
                    move || strong.refresh_renewals()
                })
                .await;
                match res {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => {
                        warn!(error = %format_args!("{error:#}"), "local PKI background renewal failed");
                    }
                    Err(error) => {
                        warn!(%error, "local PKI background renewal task panicked");
                    }
                }
            }
        });
    }
}

/// Dynamic TLS certificate resolver for Layer 4 `tls_terminate` listeners using `tls internal`
/// (optionally combined with explicit PEM certificates on merged stream ports).
pub struct InternalStreamCertResolver {
    pki: Arc<LocalPki>,
    static_certs: Option<Arc<crate::acme::StaticCertResolver>>,
    listen_ip: IpAddr,
    exact_routes: HashMap<String, Vec<String>>,
    wildcard_routes: HashMap<String, Vec<String>>,
    fallback_key: Vec<String>,
    has_internal_catchall: bool,
    on_demand: bool,
}

impl std::fmt::Debug for InternalStreamCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalStreamCertResolver")
            .field("has_internal_catchall", &self.has_internal_catchall)
            .field("on_demand", &self.on_demand)
            .finish_non_exhaustive()
    }
}

impl InternalStreamCertResolver {
    pub fn build(
        pki: Arc<LocalPki>,
        static_certs: Option<Arc<crate::acme::StaticCertResolver>>,
        listen_ip: IpAddr,
        route_snis: &[Option<String>],
        explicit_on_demand: bool,
    ) -> Result<Arc<Self>> {
        let mut extra_ips = Vec::new();
        if !listen_ip.is_unspecified() {
            extra_ips.push(listen_ip);
        }

        let mut saw_catchall = route_snis.is_empty() && static_certs.is_none();
        let mut raw_concrete_hosts = Vec::new();
        for sni_opt in route_snis {
            match sni_opt.as_deref() {
                None | Some("*") => {
                    saw_catchall = true;
                }
                Some(pattern) => {
                    let normalized = pattern.trim_end_matches('.').to_ascii_lowercase();
                    if normalized == "*" {
                        saw_catchall = true;
                    } else if !normalized.is_empty() {
                        raw_concrete_hosts.push(normalized);
                    }
                }
            }
        }

        let has_internal_catchall = saw_catchall
            && match &static_certs {
                None => true,
                Some(sc) => {
                    raw_concrete_hosts.is_empty()
                        || sc.all_certs_match_some_concrete_host(&raw_concrete_hosts)
                }
            };

        let mut exact_routes = HashMap::new();
        let mut wildcard_routes = HashMap::new();
        let mut internal_concrete_hosts = Vec::new();

        for normalized in raw_concrete_hosts {
            if let Some(suffix) = normalized.strip_prefix("*.") {
                if suffix.is_empty() {
                    continue;
                }
                if static_certs
                    .as_ref()
                    .is_some_and(|sc| sc.has_wildcard_san(suffix))
                {
                    continue;
                }
                let suffix_owned = suffix.to_owned();
                let key = canonical_san_key(std::slice::from_ref(&normalized), &[]);
                // Pre-mint eagerly at startup so startup validation & expiry metrics are populated.
                pki.leaf_for_canonical_key(&key)?;
                internal_concrete_hosts.push(normalized);
                wildcard_routes.entry(suffix_owned).or_insert(key);
            } else {
                if static_certs
                    .as_ref()
                    .is_some_and(|sc| sc.covers_host(&normalized))
                {
                    continue;
                }
                let key = canonical_san_key(std::slice::from_ref(&normalized), &[]);
                // Pre-mint eagerly at startup so startup validation & expiry metrics are populated.
                pki.leaf_for_canonical_key(&key)?;
                internal_concrete_hosts.push(normalized.clone());
                exact_routes.entry(normalized).or_insert(key);
            }
        }

        let fallback_key = if !has_internal_catchall && internal_concrete_hosts.len() == 1 {
            canonical_san_key(&internal_concrete_hosts, &extra_ips)
        } else {
            fallback_san_key(&internal_concrete_hosts, &extra_ips)
        };
        pki.leaf_for_canonical_key(&fallback_key)?;

        Ok(Arc::new(Self {
            pki,
            static_certs,
            listen_ip,
            exact_routes,
            wildcard_routes,
            fallback_key,
            has_internal_catchall,
            on_demand: explicit_on_demand || has_internal_catchall,
        }))
    }

    pub fn build_for_stream(
        pki: Arc<LocalPki>,
        static_certs: Option<Arc<crate::acme::StaticCertResolver>>,
        stream: &crate::config::StreamConfig,
    ) -> Result<Arc<Self>> {
        if !stream.has_explicit_route_tls_internal() {
            let route_snis: Vec<Option<String>> = stream
                .routes
                .iter()
                .filter(|r| !stream.route_uses_acme(r))
                .map(|r| r.sni.clone())
                .collect();
            return Self::build(
                pki,
                static_certs,
                stream.listen.ip(),
                &route_snis,
                stream.tls_on_demand,
            );
        }

        let listen_ip = stream.listen.ip();
        let mut extra_ips = Vec::new();
        if !listen_ip.is_unspecified() {
            extra_ips.push(listen_ip);
        }

        let mut has_internal_catchall = false;
        let mut raw_concrete_hosts = Vec::new();
        for route in &stream.routes {
            if !stream.route_uses_tls_internal(route) {
                continue;
            }
            match route.sni.as_deref() {
                None | Some("*") => {
                    has_internal_catchall = true;
                }
                Some(pattern) => {
                    let normalized = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
                    if normalized.is_empty() || normalized == "*" {
                        has_internal_catchall = true;
                    } else {
                        raw_concrete_hosts.push(normalized);
                    }
                }
            }
        }

        let mut exact_routes = HashMap::new();
        let mut wildcard_routes = HashMap::new();
        let mut internal_concrete_hosts = Vec::new();

        for normalized in raw_concrete_hosts {
            if let Some(suffix) = normalized.strip_prefix("*.") {
                if suffix.is_empty() {
                    continue;
                }
                let suffix_owned = suffix.to_owned();
                let key = canonical_san_key(std::slice::from_ref(&normalized), &[]);
                pki.leaf_for_canonical_key(&key)?;
                internal_concrete_hosts.push(normalized);
                wildcard_routes.entry(suffix_owned).or_insert(key);
            } else {
                let key = canonical_san_key(std::slice::from_ref(&normalized), &[]);
                pki.leaf_for_canonical_key(&key)?;
                internal_concrete_hosts.push(normalized.clone());
                exact_routes.entry(normalized).or_insert(key);
            }
        }

        let fallback_key = if !has_internal_catchall && internal_concrete_hosts.len() == 1 {
            canonical_san_key(&internal_concrete_hosts, &extra_ips)
        } else {
            fallback_san_key(&internal_concrete_hosts, &extra_ips)
        };
        pki.leaf_for_canonical_key(&fallback_key)?;

        Ok(Arc::new(Self {
            pki,
            static_certs,
            listen_ip,
            exact_routes,
            wildcard_routes,
            fallback_key,
            has_internal_catchall,
            on_demand: stream.tls_on_demand || has_internal_catchall,
        }))
    }

    pub(crate) fn has_exact_route(&self, normalized_host: &str) -> bool {
        self.exact_routes.contains_key(normalized_host)
    }

    pub fn cert_expiry_entries(&self) -> Vec<(String, i64)> {
        let mut out: HashMap<String, i64> = HashMap::new();
        if let Some(static_certs) = &self.static_certs {
            for (host, exp) in static_certs.cert_expiry_entries() {
                out.entry(host)
                    .and_modify(|e| *e = (*e).min(exp))
                    .or_insert(exp);
            }
        }
        for (host, key) in &self.exact_routes {
            if let Ok((_, exp)) = self.pki.leaf_for_canonical_key(key) {
                out.entry(host.clone())
                    .and_modify(|e| *e = (*e).min(exp))
                    .or_insert(exp);
            }
        }
        for (suffix, key) in &self.wildcard_routes {
            if let Ok((_, exp)) = self.pki.leaf_for_canonical_key(key) {
                let pattern = format!("*.{suffix}");
                out.entry(pattern)
                    .and_modify(|e| *e = (*e).min(exp))
                    .or_insert(exp);
            }
        }
        if out.is_empty()
            && let Ok((_, exp)) = self.pki.leaf_for_canonical_key(&self.fallback_key)
        {
            out.insert("*".to_owned(), exp);
        }
        let mut vec: Vec<(String, i64)> = out.into_iter().collect();
        vec.sort_by(|a, b| a.0.cmp(&b.0));
        vec
    }

    fn resolve_sni(&self, raw_sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(raw) = raw_sni {
            let host = raw.trim_end_matches('.').to_ascii_lowercase();
            // 1. Exact SNI match (static exact SAN, then internal exact route)
            if let Some(static_certs) = &self.static_certs
                && let Some(cert) = static_certs.resolve_exact_sni(&host)
            {
                return Some(cert);
            }
            if let Some(key) = self.exact_routes.get(&host) {
                return self.pki.leaf_for_canonical_key(key).ok().map(|(c, _)| c);
            }
            // 2. Single-label wildcard match (static wildcard SAN, then internal wildcard route)
            if let Some(static_certs) = &self.static_certs
                && let Some(cert) = static_certs.resolve_wildcard_sni(&host)
            {
                return Some(cert);
            }
            if let Some((label, suffix)) = host.split_once('.')
                && !label.is_empty()
                && let Some(key) = self.wildcard_routes.get(suffix)
            {
                if self.on_demand
                    && let Some(cert) = self.pki.resolve_on_demand(&host)
                {
                    return Some(cert);
                }
                return self.pki.leaf_for_canonical_key(key).ok().map(|(c, _)| c);
            }
            // 3. Catch-all / unmatched SNI
            if self.on_demand
                && let Some(cert) = self.pki.resolve_on_demand(&host)
            {
                return Some(cert);
            }
            if !self.has_internal_catchall
                && let Some(static_certs) = &self.static_certs
            {
                return Some(static_certs.resolve_fallback());
            }
            return self
                .pki
                .leaf_for_canonical_key(&self.fallback_key)
                .ok()
                .map(|(c, _)| c);
        }

        // SNI-less handshake (`server_name == None`):
        if !self.listen_ip.is_unspecified()
            && let Some(key) = self.exact_routes.get(&self.listen_ip.to_string())
        {
            return self.pki.leaf_for_canonical_key(key).ok().map(|(c, _)| c);
        }
        if !self.has_internal_catchall
            && let Some(static_certs) = &self.static_certs
        {
            return Some(static_certs.resolve_fallback());
        }
        self.pki
            .leaf_for_canonical_key(&self.fallback_key)
            .ok()
            .map(|(c, _)| c)
    }
}

impl ResolvesServerCert for InternalStreamCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_sni(client_hello.server_name())
    }
}

fn root_ca_params(validity_secs: u64) -> Result<CertificateParams> {
    let now = SystemTime::now();
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = (now - Duration::from_secs(CLOCK_SKEW_BACKDATE_SECS)).into();
    params.not_after = (now + Duration::from_secs(validity_secs)).into();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, ROOT_CA_CN);
    dn.push(DnType::OrganizationName, LOCAL_CA_ORG);
    params.distinguished_name = dn;
    Ok(params)
}

fn intermediate_ca_params(
    validity_secs: u64,
    root_not_after_unix: i64,
) -> Result<CertificateParams> {
    let now = SystemTime::now();
    let now_unix = unix_now();
    let max_end_unix = (now_unix + validity_secs as i64).min(root_not_after_unix);
    let effective_secs = (max_end_unix - now_unix).max(60) as u64;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = (now - Duration::from_secs(CLOCK_SKEW_BACKDATE_SECS)).into();
    params.not_after = (now + Duration::from_secs(effective_secs)).into();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, INTERMEDIATE_CA_CN);
    dn.push(DnType::OrganizationName, LOCAL_CA_ORG);
    params.distinguished_name = dn;
    Ok(params)
}

fn intermediate_renew_at(not_before_unix: i64, not_after_unix: i64) -> i64 {
    let lifetime = (not_after_unix - not_before_unix).max(0);
    let renew_before = (lifetime / 3).min(INTERMEDIATE_RENEW_BEFORE_SECS);
    not_after_unix.saturating_sub(renew_before)
}

fn leaf_renew_at(not_before_unix: i64, not_after_unix: i64) -> i64 {
    let lifetime = (not_after_unix - not_before_unix).max(0);
    let renew_before = (lifetime / 3).max(1);
    not_after_unix.saturating_sub(renew_before)
}

fn parse_der_validity_bounds(der: &[u8]) -> Result<(i64, i64, bool)> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("invalid X.509 certificate DER: {e}"))?;
    let nb = cert.validity().not_before.to_datetime().unix_timestamp();
    let na = cert.validity().not_after.to_datetime().unix_timestamp();
    Ok((nb, na, cert.is_ca()))
}

fn verify_cert_matches_key_and_issuer(
    cert_der: &[u8],
    key_pem: &str,
    issuer_der: Option<&[u8]>,
) -> Result<(i64, i64)> {
    let _ = KeyPair::from_pem(key_pem).context("invalid CA private key PEM")?;
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| anyhow!("invalid X.509 certificate: {e}"))?;
    if !cert.validity().is_valid() {
        bail!("certificate is expired or not yet valid");
    }
    if !cert.is_ca() {
        bail!("CA certificate lacks CA basicConstraint");
    }
    if let Some(provider) = CryptoProvider::get_default() {
        let pk_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .context("could not parse CA private key PEM")?;
        let ck = CertifiedKey::from_der(
            vec![CertificateDer::from(cert_der.to_vec())],
            pk_der,
            provider,
        )?;
        ck.keys_match()
            .context("CA certificate public key does not match private key")?;
    }
    if let Some(parent_der) = issuer_der {
        let (_, parent) = x509_parser::parse_x509_certificate(parent_der)
            .map_err(|e| anyhow!("invalid parent CA X.509 certificate: {e}"))?;
        if cert.issuer() != parent.subject() {
            bail!("intermediate CA issuer DN does not match root CA subject DN");
        }
        let has_aki = cert.extensions().iter().any(|ext| {
            matches!(
                ext.parsed_extension(),
                x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(_)
            )
        });
        if !has_aki {
            bail!("intermediate CA lacks RFC 5280 AuthorityKeyIdentifier extension");
        }
        let pubkey = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            parent.public_key().subject_public_key.data.as_ref(),
        );
        pubkey
            .verify(
                cert.tbs_certificate.as_ref(),
                cert.signature_value.data.as_ref(),
            )
            .map_err(|_| anyhow!("intermediate CA signature does not verify under root CA"))?;
    }
    Ok((
        cert.validity().not_before.to_datetime().unix_timestamp(),
        cert.validity().not_after.to_datetime().unix_timestamp(),
    ))
}

fn generate_fresh_authority(
    intermediate_validity_secs: u64,
    generation: u64,
) -> Result<AuthorityState> {
    let root_params = root_ca_params(ROOT_VALIDITY_SECS)?;
    let root_key = KeyPair::generate()?;
    let root_cert = root_params.self_signed(&root_key)?;
    let root_cert_pem = root_cert.pem();
    let root_cert_der = root_cert.der().clone();
    let root_key_pem = root_key.serialize_pem();
    let (_, root_not_after_unix, _) = parse_der_validity_bounds(root_cert_der.as_ref())?;

    let root_issuer = Issuer::new(root_ca_params(ROOT_VALIDITY_SECS)?, root_key);
    let inter_params = intermediate_ca_params(intermediate_validity_secs, root_not_after_unix)?;
    let inter_key = KeyPair::generate()?;
    let inter_cert = inter_params.signed_by(&inter_key, &root_issuer)?;
    let intermediate_cert_pem = inter_cert.pem();
    let intermediate_cert_der = inter_cert.der().clone();
    let intermediate_key_pem = inter_key.serialize_pem();
    let (inter_nb, intermediate_not_after_unix, _) =
        parse_der_validity_bounds(intermediate_cert_der.as_ref())?;

    Ok(AuthorityState {
        root_cert_pem,
        root_cert_der,
        root_key_pem,
        root_not_after_unix,
        intermediate_cert_pem,
        intermediate_cert_der,
        intermediate_key_pem,
        intermediate_not_after_unix,
        intermediate_renew_at_unix: intermediate_renew_at(inter_nb, intermediate_not_after_unix),
        generation,
    })
}

fn rotate_in_memory_intermediate(
    current: &AuthorityState,
    intermediate_validity_secs: u64,
    generation: u64,
) -> Result<AuthorityState> {
    let root_key = KeyPair::from_pem(&current.root_key_pem).context("invalid root CA key")?;
    let root_issuer = Issuer::new(root_ca_params(ROOT_VALIDITY_SECS)?, root_key);
    let inter_params =
        intermediate_ca_params(intermediate_validity_secs, current.root_not_after_unix)?;
    let inter_key = KeyPair::generate()?;
    let inter_cert = inter_params.signed_by(&inter_key, &root_issuer)?;
    let intermediate_cert_pem = inter_cert.pem();
    let intermediate_cert_der = inter_cert.der().clone();
    let intermediate_key_pem = inter_key.serialize_pem();
    let (inter_nb, intermediate_not_after_unix, _) =
        parse_der_validity_bounds(intermediate_cert_der.as_ref())?;

    Ok(AuthorityState {
        root_cert_pem: current.root_cert_pem.clone(),
        root_cert_der: current.root_cert_der.clone(),
        root_key_pem: current.root_key_pem.clone(),
        root_not_after_unix: current.root_not_after_unix,
        intermediate_cert_pem,
        intermediate_cert_der,
        intermediate_key_pem,
        intermediate_not_after_unix,
        intermediate_renew_at_unix: intermediate_renew_at(inter_nb, intermediate_not_after_unix),
        generation,
    })
}

fn rotate_persisted_intermediate(
    dir: &Path,
    current: &AuthorityState,
    intermediate_validity_secs: u64,
    generation: u64,
) -> Result<AuthorityState> {
    let _lock = acquire_pki_lock_sync(dir)?;
    let next = rotate_in_memory_intermediate(current, intermediate_validity_secs, generation)?;
    write_pki_file_sync(
        &dir.join("intermediate.key"),
        next.intermediate_key_pem.as_bytes(),
        true,
    )?;
    write_pki_file_sync(
        &dir.join("intermediate.crt"),
        next.intermediate_cert_pem.as_bytes(),
        false,
    )?;
    Ok(next)
}

fn load_or_persist_authority(
    dir: &Path,
    intermediate_validity_secs: u64,
    generation: u64,
) -> Result<AuthorityState> {
    ensure_pki_dir_sync(dir)?;
    let _lock = acquire_pki_lock_sync(dir)?;
    let now = unix_now();

    let root_crt_path = dir.join("root.crt");
    let root_key_path = dir.join("root.key");
    let inter_crt_path = dir.join("intermediate.crt");
    let inter_key_path = dir.join("intermediate.key");

    let loaded_root = (|| -> Result<(String, CertificateDer<'static>, String, i64)> {
        let cert_pem = std::fs::read_to_string(&root_crt_path)?;
        let key_pem = std::fs::read_to_string(&root_key_path)?;
        let cert_der =
            CertificateDer::from_pem_slice(cert_pem.as_bytes()).context("invalid root.crt PEM")?;
        let (_, not_after) = verify_cert_matches_key_and_issuer(cert_der.as_ref(), &key_pem, None)?;
        if not_after - now <= ROOT_RENEW_BEFORE_SECS {
            bail!("stored local root CA is within renewal window");
        }
        ensure_file_mode(&root_key_path, 0o600);
        ensure_file_mode(&root_crt_path, 0o644);
        Ok((cert_pem, cert_der, key_pem, not_after))
    })();

    let (root_cert_pem, root_cert_der, root_key_pem, root_not_after_unix) = match loaded_root {
        Ok(valid) => valid,
        Err(_) => {
            let root_params = root_ca_params(ROOT_VALIDITY_SECS)?;
            let root_key = KeyPair::generate()?;
            let root_cert = root_params.self_signed(&root_key)?;
            let cert_pem = root_cert.pem();
            let cert_der = root_cert.der().clone();
            let key_pem = root_key.serialize_pem();
            let (_, not_after, _) = parse_der_validity_bounds(cert_der.as_ref())?;
            write_pki_file_sync(&root_key_path, key_pem.as_bytes(), true)?;
            write_pki_file_sync(&root_crt_path, cert_pem.as_bytes(), false)?;
            (cert_pem, cert_der, key_pem, not_after)
        }
    };

    let loaded_inter = (|| -> Result<(String, CertificateDer<'static>, String, i64, i64)> {
        let cert_pem = std::fs::read_to_string(&inter_crt_path)?;
        let key_pem = std::fs::read_to_string(&inter_key_path)?;
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .context("invalid intermediate.crt PEM")?;
        let (not_before, not_after) = verify_cert_matches_key_and_issuer(
            cert_der.as_ref(),
            &key_pem,
            Some(root_cert_der.as_ref()),
        )?;
        let renew_at = intermediate_renew_at(not_before, not_after);
        if now >= renew_at {
            bail!("stored local intermediate CA needs renewal");
        }
        ensure_file_mode(&inter_key_path, 0o600);
        ensure_file_mode(&inter_crt_path, 0o644);
        Ok((cert_pem, cert_der, key_pem, not_after, renew_at))
    })();

    let (
        intermediate_cert_pem,
        intermediate_cert_der,
        intermediate_key_pem,
        intermediate_not_after_unix,
        intermediate_renew_at_unix,
    ) = match loaded_inter {
        Ok(valid) => valid,
        Err(_) => {
            let root_key = KeyPair::from_pem(&root_key_pem).context("invalid root CA key")?;
            let root_issuer = Issuer::new(root_ca_params(ROOT_VALIDITY_SECS)?, root_key);
            let inter_params =
                intermediate_ca_params(intermediate_validity_secs, root_not_after_unix)?;
            let inter_key = KeyPair::generate()?;
            let inter_cert = inter_params.signed_by(&inter_key, &root_issuer)?;
            let cert_pem = inter_cert.pem();
            let cert_der = inter_cert.der().clone();
            let key_pem = inter_key.serialize_pem();
            let (nb, na, _) = parse_der_validity_bounds(cert_der.as_ref())?;
            let renew_at = intermediate_renew_at(nb, na);
            write_pki_file_sync(&inter_key_path, key_pem.as_bytes(), true)?;
            write_pki_file_sync(&inter_crt_path, cert_pem.as_bytes(), false)?;
            (cert_pem, cert_der, key_pem, na, renew_at)
        }
    };

    Ok(AuthorityState {
        root_cert_pem,
        root_cert_der,
        root_key_pem,
        root_not_after_unix,
        intermediate_cert_pem,
        intermediate_cert_der,
        intermediate_key_pem,
        intermediate_not_after_unix,
        intermediate_renew_at_unix,
        generation,
    })
}

fn mint_leaf_certified_key(
    auth: &AuthorityState,
    canonical_sans: &[String],
    leaf_validity_secs: u64,
) -> Result<CachedLeaf> {
    let now = SystemTime::now();
    let now_unix = unix_now();
    let max_end_unix = (now_unix + leaf_validity_secs as i64).min(auth.intermediate_not_after_unix);
    let effective_secs = (max_end_unix - now_unix).max(60) as u64;

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::ExplicitNoCa;
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = (now - Duration::from_secs(CLOCK_SKEW_BACKDATE_SECS)).into();
    params.not_after = (now + Duration::from_secs(effective_secs)).into();

    let mut primary_cn: Option<String> = None;
    for entry in canonical_sans {
        match normalize_san_entry(entry) {
            Some(NormalizedSan::Ip(ip)) => {
                params.subject_alt_names.push(SanType::IpAddress(ip));
            }
            Some(NormalizedSan::Dns(dns)) => {
                if primary_cn.is_none() && dns.len() <= 64 {
                    primary_cn = Some(dns.clone());
                }
                params
                    .subject_alt_names
                    .push(SanType::DnsName(dns.as_str().try_into()?));
            }
            None => bail!("invalid SAN entry {entry:?} in tls internal leaf"),
        }
    }
    if params.subject_alt_names.is_empty() {
        bail!("tls internal leaf requires at least one Subject Alternative Name");
    }

    let mut dn = DistinguishedName::new();
    if let Some(cn) = primary_cn {
        dn.push(DnType::CommonName, cn);
    }
    params.distinguished_name = dn;

    let inter_key =
        KeyPair::from_pem(&auth.intermediate_key_pem).context("invalid intermediate CA key")?;
    let inter_issuer = Issuer::new(
        intermediate_ca_params(INTERMEDIATE_VALIDITY_SECS, auth.root_not_after_unix)?,
        inter_key,
    );

    let leaf_key = KeyPair::generate()?;
    let leaf_cert = params.signed_by(&leaf_key, &inter_issuer)?;
    let leaf_der = leaf_cert.der().clone();
    let (nb, not_after_unix, _) = parse_der_validity_bounds(leaf_der.as_ref())?;

    let provider = CryptoProvider::get_default()
        .ok_or_else(|| anyhow!("Rustls crypto provider is not installed"))?;
    let chain = vec![leaf_der, auth.intermediate_cert_der.clone()];
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let certified = CertifiedKey::from_der(chain, priv_key, provider)?;
    certified.keys_match()?;

    Ok(CachedLeaf {
        cert: Arc::new(certified),
        not_after_unix,
        renew_at_unix: leaf_renew_at(nb, not_after_unix),
        intermediate_generation: auth.generation,
    })
}

fn is_storage_fallback_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::ReadOnlyFilesystem
                        | std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::Unsupported
                )
            })
    })
}

fn ensure_pki_dir_sync(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o755);
        builder
            .create(dir)
            .with_context(|| format!("could not create local PKI directory {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("could not create local PKI directory {}", dir.display()))?;
    }
    Ok(())
}

fn ensure_file_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn acquire_pki_lock_sync(dir: &Path) -> Result<std::fs::File> {
    let lock_path = dir.join(".lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .with_context(|| format!("could not open local PKI lock {}", lock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            // SAFETY: valid open file descriptor passed to POSIX flock(2).
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        bail!(
                            "timed out waiting for local PKI lock {}",
                            lock_path.display()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => return Err(err.into()),
            }
        }
    }
    Ok(file)
}

fn write_pki_file_sync(path: &Path, contents: &[u8], secret: bool) -> Result<()> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    use std::io::Write as _;

    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("failed to generate temporary filename nonce"))?;
    let mut hex = String::with_capacity(24);
    for b in nonce {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let tmp_path = path.with_extension(format!("{hex}.tmp"));

    let mode = if secret { 0o600 } else { 0o644 };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode);
    }
    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("could not create temporary PKI file {}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.flush()?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir_file) = std::fs::File::open(parent)
    {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::extensions::{GeneralName, ParsedExtension};

    fn install_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    #[test]
    fn two_tier_ca_persists_permissions_and_survives_intermediate_rotation() {
        install_provider();
        let dir = std::env::temp_dir().join(format!(
            "raddy-local-pki-test-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let pki1 = LocalPki::load_or_init_sync(dir.clone()).unwrap();
        let root_crt_path = dir.join("root.crt");
        let root_key_path = dir.join("root.key");
        let inter_crt_path = dir.join("intermediate.crt");
        let inter_key_path = dir.join("intermediate.key");
        assert!(root_crt_path.is_file());
        assert!(root_key_path.is_file());
        assert!(inter_crt_path.is_file());
        assert!(inter_key_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&root_crt_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
            assert_eq!(
                std::fs::metadata(&inter_crt_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
            assert_eq!(
                std::fs::metadata(&root_key_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&inter_key_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let original_root_pem = pki1.root_cert_pem();
        let original_inter_pem = pki1.intermediate_cert_pem();

        // Mint leaf covering DNS, wildcard, IPv4, and IPv6 SANs.
        let (leaf, _) = pki1
            .leaf_for_hosts(
                &[
                    "example.local".to_owned(),
                    "*.example.local".to_owned(),
                    "127.0.0.1".to_owned(),
                    "[::1]".to_owned(),
                ],
                &[],
            )
            .unwrap();
        assert_eq!(leaf.cert.len(), 2, "chain must include leaf + intermediate");
        let (_, parsed_leaf) = x509_parser::parse_x509_certificate(leaf.cert[0].as_ref()).unwrap();
        assert!(!parsed_leaf.is_ca(), "end-entity leaf must have CA:FALSE");

        let mut saw_dns = false;
        let mut saw_wild = false;
        let mut saw_v4 = false;
        let mut saw_v6 = false;
        let mut leaf_aki = None;
        for ext in parsed_leaf.extensions() {
            match ext.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san) => {
                    for gn in &san.general_names {
                        match gn {
                            GeneralName::DNSName(d) if *d == "example.local" => saw_dns = true,
                            GeneralName::DNSName(d) if *d == "*.example.local" => saw_wild = true,
                            GeneralName::IPAddress(b) if *b == [127, 0, 0, 1] => saw_v4 = true,
                            GeneralName::IPAddress(b) if b.len() == 16 && b[15] == 1 => {
                                saw_v6 = true
                            }
                            _ => {}
                        }
                    }
                }
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    leaf_aki = aki.key_identifier.as_ref().map(|id| id.0.to_vec());
                }
                _ => {}
            }
        }
        assert!(saw_dns && saw_wild && saw_v4 && saw_v6);
        let (_, parsed_inter) = x509_parser::parse_x509_certificate(leaf.cert[1].as_ref()).unwrap();
        let inter_ski =
            parsed_inter
                .extensions()
                .iter()
                .find_map(|ext| match ext.parsed_extension() {
                    ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0.to_vec()),
                    _ => None,
                });
        let inter_aki =
            parsed_inter
                .extensions()
                .iter()
                .find_map(|ext| match ext.parsed_extension() {
                    ParsedExtension::AuthorityKeyIdentifier(aki) => {
                        aki.key_identifier.as_ref().map(|id| id.0.to_vec())
                    }
                    _ => None,
                });
        assert!(
            leaf_aki.is_some() && leaf_aki == inter_ski,
            "leaf AKI must match intermediate SKI for RFC 5280 / X509_STRICT compliance"
        );
        assert!(
            inter_aki.is_some(),
            "intermediate CA must carry RFC 5280 AuthorityKeyIdentifier"
        );

        // Reloading from the same directory preserves both Root CA and Intermediate CA.
        let pki2 = LocalPki::load_or_init_sync(dir.clone()).unwrap();
        assert_eq!(pki2.root_cert_pem(), original_root_pem);
        assert_eq!(pki2.intermediate_cert_pem(), original_inter_pem);

        // Simulate missing/expired intermediate on disk: Root CA must be preserved while a fresh
        // Intermediate CA is signed by the original Root CA and verifies cleanly in rustls WebPki!
        std::fs::remove_file(&inter_crt_path).unwrap();
        let pki3 = LocalPki::load_or_init_sync(dir.clone()).unwrap();
        assert_eq!(pki3.root_cert_pem(), original_root_pem);
        assert_ne!(pki3.intermediate_cert_pem(), original_inter_pem);

        let (leaf3, _) = pki3
            .leaf_for_hosts(&["rotated.example.local".to_owned()], &[])
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        let orig_root_der = CertificateDer::from_pem_slice(original_root_pem.as_bytes()).unwrap();
        roots.add(orig_root_der).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        use rustls::client::danger::ServerCertVerifier as _;
        verifier
            .verify_server_cert(
                &leaf3.cert[0],
                &leaf3.cert[1..],
                &rustls::pki_types::ServerName::try_from("rotated.example.local").unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .expect("rotated intermediate + leaf must verify against original Root CA");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_demand_lru_bounds_capacity_and_rejects_invalid_sni() {
        install_provider();
        let pki = LocalPki::ephemeral().unwrap();
        assert!(pki.resolve_on_demand("").is_none());
        assert!(pki.resolve_on_demand("127.0.0.1").is_none());
        assert!(pki.resolve_on_demand("[::1]").is_none());
        assert!(pki.resolve_on_demand("*.wild.local").is_none());
        assert!(pki.resolve_on_demand("-bad.local").is_none());
        assert!(pki.resolve_on_demand(&"a".repeat(255)).is_none());

        let first = pki.resolve_on_demand("App.Internal.Local.").unwrap();
        let second = pki.resolve_on_demand("app.internal.local").unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "cached SNI must hit LRU cache"
        );

        let mut tiny_cache = OnDemandLru::new(4);
        let auth = read_lock(&pki.authority).clone();
        for i in 0..10u64 {
            let host = format!("h{i}.example.local");
            let leaf = mint_leaf_certified_key(&auth, std::slice::from_ref(&host), 3600).unwrap();
            tiny_cache.insert(host, leaf, i + 1);
            assert!(tiny_cache.len() <= 4);
        }
        assert_eq!(tiny_cache.len(), 4);
    }

    #[tokio::test]
    async fn internal_stream_resolver_specificity_static_catchall_no_on_demand_and_sniless() {
        install_provider();
        let pki = LocalPki::ephemeral().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "raddy-local-pki-m31-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let write_pair =
            |name: &str, sans: &[&str]| -> (crate::config::CertificateFilePair, Vec<u8>) {
                let generated = rcgen::generate_simple_self_signed(
                    sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                )
                .unwrap();
                let crt = dir.join(format!("{name}.crt"));
                let key = dir.join(format!("{name}.key"));
                std::fs::write(&crt, generated.cert.pem()).unwrap();
                std::fs::write(&key, generated.signing_key.serialize_pem()).unwrap();
                let der = generated.cert.der().as_ref().to_vec();
                (
                    crate::config::CertificateFilePair {
                        certificate_file: crt,
                        private_key_file: key,
                    },
                    der,
                )
            };

        // Case A: Static wildcard `*.example.test` + exact internal `app.example.test` + static catchall `default.other.test`.
        // 1) `app.example.test` must resolve to the exact internal cert (NOT shadowed by static `*.example.test`).
        // 2) `sub.example.test` must resolve to the static `*.example.test` wildcard cert.
        // 3) Arbitrary unmatched `random.unmatched.org` must NOT mint on-demand; it resolves to static catchall!
        // 4) SNI-less (`None`) resolves to static fallback (`default.other.test`).
        let (catchall_pair, catchall_der) = write_pair("catchall", &["default.other.test"]);
        let (wild_pair, wild_der) = write_pair("wild", &["*.example.test"]);
        let static_resolver = crate::acme::load_static_cert_resolver(
            &[catchall_pair.clone(), wild_pair.clone()],
            &["*.example.test".to_owned()],
        )
        .await
        .unwrap();

        let stream_case_a = crate::config::StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: crate::config::StreamMode::TlsTerminate,
            tls_internal: true,
            certificates: vec![catchall_pair.clone(), wild_pair.clone()],
            routes: vec![
                crate::config::StreamRouteConfig {
                    sni: Some("*.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9001".to_owned()],
                    tls_internal: false,
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9002".to_owned()],
                    tls_internal: true,
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: None,
                    upstreams: vec!["127.0.0.1:9003".to_owned()],
                    tls_internal: false,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let resolver = InternalStreamCertResolver::build_for_stream(
            pki.clone(),
            Some(static_resolver),
            &stream_case_a,
        )
        .unwrap();
        assert!(
            !resolver.on_demand,
            "static catch-all must not enable arbitrary on-demand internal minting"
        );

        let app_cert = resolver.resolve_sni(Some("app.example.test")).unwrap();
        assert_ne!(app_cert.cert[0].as_ref(), wild_der.as_slice());
        assert_ne!(app_cert.cert[0].as_ref(), catchall_der.as_slice());
        assert_eq!(
            app_cert.cert.len(),
            2,
            "exact internal route serves 2-tier PKI chain"
        );

        let sub_cert = resolver.resolve_sni(Some("sub.example.test")).unwrap();
        assert_eq!(sub_cert.cert[0].as_ref(), wild_der.as_slice());

        let unmatched_cert = resolver.resolve_sni(Some("evil.unmatched.test")).unwrap();
        assert_eq!(
            unmatched_cert.cert[0].as_ref(),
            catchall_der.as_slice(),
            "unmatched SNI with static catch-all must return static fallback instead of minting on-demand"
        );

        let sniless_cert = resolver.resolve_sni(None).unwrap();
        assert_eq!(sniless_cert.cert[0].as_ref(), catchall_der.as_slice());

        // Case B (M-31): Static wildcard PEM `*.example.test` used on an exact static route
        // `tls://api.example.test:9443 { tls wild.crt wild.key }` + `tls://sub.example.test:9443 { tls internal }`.
        // `api.example.test` MUST serve `wild.crt` (NOT shadowed by internal PKI), while `sub.example.test`
        // serves an internal PKI leaf!
        let wild_only_static = crate::acme::load_static_cert_resolver(
            std::slice::from_ref(&wild_pair),
            &["api.example.test".to_owned()],
        )
        .await
        .unwrap();
        let stream_wild_exact = crate::config::StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: crate::config::StreamMode::TlsTerminate,
            tls_internal: true,
            certificates: vec![wild_pair.clone()],
            routes: vec![
                crate::config::StreamRouteConfig {
                    sni: Some("api.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9001".to_owned()],
                    tls_internal: false,
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("sub.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9002".to_owned()],
                    tls_internal: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let wild_exact_resolver = InternalStreamCertResolver::build_for_stream(
            pki.clone(),
            Some(wild_only_static.clone()),
            &stream_wild_exact,
        )
        .unwrap();
        assert!(!wild_exact_resolver.on_demand);
        let api_resolved = wild_exact_resolver
            .resolve_sni(Some("api.example.test"))
            .unwrap();
        assert_eq!(
            api_resolved.cert[0].as_ref(),
            wild_der.as_slice(),
            "static route api.example.test covered by *.example.test must resolve to wild.crt"
        );
        let sub_internal = wild_exact_resolver
            .resolve_sni(Some("sub.example.test"))
            .unwrap();
        assert_ne!(sub_internal.cert[0].as_ref(), wild_der.as_slice());
        assert_eq!(sub_internal.cert.len(), 2);

        // Case C (M-31): `tls://api.example.test:9443 { tls wild.crt wild.key }` +
        // `tls://*:9443 { tls internal }` keeps `on_demand` active alongside `wild.crt`
        // (both via per-route `build_for_stream` and legacy unannotated `build`).
        let stream_wild_and_internal_catchall = crate::config::StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: crate::config::StreamMode::TlsTerminate,
            tls_internal: true,
            certificates: vec![wild_pair.clone()],
            routes: vec![
                crate::config::StreamRouteConfig {
                    sni: Some("api.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9001".to_owned()],
                    tls_internal: false,
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    upstreams: vec!["127.0.0.1:9002".to_owned()],
                    tls_internal: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(stream_wild_and_internal_catchall.effective_tls_on_demand());
        let catchall_internal_res = InternalStreamCertResolver::build_for_stream(
            pki.clone(),
            Some(wild_only_static.clone()),
            &stream_wild_and_internal_catchall,
        )
        .unwrap();
        assert!(catchall_internal_res.on_demand);
        assert_eq!(
            catchall_internal_res
                .resolve_sni(Some("api.example.test"))
                .unwrap()
                .cert[0]
                .as_ref(),
            wild_der.as_slice()
        );
        let dynamic_other = catchall_internal_res
            .resolve_sni(Some("dynamic.other.test"))
            .unwrap();
        assert_eq!(dynamic_other.cert.len(), 2);

        let legacy_build_res = InternalStreamCertResolver::build(
            pki.clone(),
            Some(wild_only_static),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[Some("api.example.test".to_owned()), Some("*".to_owned())],
            false,
        )
        .unwrap();
        assert!(
            legacy_build_res.on_demand,
            "legacy build must recognize wildcard cert matching concrete route SNI for internal catch-all on_demand"
        );
        assert_eq!(
            legacy_build_res
                .resolve_sni(Some("api.example.test"))
                .unwrap()
                .cert[0]
                .as_ref(),
            wild_der.as_slice(),
            "legacy build must not shadow static wildcard cert on api.example.test"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_renewals_serializes_concurrent_rotations_and_fires_registered_callbacks() {
        install_provider();
        let pki = LocalPki::ephemeral().unwrap();
        let _ = pki
            .leaf_for_hosts(&["svc.internal.test".to_owned()], &[])
            .unwrap();

        // Force intermediate_renew_at_unix into the past so refresh_renewals() rotates once.
        {
            let cur = read_lock(&pki.authority).clone();
            let forced = AuthorityState {
                root_cert_pem: cur.root_cert_pem.clone(),
                root_cert_der: cur.root_cert_der.clone(),
                root_key_pem: cur.root_key_pem.clone(),
                root_not_after_unix: cur.root_not_after_unix,
                intermediate_cert_pem: cur.intermediate_cert_pem.clone(),
                intermediate_cert_der: cur.intermediate_cert_der.clone(),
                intermediate_key_pem: cur.intermediate_key_pem.clone(),
                intermediate_not_after_unix: cur.intermediate_not_after_unix,
                intermediate_renew_at_unix: 0,
                generation: cur.generation,
            };
            *write_lock(&pki.authority) = Arc::new(forced);
        }

        let callback_fires = Arc::new(AtomicU64::new(0));
        let active_stop = CancellationToken::new();
        let cancelled_stop = CancellationToken::new();
        cancelled_stop.cancel();
        {
            let counter = Arc::clone(&callback_fires);
            pki.register_on_renew(active_stop.clone(), move || {
                counter.fetch_add(1, Ordering::AcqRel);
            });
            let counter_dead = Arc::clone(&callback_fires);
            pki.register_on_renew(cancelled_stop, move || {
                counter_dead.fetch_add(100, Ordering::AcqRel);
            });
        }

        // Run 4 concurrent refresh_renewals() threads: exactly ONE rotation occurs and callback runs ONCE.
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let pki_c = Arc::clone(&pki);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                pki_c.refresh_renewals().unwrap()
            }));
        }
        let rotated_count = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap().then_some(()))
            .count();
        assert_eq!(
            rotated_count, 1,
            "concurrent refresh_renewals must serialize to 1 rotation"
        );
        assert_eq!(callback_fires.load(Ordering::Acquire), 1);
        assert_eq!(read_lock(&pki.authority).generation, 2);
        active_stop.cancel();
    }
}
