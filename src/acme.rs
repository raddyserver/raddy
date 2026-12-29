use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{StreamExt, stream};
use hickory_resolver::{
    Resolver, TokioResolver,
    config::{CLOUDFLARE, NameServerConfig, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::ResolvesServerCert,
    sign::CertifiedKey,
};
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{
    cloudflare::{Cloudflare, DnsRecord},
    config::{
        CertificateFilePair, Config, DnsChallengeProvider, SiteConfig, StreamMode, TlsMinVersion,
    },
    hostup::HostupClient,
};

const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const RENEW_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const MIN_RENEW_INTERVAL: Duration = Duration::from_secs(60);
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(120);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(3600);
const ACME_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const ACME_POLL_TIMEOUT: Duration = Duration::from_secs(150);
const ACME_LOCK_TIMEOUT: Duration = Duration::from_secs(300);
const DNS_CLEANUP_GRACE: Duration = Duration::from_secs(10);
const DNS_RETRY_CLEANUP_GRACE: Duration = Duration::from_secs(30);
const DNS_INITIAL_PROPAGATION_DELAY: Duration = Duration::from_secs(2);
const DNS_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(120);
const DNS_AUTH_NS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_AUTH_NS_IPS: usize = 6;
const DNS_CHALLENGE_TTL: u32 = 60;
const CONCURRENT_ISSUANCES: usize = 4;
const CONCURRENT_CLEANUPS: usize = 8;

pub(crate) const HTTP01_PREFIX: &str = "/.well-known/acme-challenge/";

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Default)]
pub(crate) struct HttpChallenges(RwLock<HashMap<String, (String, String)>>);

impl HttpChallenges {
    pub(crate) fn get(&self, host: &str, token: &str) -> Option<String> {
        let entries = read_lock(&self.0);
        let (name, value) = entries.get(token)?;
        let host = normalize_host_cow(host);
        (name == host.as_ref()).then(|| value.clone())
    }

    fn present(&self, host: &str, token: &str, value: &str) -> Result<HttpChallengeGuard<'_>> {
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!("invalid ACME HTTP-01 token");
        }
        let mut entries = write_lock(&self.0);
        if entries.contains_key(token) {
            bail!("duplicate active ACME HTTP-01 token");
        }
        entries.insert(token.to_owned(), (normalize_host(host), value.to_owned()));
        Ok(HttpChallengeGuard(self, token.to_owned()))
    }
}

struct HttpChallengeGuard<'a>(&'a HttpChallenges, String);
impl Drop for HttpChallengeGuard<'_> {
    fn drop(&mut self) {
        write_lock(&self.0.0).remove(&self.1);
    }
}

struct DnsResolvers {
    cloudflare: TokioResolver,
    system: Option<TokioResolver>,
}

impl DnsResolvers {
    fn new() -> Result<Self> {
        let mut options = ResolverOpts::default();
        options.cache_size = 0;
        options.timeout = DNS_QUERY_TIMEOUT;
        options.attempts = 1;
        options.ndots = 0;
        let has_custom = std::env::var("RADDY_ACME_DNS_RESOLVER")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let primary_cfg = if let Some(raw) = &has_custom {
            let trimmed = raw.trim();
            let addr: std::net::SocketAddr = trimmed
                .parse()
                .or_else(|_| {
                    trimmed
                        .parse::<std::net::IpAddr>()
                        .map(|ip| std::net::SocketAddr::new(ip, 53))
                })
                .with_context(|| format!("invalid RADDY_ACME_DNS_RESOLVER {raw:?}"))?;
            let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
            for conn in &mut ns.connections {
                conn.port = addr.port();
            }
            ResolverConfig::from_parts(None, Vec::new(), vec![ns])
        } else {
            ResolverConfig::udp_and_tcp(&CLOUDFLARE)
        };
        let cloudflare =
            Resolver::builder_with_config(primary_cfg, TokioRuntimeProvider::default())
                .with_options(options.clone())
                .build()?;
        let system = if has_custom.is_some() {
            None
        } else {
            Resolver::builder_tokio()
                .ok()
                .and_then(|builder| builder.with_options(options).build().ok())
        };
        Ok(Self { cloudflare, system })
    }

    async fn authoritative_resolver_for_zone(&self, zone: &str) -> Option<TokioResolver> {
        let lookup = async {
            let zone_fqdn = ensure_fqdn(zone);
            let ns = match self.cloudflare.ns_lookup(zone_fqdn.as_ref()).await {
                Ok(ns) => Some(ns),
                Err(_) => match &self.system {
                    Some(system) => system.ns_lookup(zone_fqdn.as_ref()).await.ok(),
                    None => None,
                },
            }?;
            let mut ips = Vec::new();
            for record in ns.answers().iter().take(4) {
                if ips.len() >= MAX_AUTH_NS_IPS {
                    break;
                }
                let hickory_resolver::proto::rr::RData::NS(ns_name) = &record.data else {
                    continue;
                };
                let target_raw = ns_name.0.to_utf8();
                let target = ensure_fqdn(&target_raw);
                let resolved = match self.cloudflare.lookup_ip(target.as_ref()).await {
                    Ok(ip) => Some(ip),
                    Err(_) => match &self.system {
                        Some(system) => system.lookup_ip(target.as_ref()).await.ok(),
                        None => None,
                    },
                };
                if let Some(ip_lookup) = resolved {
                    for ip in ip_lookup.iter() {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                            if ips.len() >= MAX_AUTH_NS_IPS {
                                break;
                            }
                        }
                    }
                }
            }
            if ips.is_empty() {
                return None;
            }
            let servers: Vec<NameServerConfig> = ips
                .into_iter()
                .flat_map(|ip| [NameServerConfig::udp(ip), NameServerConfig::tcp(ip)])
                .collect();
            let mut options = ResolverOpts::default();
            options.cache_size = 0;
            options.timeout = DNS_QUERY_TIMEOUT;
            options.attempts = 1;
            options.ndots = 0;
            Resolver::builder_with_config(
                ResolverConfig::from_parts(None, Vec::new(), servers),
                TokioRuntimeProvider::default(),
            )
            .with_options(options)
            .build()
            .ok()
        };
        tokio::time::timeout(DNS_AUTH_NS_LOOKUP_TIMEOUT, lookup)
            .await
            .ok()
            .flatten()
    }
}

#[derive(Clone)]
enum Dns01Client {
    Cloudflare(Arc<Cloudflare>),
    Hostup(Arc<HostupClient>),
}

impl Dns01Client {
    fn provider(&self) -> DnsChallengeProvider {
        match self {
            Self::Cloudflare(_) => DnsChallengeProvider::Cloudflare,
            Self::Hostup(_) => DnsChallengeProvider::Hostup,
        }
    }

    async fn find_zone_name(&self, domain: &str) -> Result<String> {
        match self {
            Self::Cloudflare(cf) => Ok(cf.find_zone_for_name(domain).await?.name),
            Self::Hostup(hu) => Ok(hu.find_zone_for_name(domain).await?.name),
        }
    }

    async fn ensure_txt_record(
        &self,
        zone: &str,
        challenge_name: &str,
        value: &str,
        ttl: u32,
    ) -> Result<()> {
        match self {
            Self::Cloudflare(cf) => {
                let record = DnsRecord {
                    ttl,
                    ..DnsRecord::txt(challenge_name.to_owned(), value.to_owned())
                };
                cf.append_records(zone, vec![record]).await?;
                Ok(())
            }
            Self::Hostup(hu) => {
                hu.ensure_txt_record(challenge_name, value, ttl).await?;
                Ok(())
            }
        }
    }

    async fn delete_txt_record(&self, zone: &str, record: &DnsRecord) -> Result<()> {
        match self {
            Self::Cloudflare(cf) => {
                cf.delete_records(zone, vec![record.clone()]).await?;
                Ok(())
            }
            Self::Hostup(hu) => {
                hu.delete_txt_record(&record.name, &record.content).await?;
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug)]
struct SiteCertificates {
    fallback: Arc<CertifiedKey>,
    by_host: HashMap<String, Arc<CertifiedKey>>,
    by_exact_san: HashMap<String, Arc<CertifiedKey>>,
    by_wildcard_san: HashMap<String, Arc<CertifiedKey>>,
    certs: Vec<Arc<CertifiedKey>>,
}

impl SiteCertificates {
    fn single(hosts: &[String], cert: Arc<CertifiedKey>) -> Self {
        let by_host = hosts
            .iter()
            .map(|host| (normalize_host(host), cert.clone()))
            .collect();
        Self {
            fallback: cert.clone(),
            by_host,
            by_exact_san: HashMap::new(),
            by_wildcard_san: HashMap::new(),
            certs: vec![cert],
        }
    }

    fn resolve(
        &self,
        sni: Option<&str>,
        matched_pattern: Option<&str>,
    ) -> Option<Arc<CertifiedKey>> {
        match sni {
            Some(sni) => self
                .by_exact_san
                .get(sni)
                .or_else(|| {
                    let (label, suffix) = sni.split_once('.')?;
                    if label.is_empty() {
                        return None;
                    }
                    self.by_wildcard_san.get(suffix)
                })
                .or_else(|| matched_pattern.and_then(|p| self.by_host.get(p)))
                .or(Some(&self.fallback))
                .cloned(),
            None => Some(self.fallback.clone()),
        }
    }

    fn selected_cert_for_host(&self, normalized_host: &str) -> Option<Arc<CertifiedKey>> {
        if normalized_host == "*" {
            return Some(self.fallback.clone());
        }
        if let Some(suffix) = normalized_host.strip_prefix("*.") {
            if !suffix.is_empty()
                && let Some(cert) = self.by_wildcard_san.get(suffix)
            {
                return Some(cert.clone());
            }
            return self
                .by_host
                .get(normalized_host)
                .cloned()
                .or_else(|| Some(self.fallback.clone()));
        }
        if let Ok(ip) = normalized_host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            && let Some(cert) = self.by_exact_san.get(&ip.to_string())
        {
            return Some(cert.clone());
        }
        self.resolve(Some(normalized_host), Some(normalized_host))
    }

    fn cert_expiry_entries(&self) -> Vec<(String, i64)> {
        let mut expiries: BTreeMap<String, i64> = BTreeMap::new();
        let cert_validities: Vec<(&Arc<CertifiedKey>, i64)> = self
            .certs
            .iter()
            .filter_map(|cert| {
                inspect_certificate_validity(cert)
                    .ok()
                    .map(|v| (cert, v.not_after_unix))
            })
            .collect();
        if cert_validities.is_empty() {
            return Vec::new();
        }
        for (host, cert) in &self.by_host {
            if let Some(&(_, not_after)) =
                cert_validities.iter().find(|&&(c, _)| Arc::ptr_eq(c, cert))
            {
                expiries
                    .entry(host.clone())
                    .and_modify(|existing| *existing = (*existing).min(not_after))
                    .or_insert(not_after);
            }
        }
        for (san, cert) in &self.by_exact_san {
            if let Some(&(_, not_after)) =
                cert_validities.iter().find(|&&(c, _)| Arc::ptr_eq(c, cert))
            {
                expiries
                    .entry(san.clone())
                    .and_modify(|existing| *existing = (*existing).min(not_after))
                    .or_insert(not_after);
            }
        }
        for (suffix, cert) in &self.by_wildcard_san {
            if let Some(&(_, not_after)) =
                cert_validities.iter().find(|&&(c, _)| Arc::ptr_eq(c, cert))
            {
                let pattern = format!("*.{suffix}");
                expiries
                    .entry(pattern)
                    .and_modify(|existing| *existing = (*existing).min(not_after))
                    .or_insert(not_after);
            }
        }
        if expiries.is_empty()
            && let Some(earliest) = cert_validities.iter().map(|&(_, t)| t).min()
        {
            expiries.insert("*".to_owned(), earliest);
        }
        expiries.into_iter().collect()
    }
}

type DnsChallengeKey = (u8, String, String, String);

#[derive(Default)]
struct DnsChallengeSlot {
    count: std::sync::atomic::AtomicUsize,
    op_lock: tokio::sync::Mutex<()>,
}

pub struct CertificateStore {
    certificates: Vec<RwLock<Option<SiteCertificates>>>,
    stream_certificates: HashMap<String, RwLock<Option<Arc<CertifiedKey>>>>,
    extra_cert_expiries: RwLock<Vec<(String, i64)>>,
    data_dir: PathBuf,
    config: Arc<Config>,
    local_pki: OnceCell<Arc<crate::local_pki::LocalPki>>,
    cloudflare: OnceCell<Option<Arc<Cloudflare>>>,
    hostup: OnceCell<Option<Arc<HostupClient>>>,
    injected_cloudflare: bool,
    injected_hostup: bool,
    account: OnceCell<Account>,
    http_challenges: Arc<HttpChallenges>,
    active_dns_challenges: std::sync::Mutex<HashMap<DnsChallengeKey, Arc<DnsChallengeSlot>>>,
    resolvers: OnceCell<DnsResolvers>,
}

impl CertificateStore {
    pub fn new(config: Arc<Config>, cloudflare: Option<Arc<Cloudflare>>) -> Arc<Self> {
        Self::with_challenges(config, cloudflare, Arc::default())
    }

    pub(crate) fn with_challenges(
        config: Arc<Config>,
        cloudflare: Option<Arc<Cloudflare>>,
        http_challenges: Arc<HttpChallenges>,
    ) -> Arc<Self> {
        Self::with_providers_and_pki(config, cloudflare, None, http_challenges, None)
    }

    pub(crate) fn with_challenges_and_pki(
        config: Arc<Config>,
        cloudflare: Option<Arc<Cloudflare>>,
        http_challenges: Arc<HttpChallenges>,
        local_pki: Option<Arc<crate::local_pki::LocalPki>>,
    ) -> Arc<Self> {
        Self::with_providers_and_pki(config, cloudflare, None, http_challenges, local_pki)
    }

    pub(crate) fn with_providers_and_pki(
        config: Arc<Config>,
        cloudflare: Option<Arc<Cloudflare>>,
        hostup: Option<Arc<HostupClient>>,
        http_challenges: Arc<HttpChallenges>,
        local_pki: Option<Arc<crate::local_pki::LocalPki>>,
    ) -> Arc<Self> {
        let certificates = (0..config.sites.len()).map(|_| RwLock::new(None)).collect();
        let mut stream_certificates = HashMap::new();
        for stream in config
            .streams
            .iter()
            .filter(|s| s.mode == StreamMode::TlsTerminate)
        {
            for route in &stream.routes {
                if !stream.route_uses_acme(route) {
                    continue;
                }
                if let Some(sni) = route.sni.as_deref() {
                    let normalized = normalize_host(sni);
                    if !normalized.is_empty() && normalized != "*" {
                        stream_certificates
                            .entry(normalized)
                            .or_insert_with(|| RwLock::new(None));
                    }
                }
            }
        }
        let injected_cloudflare = cloudflare.is_some();
        let injected_hostup = hostup.is_some();
        let local_pki_cell = match local_pki {
            Some(pki) => OnceCell::new_with(Some(pki)),
            None => OnceCell::new(),
        };
        let cloudflare_cell = match cloudflare {
            Some(client) => OnceCell::new_with(Some(Some(client))),
            None => OnceCell::new(),
        };
        let hostup_cell = match hostup {
            Some(client) => OnceCell::new_with(Some(Some(client))),
            None => OnceCell::new(),
        };
        let data_dir = crate::local_pki::resolve_effective_data_dir(&config);
        Arc::new(Self {
            http_challenges,
            certificates,
            stream_certificates,
            extra_cert_expiries: RwLock::new(Vec::new()),
            data_dir,
            config,
            local_pki: local_pki_cell,
            cloudflare: cloudflare_cell,
            hostup: hostup_cell,
            injected_cloudflare,
            injected_hostup,
            account: OnceCell::new(),
            active_dns_challenges: std::sync::Mutex::new(HashMap::new()),
            resolvers: OnceCell::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn effective_data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub(crate) fn local_pki(&self) -> Option<Arc<crate::local_pki::LocalPki>> {
        self.local_pki.get().cloned()
    }

    async fn ensure_local_pki(&self) -> Result<Arc<crate::local_pki::LocalPki>> {
        self.local_pki
            .get_or_try_init(|| crate::local_pki::LocalPki::load_or_init(&self.config))
            .await
            .cloned()
    }

    pub(crate) fn refresh_internal_sites_from_pki(&self) -> Result<()> {
        let Some(pki) = self.local_pki.get() else {
            return Ok(());
        };
        for (index, site) in self.config.sites.iter().enumerate() {
            if !site.tls || !site.tls_internal {
                continue;
            }
            let mut extra_ips = Vec::new();
            if site.unix_listen.is_none() {
                let addr = site.listen.unwrap_or(self.config.https_addr);
                if !addr.ip().is_unspecified() && site.hosts.iter().any(|h| h == "*") {
                    extra_ips.push(addr.ip());
                }
            }
            let (cert, _) = pki.leaf_for_hosts(&site.hosts, &extra_ips)?;
            if let Some(slot) = self.certificates.get(index) {
                *write_lock(slot) = Some(SiteCertificates::single(&site.hosts, cert));
            }
        }
        self.publish_cert_expiries();
        Ok(())
    }

    fn site_dns_provider(&self, site: &SiteConfig) -> Option<DnsChallengeProvider> {
        if !site.uses_acme() {
            return None;
        }
        if let Some(provider) = self.config.effective_dns_provider(site) {
            return Some(provider);
        }
        if self.injected_cloudflare {
            return Some(DnsChallengeProvider::Cloudflare);
        }
        if self.injected_hostup {
            return Some(DnsChallengeProvider::Hostup);
        }
        None
    }

    fn stream_route_dns_provider(
        &self,
        stream: &crate::config::StreamConfig,
        route: &crate::config::StreamRouteConfig,
    ) -> Option<DnsChallengeProvider> {
        if !stream.route_uses_acme(route) {
            return None;
        }
        if let Some(provider) = self.config.effective_stream_dns_provider(stream, route) {
            return Some(provider);
        }
        if self.injected_cloudflare {
            return Some(DnsChallengeProvider::Cloudflare);
        }
        if self.injected_hostup {
            return Some(DnsChallengeProvider::Hostup);
        }
        None
    }

    pub(crate) fn resolve_stream_cert(&self, normalized_sni: &str) -> Option<Arc<CertifiedKey>> {
        self.stream_certificates
            .get(normalized_sni)
            .and_then(|slot| read_lock(slot).clone())
    }

    async fn cloudflare_client(&self) -> Result<Option<Arc<Cloudflare>>> {
        self.cloudflare
            .get_or_try_init(|| async {
                if self.config.cloudflare.api_token.is_empty() {
                    return Ok(None);
                }
                let cfg = self.config.cloudflare_config()?;
                Ok(Some(Arc::new(Cloudflare::new(cfg)?)))
            })
            .await
            .cloned()
    }

    async fn hostup_client(&self) -> Result<Option<Arc<HostupClient>>> {
        self.hostup
            .get_or_try_init(|| async {
                if self.config.hostup.resolve_api_token().is_none() {
                    return Ok(None);
                }
                let cfg = self.config.hostup_config()?;
                Ok(Some(Arc::new(HostupClient::new(cfg)?)))
            })
            .await
            .cloned()
    }

    async fn dns_client_if_available(
        &self,
        provider: DnsChallengeProvider,
    ) -> Result<Option<Dns01Client>> {
        match provider {
            DnsChallengeProvider::Cloudflare => {
                Ok(self.cloudflare_client().await?.map(Dns01Client::Cloudflare))
            }
            DnsChallengeProvider::Hostup => {
                Ok(self.hostup_client().await?.map(Dns01Client::Hostup))
            }
        }
    }

    async fn dns_client_for(&self, provider: DnsChallengeProvider) -> Result<Dns01Client> {
        if let Some(client) = self.dns_client_if_available(provider).await? {
            return Ok(client);
        }
        match provider {
            DnsChallengeProvider::Cloudflare => {
                let cfg = self.config.cloudflare_config()?;
                Ok(Dns01Client::Cloudflare(Arc::new(Cloudflare::new(cfg)?)))
            }
            DnsChallengeProvider::Hostup => {
                let cfg = self.config.hostup_config()?;
                Ok(Dns01Client::Hostup(Arc::new(HostupClient::new(cfg)?)))
            }
        }
    }

    pub(crate) fn resolver_for(
        self: &Arc<Self>,
        address: std::net::SocketAddr,
    ) -> Arc<dyn ResolvesServerCert> {
        Arc::new(self.listener_certificates(address))
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn resolver_for_unix(
        self: &Arc<Self>,
        canonical_path: &Path,
    ) -> Arc<dyn ResolvesServerCert> {
        Arc::new(self.build_listener_certificates(
            |site| {
                site.tls
                    && site.unix_listen.as_deref().is_some_and(|p| {
                        crate::config::canonicalize_unix_socket_path(p) == canonical_path
                    })
            },
            None,
        ))
    }

    fn listener_certificates(
        self: &Arc<Self>,
        address: std::net::SocketAddr,
    ) -> ListenerCertificates {
        let extra_ip = (!address.ip().is_unspecified()).then_some(address.ip());
        self.build_listener_certificates(
            |site| {
                site.tls
                    && site.unix_listen.is_none()
                    && site.listen.unwrap_or(self.config.https_addr) == address
            },
            extra_ip,
        )
    }

    fn build_listener_certificates<F>(
        self: &Arc<Self>,
        mut include_site: F,
        extra_ip: Option<std::net::IpAddr>,
    ) -> ListenerCertificates
    where
        F: FnMut(&SiteConfig) -> bool,
    {
        let mut exact = HashMap::new();
        let mut wildcard = HashMap::new();
        let mut catchall = None;
        let mut ip_fallback = None;
        let mut has_non_internal_ip_or_catchall = false;
        let mut internal_ip_hosts = Vec::new();
        let mut has_internal_catchall = false;
        let mut site_count = 0usize;
        let mut sole_site = None;
        for (index, site) in self
            .config
            .sites
            .iter()
            .enumerate()
            .filter(|(_, site)| include_site(site))
        {
            site_count += 1;
            sole_site = Some(index);
            let on_demand = site.effective_tls_on_demand();
            for host in &site.hosts {
                let normalized = normalize_host(host);
                if normalized == "*" {
                    catchall.get_or_insert((index, on_demand));
                    if site.tls_internal {
                        has_internal_catchall = true;
                    } else {
                        has_non_internal_ip_or_catchall = true;
                    }
                } else if let Some(suffix) = normalized.strip_prefix("*.") {
                    wildcard
                        .entry(suffix.to_owned())
                        .or_insert_with(|| (index, normalized, on_demand));
                } else {
                    if let Ok(ip) = normalized
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                    {
                        if ip_fallback.is_none() {
                            ip_fallback = Some(index);
                        }
                        if site.tls_internal {
                            internal_ip_hosts.push(ip.to_string());
                        } else {
                            has_non_internal_ip_or_catchall = true;
                        }
                    }
                    exact.entry(normalized).or_insert((index, on_demand));
                }
            }
        }
        let fallback = catchall
            .map(|(idx, _)| idx)
            .or(ip_fallback)
            .or_else(|| (site_count == 1).then_some(sole_site).flatten());
        let internal_ip_fallback_key = if !has_non_internal_ip_or_catchall
            && (has_internal_catchall || !internal_ip_hosts.is_empty())
        {
            let mut extra_ips = Vec::new();
            if let Some(ip) = extra_ip {
                extra_ips.push(ip);
            }
            if let Some(pki) = self.local_pki() {
                let _ = pki.fallback_leaf(&internal_ip_hosts, &extra_ips);
            }
            Some((internal_ip_hosts, extra_ips))
        } else {
            None
        };
        ListenerCertificates {
            local_pki: self.local_pki(),
            store: self.clone(),
            exact,
            wildcard,
            catchall,
            fallback,
            internal_ip_fallback_key,
        }
    }

    pub async fn provision(&self, stop: Option<&CancellationToken>) -> Result<()> {
        self.retry_cleanup(stop).await;
        if stop.is_some_and(CancellationToken::is_cancelled) {
            bail!("ACME provisioning cancelled");
        }
        self.refresh(false, stop).await.map(|_| ())
    }

    pub(crate) fn needs_http01(&self) -> bool {
        self.config
            .sites
            .iter()
            .any(|site| site.uses_acme() && self.site_dns_provider(site).is_none())
            || self
                .config
                .streams
                .iter()
                .filter(|s| s.mode == StreamMode::TlsTerminate)
                .any(|stream| {
                    stream.routes.iter().any(|route| {
                        stream.route_uses_acme(route)
                            && self.stream_route_dns_provider(stream, route).is_none()
                    })
                })
    }

    pub(crate) fn has_pending_http01(&self) -> bool {
        if !self.needs_http01() {
            return false;
        }
        for (index, site) in self.config.sites.iter().enumerate() {
            if !site.uses_acme() || self.site_dns_provider(site).is_some() {
                continue;
            }
            let Some(site_certs) = self
                .certificates
                .get(index)
                .and_then(|slot| read_lock(slot).clone())
            else {
                return true;
            };
            let Ok(validity) = inspect_certificate_validity(&site_certs.fallback) else {
                return true;
            };
            if validity.needs_renewal() {
                return true;
            }
        }
        for stream in self
            .config
            .streams
            .iter()
            .filter(|s| s.mode == StreamMode::TlsTerminate)
        {
            for route in &stream.routes {
                if !stream.route_uses_acme(route)
                    || self.stream_route_dns_provider(stream, route).is_some()
                {
                    continue;
                }
                let Some(sni) = route.sni.as_deref().map(normalize_host) else {
                    continue;
                };
                let Some(cert) = self.resolve_stream_cert(&sni) else {
                    return true;
                };
                let Ok(validity) = inspect_certificate_validity(&cert) else {
                    return true;
                };
                if validity.needs_renewal() {
                    return true;
                }
            }
        }
        false
    }

    async fn refresh(&self, renewal: bool, stop: Option<&CancellationToken>) -> Result<bool> {
        fn provider_tag(provider: Option<DnsChallengeProvider>) -> u8 {
            match provider {
                None => 0,
                Some(DnsChallengeProvider::Cloudflare) => 1,
                Some(DnsChallengeProvider::Hostup) => 2,
            }
        }
        fn provider_from_tag(tag: u8) -> Option<DnsChallengeProvider> {
            match tag {
                1 => Some(DnsChallengeProvider::Cloudflare),
                2 => Some(DnsChallengeProvider::Hostup),
                _ => None,
            }
        }
        if self
            .config
            .sites
            .iter()
            .any(|site| site.tls && site.tls_internal)
        {
            let pki = self.ensure_local_pki().await?;
            if renewal {
                let pki_clone = pki.clone();
                tokio::task::spawn_blocking(move || pki_clone.refresh_renewals()).await??;
            }
            for (index, site) in self.config.sites.iter().enumerate() {
                if !site.tls || !site.tls_internal {
                    continue;
                }
                let mut extra_ips = Vec::new();
                if site.unix_listen.is_none() {
                    let addr = site.listen.unwrap_or(self.config.https_addr);
                    if !addr.ip().is_unspecified() && site.hosts.iter().any(|h| h == "*") {
                        extra_ips.push(addr.ip());
                    }
                }
                let (cert, _) = pki.leaf_for_hosts(&site.hosts, &extra_ips)?;
                if let Some(slot) = self.certificates.get(index) {
                    *write_lock(slot) = Some(SiteCertificates::single(&site.hosts, cert));
                }
            }
        }

        type CertGroupKey = (Vec<String>, Vec<(PathBuf, PathBuf)>, u8);
        type CertGroupMembers = (Vec<usize>, Vec<String>, Vec<Vec<String>>);
        let mut groups: BTreeMap<CertGroupKey, CertGroupMembers> = BTreeMap::new();
        for (index, site) in self.config.sites.iter().enumerate().filter(|(_, s)| {
            s.tls && !s.tls_internal && (!renewal || !s.has_configured_certificates())
        }) {
            let pairs = site
                .configured_certificates()
                .into_iter()
                .map(|(cert, key)| (cert.to_path_buf(), key.to_path_buf()))
                .collect();
            let entry = groups
                .entry((
                    canonical_hosts(&site.hosts),
                    pairs,
                    provider_tag(self.site_dns_provider(site)),
                ))
                .or_default();
            entry.0.push(index);
            if !entry.2.contains(&site.hosts) {
                entry.2.push(site.hosts.clone());
            }
        }
        for stream in self
            .config
            .streams
            .iter()
            .filter(|s| s.mode == StreamMode::TlsTerminate)
        {
            for route in &stream.routes {
                if !stream.route_uses_acme(route) {
                    continue;
                }
                let Some(raw_sni) = route.sni.as_deref() else {
                    continue;
                };
                let normalized = normalize_host(raw_sni);
                if normalized.is_empty() || normalized == "*" {
                    continue;
                }
                let raw_list = vec![raw_sni.to_owned()];
                let entry = groups
                    .entry((
                        canonical_hosts(&raw_list),
                        Vec::new(),
                        provider_tag(self.stream_route_dns_provider(stream, route)),
                    ))
                    .or_default();
                if !entry.1.contains(&normalized) {
                    entry.1.push(normalized);
                }
                if !entry.2.contains(&raw_list) {
                    entry.2.push(raw_list);
                }
            }
        }

        let concurrency = if groups.keys().any(|(_, _, tag)| *tag != 0) {
            CONCURRENT_ISSUANCES
        } else {
            1
        };

        let sibling_stop = stop.map_or_else(CancellationToken::new, CancellationToken::child_token);
        let group_stop = &sibling_stop;
        let mut complete = true;
        let mut first_error: Option<anyhow::Error> = None;
        let mut results = stream::iter(groups.into_iter().map(
            |((hosts, pairs, dns_tag), (sites, stream_snis, raw_host_lists))| async move {
                let dns_provider = provider_from_tag(dns_tag);
                if group_stop.is_cancelled() {
                    return Ok::<_, anyhow::Error>((false, None));
                }
                if !pairs.is_empty() {
                    let pair_refs: Vec<(&Path, &Path)> = pairs
                        .iter()
                        .map(|(c, k)| (c.as_path(), k.as_path()))
                        .collect();
                    let mut cache = HashMap::new();
                    let site_certs = load_site_pem_pairs(&pair_refs, &hosts, &mut cache)
                        .await
                        .with_context(|| {
                            format!("could not provision certificate for {hosts:?}")
                        })?;
                    return Ok((true, Some((sites, stream_snis, site_certs))));
                }
                let result = if !renewal && dns_provider.is_none() {
                    // Load existing keys before publishing this listener generation; new HTTP-01 orders need a live HTTP endpoint.
                    let Some((cached, _)) = self
                        .load_existing_with_legacy(&hosts, &raw_host_lists)
                        .await
                    else {
                        return Ok((true, None));
                    };
                    Ok(cached)
                } else {
                    self.load_or_issue_with_legacy(
                        &hosts,
                        &raw_host_lists,
                        dns_provider,
                        Some(group_stop),
                    )
                    .await
                };
                let certificate = match result {
                    Ok(certificate) => certificate,
                    Err(error) if renewal => {
                        if !group_stop.is_cancelled() {
                            warn!(
                                ?hosts,
                                error = %format_args!("{error:#}"),
                                "automatic certificate issuance or renewal failed"
                            );
                        }
                        return Ok((false, None));
                    }
                    Err(error) => {
                        if let Some((old, _)) = self
                            .load_existing_with_legacy(&hosts, &raw_host_lists)
                            .await
                        {
                            warn!(
                                ?hosts,
                                %error,
                                "certificate renewal failed; using the existing certificate"
                            );
                            old
                        } else {
                            return Err(error).with_context(|| {
                                format!("could not provision certificate for {hosts:?}")
                            });
                        }
                    }
                };
                Ok((
                    true,
                    Some((
                        sites,
                        stream_snis,
                        SiteCertificates::single(&hosts, certificate),
                    )),
                ))
            },
        ))
        .buffer_unordered(concurrency);

        // Drain all in-flight futures on error after cancelling siblings so DNS-01 cleanup runs.
        while let Some(item) = results.next().await {
            match item {
                Ok((group_ok, loaded)) => {
                    if !group_ok {
                        complete = false;
                    }
                    if let Some((sites, stream_snis, site_certs)) = loaded {
                        let stream_cert = site_certs.fallback.clone();
                        for index in sites {
                            if let Some(slot) = self.certificates.get(index) {
                                *write_lock(slot) = Some(site_certs.clone());
                            }
                        }
                        for sni in stream_snis {
                            if let Some(slot) = self.stream_certificates.get(&sni) {
                                *write_lock(slot) = Some(stream_cert.clone());
                            }
                        }
                    }
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                        sibling_stop.cancel();
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        if renewal && !stop.is_some_and(CancellationToken::is_cancelled) {
            self.publish_cert_expiries();
        }
        Ok(complete)
    }

    fn cert_expiry_snapshot(&self) -> Vec<(String, i64)> {
        let mut expiries: BTreeMap<String, i64> = BTreeMap::new();
        for (index, site) in self.config.sites.iter().enumerate() {
            if !site.tls {
                continue;
            }
            let Some(site_certs) = self
                .certificates
                .get(index)
                .and_then(|slot| read_lock(slot).clone())
            else {
                continue;
            };
            let cert_validities: Vec<(&Arc<CertifiedKey>, i64)> = site_certs
                .certs
                .iter()
                .filter_map(|cert| {
                    inspect_certificate_validity(cert)
                        .ok()
                        .map(|v| (cert, v.not_after_unix))
                })
                .collect();
            if cert_validities.is_empty() {
                continue;
            }
            for host in &site.hosts {
                let normalized = normalize_host(host);
                if let Some(selected) = site_certs.selected_cert_for_host(&normalized)
                    && let Some(&(_, not_after)) = cert_validities
                        .iter()
                        .find(|&&(c, _)| Arc::ptr_eq(c, &selected))
                {
                    expiries
                        .entry(normalized)
                        .and_modify(|existing| *existing = (*existing).min(not_after))
                        .or_insert(not_after);
                }
            }
            for (san, cert) in &site_certs.by_exact_san {
                if let Some(&(_, not_after)) =
                    cert_validities.iter().find(|&&(c, _)| Arc::ptr_eq(c, cert))
                {
                    expiries
                        .entry(san.clone())
                        .and_modify(|existing| *existing = (*existing).min(not_after))
                        .or_insert(not_after);
                }
            }
            for (suffix, cert) in &site_certs.by_wildcard_san {
                if let Some(&(_, not_after)) =
                    cert_validities.iter().find(|&&(c, _)| Arc::ptr_eq(c, cert))
                {
                    let pattern = format!("*.{suffix}");
                    expiries
                        .entry(pattern)
                        .and_modify(|existing| *existing = (*existing).min(not_after))
                        .or_insert(not_after);
                }
            }
        }
        for (sni, slot) in &self.stream_certificates {
            let Some(cert) = read_lock(slot).clone() else {
                continue;
            };
            if let Ok(validity) = inspect_certificate_validity(&cert) {
                expiries
                    .entry(sni.clone())
                    .and_modify(|existing| *existing = (*existing).min(validity.not_after_unix))
                    .or_insert(validity.not_after_unix);
            }
        }
        for (host, not_after) in read_lock(&self.extra_cert_expiries).iter() {
            expiries
                .entry(host.clone())
                .and_modify(|existing| *existing = (*existing).min(*not_after))
                .or_insert(*not_after);
        }
        expiries.into_iter().collect()
    }

    pub fn set_extra_cert_expiries(&self, entries: Vec<(String, i64)>) {
        *write_lock(&self.extra_cert_expiries) = entries;
    }

    pub(crate) fn publish_cert_expiries(&self) {
        crate::metrics::global().set_cert_expiries(self.cert_expiry_snapshot());
    }

    fn any_automatic_cert_needs_renewal(&self) -> bool {
        for (index, site) in self.config.sites.iter().enumerate() {
            if !site.uses_acme() {
                continue;
            }
            let Some(site_certs) = self
                .certificates
                .get(index)
                .and_then(|slot| read_lock(slot).clone())
            else {
                return true;
            };
            if inspect_certificate_validity(&site_certs.fallback)
                .map_or(true, |v| v.needs_renewal())
            {
                return true;
            }
        }
        for slot in self.stream_certificates.values() {
            let Some(cert) = read_lock(slot).clone() else {
                return true;
            };
            if inspect_certificate_validity(&cert).map_or(true, |v| v.needs_renewal()) {
                return true;
            }
        }
        false
    }

    fn next_renewal_delay(&self) -> Duration {
        let mut delay = RENEW_INTERVAL;
        if let Some(pki) = self.local_pki.get() {
            delay = delay.min(pki.next_renewal_delay());
        }
        for (index, site) in self.config.sites.iter().enumerate() {
            if !site.uses_acme() {
                continue;
            }
            let Some(site_certs) = self
                .certificates
                .get(index)
                .and_then(|slot| read_lock(slot).clone())
            else {
                return INITIAL_RETRY_BACKOFF;
            };
            if let Ok(validity) = inspect_certificate_validity(&site_certs.fallback) {
                let until_renewal = validity.time_until_renewal();
                if until_renewal < delay {
                    delay = until_renewal.max(MIN_RENEW_INTERVAL);
                }
            }
        }
        for slot in self.stream_certificates.values() {
            let Some(cert) = read_lock(slot).clone() else {
                return INITIAL_RETRY_BACKOFF;
            };
            if let Ok(validity) = inspect_certificate_validity(&cert) {
                let until_renewal = validity.time_until_renewal();
                if until_renewal < delay {
                    delay = until_renewal.max(MIN_RENEW_INTERVAL);
                }
            }
        }
        delay
    }

    pub fn spawn_renewals(self: &Arc<Self>, stop: CancellationToken) {
        let immediate = self.has_pending_http01();
        let store = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut delay = if immediate {
                Duration::ZERO
            } else {
                store
                    .upgrade()
                    .map_or(RENEW_INTERVAL, |store| store.next_renewal_delay())
            };
            let mut backoff = INITIAL_RETRY_BACKOFF;
            loop {
                if !delay.is_zero() {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
                if stop.is_cancelled() {
                    break;
                }
                let Some(store) = store.upgrade() else {
                    break;
                };
                store.retry_cleanup(Some(&stop)).await;
                if stop.is_cancelled() {
                    break;
                }
                match store.refresh(true, Some(&stop)).await {
                    Ok(true) if !store.any_automatic_cert_needs_renewal() => {
                        delay = store.next_renewal_delay();
                        backoff = INITIAL_RETRY_BACKOFF;
                    }
                    _ => {
                        if stop.is_cancelled() {
                            break;
                        }
                        delay = backoff;
                        backoff = next_retry_backoff(backoff);
                    }
                }
            }
        });
    }

    async fn load_or_issue_with_legacy(
        &self,
        hosts: &[String],
        legacy_host_lists: &[Vec<String>],
        dns_provider: Option<DnsChallengeProvider>,
        stop: Option<&CancellationToken>,
    ) -> Result<Arc<CertifiedKey>> {
        let canonical = canonical_hosts(hosts);
        let directory = self.certificate_directory(&canonical);
        let _shared = acquire_file_lock(
            &self.data_dir,
            &self.data_dir.join("acme.lock"),
            LockMode::Shared,
            stop,
        )
        .await?;
        let _cert_lock = acquire_file_lock(
            &self.data_dir,
            &self.certificate_lock_path(&canonical),
            LockMode::Exclusive,
            stop,
        )
        .await?;
        if let Some((certificate, validity)) = self
            .load_existing_with_legacy(&canonical, legacy_host_lists)
            .await
            && !validity.needs_renewal()
        {
            info!(hosts = ?canonical, "using a cached certificate");
            return Ok(certificate);
        }
        let challenge_label = match dns_provider {
            Some(DnsChallengeProvider::Cloudflare) => "dns-01 (cloudflare)",
            Some(DnsChallengeProvider::Hostup) => "dns-01 (hostup)",
            None => "http-01",
        };
        info!(
            hosts = ?canonical,
            challenge = challenge_label,
            "issuing a certificate with ACME"
        );
        let (certificate_pem, private_key_pem) = self.issue(&canonical, dns_provider, stop).await?;
        create_secret_dir_all(&self.data_dir, &directory).await?;
        let certificate =
            parse_certified_key(certificate_pem.as_bytes(), private_key_pem.as_bytes())?;
        validate_and_inspect_certificate(&certificate, &canonical)?;
        let bundle = format!("{certificate_pem}\n{private_key_pem}");
        write_atomic(&directory.join("bundle.pem"), bundle.as_bytes(), true).await?;
        info!(hosts = ?canonical, "certificate issued and stored");
        Ok(certificate)
    }

    #[cfg(test)]
    async fn load_existing(
        &self,
        hosts: &[String],
    ) -> Option<(Arc<CertifiedKey>, CertificateValidity)> {
        self.load_existing_with_legacy(hosts, std::slice::from_ref(&hosts.to_vec()))
            .await
    }

    async fn load_existing_with_legacy(
        &self,
        hosts: &[String],
        legacy_host_lists: &[Vec<String>],
    ) -> Option<(Arc<CertifiedKey>, CertificateValidity)> {
        let canonical = canonical_hosts(hosts);
        let mut bases = vec![self.data_dir.as_path()];
        if self.data_dir != self.config.data_dir && self.config.data_dir.exists() {
            bases.push(self.config.data_dir.as_path());
        }
        let mut candidates = Vec::new();
        for base in bases {
            let canonical_dir = self.certificate_directory_exact_in(base, &canonical);
            if !candidates.contains(&canonical_dir) {
                candidates.push(canonical_dir.clone());
            }
            for raw_hosts in legacy_host_lists {
                let unpruned = unpruned_canonical_hosts(raw_hosts);
                if unpruned != canonical {
                    let unpruned_dir = self.certificate_directory_exact_in(base, &unpruned);
                    if !candidates.contains(&unpruned_dir) {
                        candidates.push(unpruned_dir);
                    }
                }
                let legacy_dir = self.legacy_certificate_directory_in(base, raw_hosts);
                if !candidates.contains(&legacy_dir) {
                    candidates.push(legacy_dir);
                }
            }
        }
        for directory in candidates {
            let result = match tokio::fs::read(directory.join("bundle.pem")).await {
                Ok(bundle) => parse_certified_key(&bundle, &bundle).and_then(|certificate| {
                    let validity = validate_and_inspect_certificate(&certificate, &canonical)?;
                    Ok((certificate, validity))
                }),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    load_pem_pair_with_validity(
                        &directory.join("certificate.pem"),
                        &directory.join("private_key.pem"),
                        &canonical,
                    )
                    .await
                }
                Err(error) => Err(error.into()),
            };
            match result {
                Ok(loaded) => return Some(loaded),
                Err(error) => {
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_none_or(|error| error.kind() != std::io::ErrorKind::NotFound)
                    {
                        warn!(hosts = ?canonical, %error, "ignoring an invalid cached certificate");
                    }
                }
            }
        }
        None
    }

    #[cfg(test)]
    fn legacy_certificate_directory(&self, hosts: &[String]) -> PathBuf {
        self.legacy_certificate_directory_in(&self.data_dir, hosts)
    }

    fn legacy_certificate_directory_in(&self, base_dir: &Path, hosts: &[String]) -> PathBuf {
        let name = hosts
            .first()
            .map(|host| host.replace('*', "_wildcard_"))
            .unwrap_or_else(|| "default".to_owned());
        let digest = ring::digest::digest(&ring::digest::SHA256, hosts.join("\0").as_bytes());
        let ca = ring::digest::digest(&ring::digest::SHA256, self.config.acme_ca.as_bytes());
        base_dir
            .join("certificates")
            .join(hex_digest(ca.as_ref()))
            .join(format!("{}-{}", name, &hex_digest(digest.as_ref())[..16]))
    }

    fn certificate_directory(&self, hosts: &[String]) -> PathBuf {
        let canonical = canonical_hosts(hosts);
        self.certificate_directory_exact(&canonical)
    }

    fn certificate_directory_exact(&self, canonical: &[String]) -> PathBuf {
        self.certificate_directory_exact_in(&self.data_dir, canonical)
    }

    fn certificate_directory_exact_in(&self, base_dir: &Path, canonical: &[String]) -> PathBuf {
        let raw_name = canonical
            .first()
            .map(|host| host.replace('*', "_wildcard_"))
            .unwrap_or_else(|| "default".to_owned());
        let sanitized: String = raw_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let prefix = sanitized.trim_matches('.');
        let prefix = if prefix.is_empty() { "site" } else { prefix };
        let digest = ring::digest::digest(&ring::digest::SHA256, canonical.join("\0").as_bytes());
        let ca = ring::digest::digest(&ring::digest::SHA256, self.config.acme_ca.as_bytes());
        base_dir
            .join("certificates")
            .join(hex_digest(ca.as_ref()))
            .join(format!("{}-{}", prefix, &hex_digest(digest.as_ref())[..16]))
    }

    fn certificate_lock_path(&self, hosts: &[String]) -> PathBuf {
        let canonical = canonical_hosts(hosts);
        let digest = ring::digest::digest(&ring::digest::SHA256, canonical.join("\0").as_bytes());
        let ca = ring::digest::digest(&ring::digest::SHA256, self.config.acme_ca.as_bytes());
        self.data_dir.join("locks").join(format!(
            "{}-{}.lock",
            &hex_digest(ca.as_ref())[..16],
            &hex_digest(digest.as_ref())[..16]
        ))
    }

    async fn account(&self, stop: Option<&CancellationToken>) -> Result<&Account> {
        self.account
            .get_or_try_init(|| async {
                let path = self.account_path();
                if let Some(parent) = path.parent() {
                    create_secret_dir_all(&self.data_dir, parent).await?;
                }
                let _lock = acquire_file_lock(
                    &self.data_dir,
                    &path.with_extension("lock"),
                    LockMode::Exclusive,
                    stop,
                )
                .await?;
                let mut account_bytes = tokio::fs::read(&path).await.ok();
                if account_bytes.is_none()
                    && self.data_dir != self.config.data_dir
                    && self.config.data_dir.exists()
                {
                    let fallback_path = self.account_path_in(&self.config.data_dir);
                    account_bytes = tokio::fs::read(&fallback_path).await.ok();
                }
                if let Some(bytes) = account_bytes {
                    let stored: StoredAccount =
                        serde_json::from_slice(&bytes).context("invalid stored ACME account")?;
                    if stored.directory_url == self.config.acme_ca {
                        let builder = Account::builder()?;
                        return with_timeout(
                            ACME_RPC_TIMEOUT,
                            "ACME account load",
                            builder.from_credentials(stored.credentials),
                        )
                        .await;
                    }
                }
                let contact = self
                    .config
                    .email
                    .as_deref()
                    .map(|email| format!("mailto:{email}"));
                let contacts = contact.as_deref().into_iter().collect::<Vec<_>>();
                let builder = Account::builder()?;
                let (account, credentials) = with_timeout(
                    ACME_RPC_TIMEOUT,
                    "ACME account registration",
                    builder.create(
                        &NewAccount {
                            contact: &contacts,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        self.config.acme_ca.clone(),
                        None,
                    ),
                )
                .await?;
                let stored = StoredAccount {
                    directory_url: self.config.acme_ca.clone(),
                    credentials,
                };
                write_atomic(&path, &serde_json::to_vec(&stored)?, true).await?;
                Ok(account)
            })
            .await
    }

    fn account_path(&self) -> PathBuf {
        self.account_path_in(&self.data_dir)
    }

    fn account_path_in(&self, base_dir: &Path) -> PathBuf {
        let digest = ring::digest::digest(&ring::digest::SHA256, self.config.acme_ca.as_bytes());
        base_dir
            .join("accounts")
            .join(format!("{}.json", hex_digest(digest.as_ref())))
    }

    async fn resolvers(&self) -> Result<&DnsResolvers> {
        self.resolvers
            .get_or_try_init(|| async { DnsResolvers::new() })
            .await
    }

    async fn issue(
        &self,
        hosts: &[String],
        dns_provider: Option<DnsChallengeProvider>,
        stop: Option<&CancellationToken>,
    ) -> Result<(String, String)> {
        let canonical = canonical_hosts(hosts);
        let mut presented = Vec::new();
        let mut cleanup = Vec::new();

        let operation = async {
            let dns_client = match dns_provider {
                Some(provider) => Some(self.dns_client_for(provider).await?),
                None => None,
            };
            let account = self.account(stop).await?;
            let identifiers = canonical
                .iter()
                .map(|host| Identifier::Dns(host.clone()))
                .collect::<Vec<_>>();
            let mut order = with_timeout(
                ACME_RPC_TIMEOUT,
                "ACME new_order",
                account.new_order(&NewOrder::new(&identifiers)),
            )
            .await?;

            if let Some(dns_client) = &dns_client {
                // Phase 1: create ALL DNS-01 TXT records before waiting or calling set_ready().
                // This prevents recursive DNS cache collisions on apex + wildcard orders.
                let mut expected_txt: Vec<(String, String, String)> = Vec::new();
                {
                    let mut authorizations = order.authorizations();
                    while let Some(authorization) = with_timeout_opt(
                        ACME_RPC_TIMEOUT,
                        "ACME authorization fetch",
                        authorizations.next(),
                    )
                    .await?
                    {
                        let mut authorization = authorization?;
                        if authorization.status == AuthorizationStatus::Valid {
                            continue;
                        }
                        if authorization.status != AuthorizationStatus::Pending {
                            bail!(
                                "ACME authorization is {:?}, expected pending",
                                authorization.status
                            );
                        }
                        let challenge = authorization
                            .challenge(ChallengeType::Dns01)
                            .ok_or_else(|| anyhow!("CA offered no DNS-01 challenge"))?;
                        let identifier = normalize_host(&challenge.identifier().to_string());
                        if !identifier_allowed(&canonical, &identifier) {
                            bail!("unexpected ACME DNS-01 identifier {identifier}");
                        }
                        let domain = identifier.strip_prefix("*.").unwrap_or(&identifier);
                        let challenge_name = format!("_acme-challenge.{domain}");
                        let value = challenge.key_authorization().dns_value();
                        let zone_name = dns_client.find_zone_name(domain).await?;
                        let record = DnsRecord {
                            ttl: DNS_CHALLENGE_TTL,
                            ..DnsRecord::txt(challenge_name.clone(), value.clone())
                        };
                        let pending = PendingChallenge {
                            provider: dns_client.provider(),
                            zone: zone_name.clone(),
                            record,
                        };
                        self.present_dns_challenge(dns_client, &pending, &mut cleanup)
                            .await?;
                        expected_txt.push((zone_name, challenge_name, value));
                    }
                }

                // Phase 2: wait for all created TXT records to propagate, then trigger CA validation.
                if !expected_txt.is_empty() {
                    self.wait_for_txt_records(&expected_txt, stop).await?;
                    let mut authorizations = order.authorizations();
                    while let Some(authorization) = with_timeout_opt(
                        ACME_RPC_TIMEOUT,
                        "ACME authorization fetch",
                        authorizations.next(),
                    )
                    .await?
                    {
                        let mut authorization = authorization?;
                        if authorization.status == AuthorizationStatus::Valid {
                            continue;
                        }
                        if authorization.status != AuthorizationStatus::Pending {
                            bail!(
                                "ACME authorization is {:?}, expected pending",
                                authorization.status
                            );
                        }
                        let mut challenge = authorization
                            .challenge(ChallengeType::Dns01)
                            .ok_or_else(|| anyhow!("CA offered no DNS-01 challenge"))?;
                        let identifier = normalize_host(&challenge.identifier().to_string());
                        if !identifier_allowed(&canonical, &identifier) {
                            bail!("unexpected ACME DNS-01 identifier {identifier}");
                        }
                        with_timeout(
                            ACME_RPC_TIMEOUT,
                            "ACME challenge set_ready",
                            challenge.set_ready(),
                        )
                        .await?;
                    }
                }
            } else {
                let mut authorizations = order.authorizations();
                while let Some(authorization) = with_timeout_opt(
                    ACME_RPC_TIMEOUT,
                    "ACME authorization fetch",
                    authorizations.next(),
                )
                .await?
                {
                    let mut authorization = authorization?;
                    if authorization.status == AuthorizationStatus::Valid {
                        continue;
                    }
                    if authorization.status != AuthorizationStatus::Pending {
                        bail!(
                            "ACME authorization is {:?}, expected pending",
                            authorization.status
                        );
                    }
                    let mut challenge = authorization
                        .challenge(ChallengeType::Http01)
                        .context("CA offered no HTTP-01 challenge")?;
                    let host = normalize_host(&challenge.identifier().to_string());
                    if !canonical.iter().any(|h| h == &host) {
                        bail!("unexpected ACME identifier {host}");
                    }
                    presented.push(self.http_challenges.present(
                        &host,
                        &challenge.token,
                        challenge.key_authorization().as_str(),
                    )?);
                    with_timeout(
                        ACME_RPC_TIMEOUT,
                        "ACME challenge set_ready",
                        challenge.set_ready(),
                    )
                    .await?;
                }
            }

            let policy = RetryPolicy::default().timeout(Duration::from_secs(120));
            let status = with_timeout(
                ACME_POLL_TIMEOUT,
                "ACME order poll_ready",
                order.poll_ready(&policy),
            )
            .await?;
            if status != OrderStatus::Ready {
                bail!("ACME order did not become ready (status: {status:?})");
            }
            let private_key =
                with_timeout(ACME_RPC_TIMEOUT, "ACME order finalize", order.finalize()).await?;
            let certificate = with_timeout(
                ACME_POLL_TIMEOUT,
                "ACME certificate download",
                order.poll_certificate(&policy),
            )
            .await?;
            Ok((certificate, private_key))
        };

        let result = if let Some(stop) = stop {
            tokio::select! {
                _ = stop.cancelled() => Err(anyhow!("ACME issuance cancelled")),
                res = operation => res,
            }
        } else {
            operation.await
        };

        drop(presented);
        self.cleanup_dns_challenges(cleanup).await;
        result
    }

    fn dns_challenge_key(pending: &PendingChallenge) -> DnsChallengeKey {
        let ptag = match pending.provider {
            DnsChallengeProvider::Cloudflare => 1,
            DnsChallengeProvider::Hostup => 2,
        };
        (
            ptag,
            normalize_host(&pending.zone),
            normalize_host(&pending.record.name),
            pending.record.content.clone(),
        )
    }

    fn dns_challenge_slot(&self, key: &DnsChallengeKey) -> Arc<DnsChallengeSlot> {
        let mut map = self
            .active_dns_challenges
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.entry(key.clone())
            .or_insert_with(|| Arc::new(DnsChallengeSlot::default()))
            .clone()
    }

    async fn present_dns_challenge(
        &self,
        dns_client: &Dns01Client,
        pending: &PendingChallenge,
        cleanup: &mut Vec<(PathBuf, PendingChallenge)>,
    ) -> Result<()> {
        let key = Self::dns_challenge_key(pending);
        let entry = self.dns_challenge_slot(&key);
        let _op = entry.op_lock.lock().await;
        let path = self.remember_challenge(pending).await?;
        if entry.count.load(std::sync::atomic::Ordering::Acquire) == 0 {
            dns_client
                .ensure_txt_record(
                    &pending.zone,
                    &pending.record.name,
                    &pending.record.content,
                    pending.record.ttl,
                )
                .await?;
        }
        entry
            .count
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        cleanup.push((path, pending.clone()));
        Ok(())
    }

    async fn release_dns_challenge_ref(
        &self,
        path: &Path,
        pending: PendingChallenge,
        deadline: Option<tokio::time::Instant>,
    ) -> bool {
        use std::sync::atomic::Ordering;

        let key = Self::dns_challenge_key(&pending);
        let entry = self.dns_challenge_slot(&key);
        // F3-06: Always decrement the active refcount synchronously before any lock/network await
        // or grace-deadline check so `DNS_CLEANUP_GRACE` timeouts never leak `count >= 1`.
        let mut cur = entry.count.load(Ordering::Acquire);
        let prev = loop {
            if cur == 0 {
                break None;
            }
            match entry.count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(old) => break Some(old),
                Err(actual) => cur = actual,
            }
        };
        if matches!(prev, Some(c) if c > 1) {
            return false;
        }
        // Hold `_op` (`tokio::sync::MutexGuard`) across the entire network `DELETE` + journal
        // removal so a concurrent `present_dns_challenge` for the exact same key waits until
        // `DELETE` completes and then re-creates the TXT record cleanly (M-34).
        let _op = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, entry.op_lock.lock()).await {
                Ok(guard) => guard,
                Err(_) => return true,
            },
            None => entry.op_lock.lock().await,
        };
        if entry.count.load(Ordering::Acquire) > 0 {
            return false;
        }
        let mut timed_out = false;
        let remove_fut = async {
            match self.dns_client_if_available(pending.provider).await {
                Ok(Some(client)) => {
                    if let Err(error) = remove_challenge(&client, path, pending).await {
                        warn!(%error, "ACME DNS cleanup deferred");
                    }
                }
                Ok(None) => {
                    warn!(
                        provider = ?pending.provider,
                        "ACME DNS cleanup deferred: provider credentials unavailable"
                    );
                }
                Err(error) => {
                    warn!(%error, "ACME DNS cleanup deferred");
                }
            }
        };
        match deadline {
            Some(dl) => {
                if tokio::time::timeout_at(dl, remove_fut).await.is_err() {
                    timed_out = true;
                }
            }
            None => remove_fut.await,
        }
        let mut map = self
            .active_dns_challenges
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = map.get(&key)
            && Arc::ptr_eq(existing, &entry)
            && entry.count.load(Ordering::Acquire) == 0
            && Arc::strong_count(&entry) == 2
        {
            map.remove(&key);
        }
        timed_out
    }

    async fn cleanup_dns_challenges(&self, cleanup: Vec<(PathBuf, PendingChallenge)>) {
        if cleanup.is_empty() {
            return;
        }
        let deadline = tokio::time::Instant::now() + DNS_CLEANUP_GRACE;
        let any_timed_out = std::sync::atomic::AtomicBool::new(false);
        stream::iter(cleanup)
            .for_each_concurrent(CONCURRENT_CLEANUPS, |(path, pending)| {
                let any_timed_out = &any_timed_out;
                async move {
                    if self
                        .release_dns_challenge_ref(&path, pending, Some(deadline))
                        .await
                    {
                        any_timed_out.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            })
            .await;
        if any_timed_out.load(std::sync::atomic::Ordering::Relaxed) {
            warn!("ACME DNS cleanup timed out during grace window; deferred to journal");
        }
    }

    async fn wait_for_txt_records(
        &self,
        expected: &[(String, String, String)],
        stop: Option<&CancellationToken>,
    ) -> Result<()> {
        let resolvers = self.resolvers().await?;
        let deadline = tokio::time::Instant::now() + DNS_PROPAGATION_TIMEOUT;

        // Give Cloudflare authoritative edge a brief moment before the first query to reduce negative caching.
        if let Some(stop) = stop {
            tokio::select! {
                _ = stop.cancelled() => bail!("ACME DNS propagation wait cancelled"),
                _ = tokio::time::sleep(DNS_INITIAL_PROPAGATION_DELAY) => {}
            }
        } else {
            tokio::time::sleep(DNS_INITIAL_PROPAGATION_DELAY).await;
        }

        let mut zone_resolvers: HashMap<&str, Option<TokioResolver>> = HashMap::new();
        for (zone, _, _) in expected {
            if !zone_resolvers.contains_key(zone.as_str()) {
                let auth = resolvers.authoritative_resolver_for_zone(zone).await;
                zone_resolvers.insert(zone.as_str(), auth);
            }
        }

        let mut pending: Vec<(&str, &str, &str)> = expected
            .iter()
            .map(|(z, n, v)| (z.as_str(), n.as_str(), v.as_str()))
            .collect();
        let mut last_error: Option<String> = None;

        loop {
            let mut remaining = Vec::new();
            for (zone, name, value) in pending {
                let mut found = false;
                let mut fallback_to_recursive = true;
                if let Some(Some(auth)) = zone_resolvers.get(zone) {
                    match lookup_txt_contains(auth, name, value).await {
                        TxtLookup::Found => {
                            found = true;
                            fallback_to_recursive = false;
                        }
                        TxtLookup::NotFound => {
                            // Authoritative NS answered cleanly that TXT is not published yet;
                            // avoid poisoning recursive resolvers with NXDOMAIN.
                            fallback_to_recursive = false;
                        }
                        TxtLookup::CnameReferral => {
                            fallback_to_recursive = true;
                        }
                        TxtLookup::Error(err) => {
                            last_error = Some(err);
                            fallback_to_recursive = true;
                        }
                    }
                }
                if !found && fallback_to_recursive {
                    match lookup_txt_contains(&resolvers.cloudflare, name, value).await {
                        TxtLookup::Found => found = true,
                        TxtLookup::NotFound | TxtLookup::CnameReferral => {}
                        TxtLookup::Error(err) => last_error = Some(err),
                    }
                }
                if !found
                    && fallback_to_recursive
                    && let Some(system) = &resolvers.system
                {
                    match lookup_txt_contains(system, name, value).await {
                        TxtLookup::Found => found = true,
                        TxtLookup::NotFound | TxtLookup::CnameReferral => {}
                        TxtLookup::Error(err) => last_error = Some(err),
                    }
                }
                if !found {
                    remaining.push((zone, name, value));
                }
            }
            if remaining.is_empty() {
                return Ok(());
            }
            pending = remaining;

            if tokio::time::Instant::now() >= deadline {
                let names: Vec<&str> = pending.iter().map(|(_, n, _)| *n).collect();
                if let Some(err) = last_error {
                    bail!(
                        "timed out waiting for TXT record(s) {names:?} to propagate (last DNS error: {err})"
                    );
                }
                bail!("timed out waiting for TXT record(s) {names:?} to propagate");
            }

            if let Some(stop) = stop {
                tokio::select! {
                    _ = stop.cancelled() => bail!("ACME DNS propagation wait cancelled"),
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            } else {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }

    fn cleanup_directory(&self) -> PathBuf {
        self.data_dir.join("acme-cleanup")
    }

    async fn remember_challenge(&self, pending: &PendingChallenge) -> Result<PathBuf> {
        let directory = self.cleanup_directory();
        create_secret_dir_all(&self.data_dir, &directory).await?;
        let contents = serde_json::to_vec(pending)?;
        let hash = ring::digest::digest(&ring::digest::SHA256, &contents);
        let path = directory
            .join(hex_digest(hash.as_ref()))
            .with_extension("json");
        write_atomic(&path, &contents, true).await?;
        Ok(path)
    }

    async fn retry_cleanup(&self, stop: Option<&CancellationToken>) {
        if stop.is_some_and(CancellationToken::is_cancelled) {
            return;
        }
        // Fast path: avoid acquiring exclusive `acme.lock` when no pending cleanup files exist.
        match has_pending_cleanup_files(&self.cleanup_directory()).await {
            Ok(false) => return,
            Ok(true) => {}
            Err(error) => {
                warn!(%error, "could not inspect ACME DNS cleanup directory");
                return;
            }
        }
        let cf = match self.cloudflare_client().await {
            Ok(client) => client,
            Err(error) => {
                warn!(%error, "could not initialize Cloudflare client for ACME DNS cleanup");
                None
            }
        };
        let hu = match self.hostup_client().await {
            Ok(client) => client,
            Err(error) => {
                warn!(%error, "could not initialize HostUp client for ACME DNS cleanup");
                None
            }
        };
        if cf.is_none() && hu.is_none() {
            return;
        }
        let result = async {
            let _issuance = acquire_file_lock(
                &self.data_dir,
                &self.data_dir.join("acme.lock"),
                LockMode::Exclusive,
                stop,
            )
            .await?;
            // Re-read the directory once locked to get the authoritative list of journal entries.
            let mut paths = Vec::new();
            let mut entries = match tokio::fs::read_dir(self.cleanup_directory()).await {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "json")
                    && entry.file_type().await?.is_file()
                {
                    paths.push(path);
                }
            }
            if paths.is_empty() {
                return Ok(());
            }
            let cleanup_all = stream::iter(paths).for_each_concurrent(
                CONCURRENT_CLEANUPS,
                |path| {
                    let cf = cf.clone();
                    let hu = hu.clone();
                    async move {
                        if stop.is_some_and(CancellationToken::is_cancelled) {
                            return;
                        }
                        let result = async {
                            let pending: PendingChallenge =
                                serde_json::from_slice(&tokio::fs::read(&path).await?)?;
                            let key = Self::dns_challenge_key(&pending);
                            let slot = {
                                let map = self
                                    .active_dns_challenges
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner());
                                map.get(&key).cloned()
                            };
                            if let Some(entry) = slot {
                                if entry.count.load(std::sync::atomic::Ordering::Acquire) > 0 {
                                    return Ok(());
                                }
                                let _op = entry.op_lock.lock().await;
                                if entry.count.load(std::sync::atomic::Ordering::Acquire) > 0 {
                                    return Ok(());
                                }
                                let client = match pending.provider {
                                    DnsChallengeProvider::Cloudflare => {
                                        cf.map(Dns01Client::Cloudflare)
                                    }
                                    DnsChallengeProvider::Hostup => hu.map(Dns01Client::Hostup),
                                };
                                let Some(client) = client else {
                                    return Ok(());
                                };
                                return remove_challenge(&client, &path, pending).await;
                            }
                            let client = match pending.provider {
                                DnsChallengeProvider::Cloudflare => {
                                    cf.map(Dns01Client::Cloudflare)
                                }
                                DnsChallengeProvider::Hostup => hu.map(Dns01Client::Hostup),
                            };
                            let Some(client) = client else {
                                return Ok(());
                            };
                            remove_challenge(&client, &path, pending).await
                        }
                        .await;
                        if let Err(error) = result {
                            warn!(%error, "ACME DNS cleanup remains pending");
                        }
                    }
                },
            );
            let run = tokio::time::timeout(DNS_RETRY_CLEANUP_GRACE, cleanup_all);
            let outcome = if let Some(stop) = stop {
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    res = run => res,
                }
            } else {
                run.await
            };
            if outcome.is_err() {
                warn!("ACME DNS retry cleanup timed out during grace window; remaining entries deferred");
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result
            && !stop.is_some_and(CancellationToken::is_cancelled)
        {
            warn!(%error, "could not recover pending ACME DNS cleanup");
        }
    }
}

async fn has_pending_cleanup_files(directory: &Path) -> Result<bool> {
    let mut entries = match tokio::fs::read_dir(directory).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "json") && entry.file_type().await?.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_fqdn(name: &str) -> Cow<'_, str> {
    let trimmed = name.trim();
    if trimmed.ends_with('.') || trimmed.is_empty() {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(format!("{trimmed}."))
    }
}

enum TxtLookup {
    Found,
    NotFound,
    CnameReferral,
    Error(String),
}

async fn lookup_txt_contains(resolver: &TokioResolver, name: &str, expected: &str) -> TxtLookup {
    let fqdn = ensure_fqdn(name);
    match tokio::time::timeout(Duration::from_secs(5), resolver.txt_lookup(fqdn.as_ref())).await {
        Ok(Ok(records)) => {
            if records.answers().iter().any(|record| {
                matches!(
                    &record.data,
                    hickory_resolver::proto::rr::RData::TXT(text)
                        if text
                            .txt_data
                            .iter()
                            .flat_map(|part| part.iter().copied())
                            .eq(expected.bytes())
                )
            }) {
                TxtLookup::Found
            } else if records
                .answers()
                .iter()
                .any(|record| matches!(&record.data, hickory_resolver::proto::rr::RData::CNAME(_)))
            {
                TxtLookup::CnameReferral
            } else {
                TxtLookup::NotFound
            }
        }
        Ok(Err(error)) if error.is_no_records_found() => TxtLookup::NotFound,
        Ok(Err(error)) => TxtLookup::Error(error.to_string()),
        Err(_) => TxtLookup::Error("DNS lookup timed out".to_owned()),
    }
}

async fn with_timeout<T, E, F>(duration: Duration, label: &str, future: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: Into<anyhow::Error>,
{
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| anyhow!("{label} timed out after {}s", duration.as_secs()))?
        .map_err(Into::into)
}

async fn with_timeout_opt<T, F>(duration: Duration, label: &str, future: F) -> Result<Option<T>>
where
    F: std::future::Future<Output = Option<T>>,
{
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| anyhow!("{label} timed out after {}s", duration.as_secs()))
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PendingChallenge {
    #[serde(default)]
    provider: DnsChallengeProvider,
    zone: String,
    record: DnsRecord,
}

async fn remove_challenge(
    dns_client: &Dns01Client,
    path: &Path,
    pending: PendingChallenge,
) -> Result<()> {
    if pending.record.kind != "TXT"
        || !pending.record.name.starts_with("_acme-challenge.")
        || pending.record.content.is_empty()
    {
        bail!("invalid pending ACME DNS cleanup record");
    }
    dns_client
        .delete_txt_record(&pending.zone, &pending.record)
        .await?;
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}

async fn acquire_file_lock(
    data_dir: &Path,
    path: &Path,
    mode: LockMode,
    stop: Option<&CancellationToken>,
) -> Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        if parent == data_dir {
            tokio::fs::create_dir_all(parent).await?;
        } else {
            create_secret_dir_all(data_dir, parent).await?;
        }
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path).await?.into_std().await;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let operation = match mode {
            LockMode::Shared => libc::LOCK_SH | libc::LOCK_NB,
            LockMode::Exclusive => libc::LOCK_EX | libc::LOCK_NB,
        };
        let deadline = tokio::time::Instant::now() + ACME_LOCK_TIMEOUT;
        loop {
            if stop.is_some_and(CancellationToken::is_cancelled) {
                bail!("ACME issuance lock cancelled");
            }
            if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            match error.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {
                    if tokio::time::Instant::now() >= deadline {
                        bail!("timed out waiting for ACME lock {}", path.display());
                    }
                    if let Some(stop) = stop {
                        tokio::select! {
                            _ = stop.cancelled() => bail!("ACME issuance lock cancelled"),
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                    } else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
                _ => return Err(error.into()),
            }
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode, stop);
        bail!("automatic ACME certificates require a Unix file lock");
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredAccount {
    directory_url: String,
    credentials: AccountCredentials,
}

impl std::fmt::Debug for CertificateStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CertificateStore")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct ListenerCertificates {
    store: Arc<CertificateStore>,
    local_pki: Option<Arc<crate::local_pki::LocalPki>>,
    exact: HashMap<String, (usize, bool)>,
    wildcard: HashMap<String, (usize, String, bool)>,
    catchall: Option<(usize, bool)>,
    fallback: Option<usize>,
    internal_ip_fallback_key: Option<(Vec<String>, Vec<std::net::IpAddr>)>,
}

impl ListenerCertificates {
    #[cfg(test)]
    fn resolve_index(&self, server_name: Option<&str>) -> Option<usize> {
        match server_name {
            Some(server_name) => {
                let host = normalize_host_cow(server_name);
                self.exact
                    .get(host.as_ref())
                    .map(|(idx, _)| *idx)
                    .or_else(|| {
                        let (label, suffix) = host.split_once('.')?;
                        if label.is_empty() {
                            return None;
                        }
                        self.wildcard.get(suffix).map(|(idx, _, _)| *idx)
                    })
                    .or_else(|| self.catchall.map(|(idx, _)| idx))
            }
            None => self.fallback,
        }
    }
}

impl ResolvesServerCert for ListenerCertificates {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match client_hello.server_name() {
            Some(raw_sni) => {
                let host = normalize_host_cow(raw_sni);
                if let Some(&(index, on_demand)) = self.exact.get(host.as_ref()) {
                    if on_demand
                        && let Some(pki) = &self.local_pki
                        && let Some(cert) = pki.resolve_on_demand(host.as_ref())
                    {
                        return Some(cert);
                    }
                    let guard = read_lock(self.store.certificates.get(index)?);
                    return guard
                        .as_ref()?
                        .resolve(Some(host.as_ref()), Some(host.as_ref()));
                }
                if let Some((label, suffix)) = host.split_once('.')
                    && !label.is_empty()
                    && let Some((index, pattern, on_demand)) = self.wildcard.get(suffix)
                {
                    if *on_demand
                        && let Some(pki) = &self.local_pki
                        && let Some(cert) = pki.resolve_on_demand(host.as_ref())
                    {
                        return Some(cert);
                    }
                    let guard = read_lock(self.store.certificates.get(*index)?);
                    return guard
                        .as_ref()?
                        .resolve(Some(host.as_ref()), Some(pattern.as_str()));
                }
                let (index, on_demand) = self.catchall?;
                if on_demand
                    && let Some(pki) = &self.local_pki
                    && let Some(cert) = pki.resolve_on_demand(host.as_ref())
                {
                    return Some(cert);
                }
                let guard = read_lock(self.store.certificates.get(index)?);
                guard.as_ref()?.resolve(Some(host.as_ref()), Some("*"))
            }
            None => {
                if let (Some(pki), Some((hosts, extra_ips))) =
                    (&self.local_pki, &self.internal_ip_fallback_key)
                    && let Ok((cert, _)) = pki.fallback_leaf(hosts, extra_ips)
                {
                    return Some(cert);
                }
                let index = self.fallback?;
                let guard = read_lock(self.store.certificates.get(index)?);
                guard.as_ref()?.resolve(None, None)
            }
        }
    }
}

fn parse_certified_key(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<Arc<CertifiedKey>> {
    let certificates =
        CertificateDer::pem_slice_iter(certificate_pem).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        bail!("certificate PEM contains no certificates");
    }
    let key = PrivateKeyDer::from_pem_slice(private_key_pem)
        .context("could not parse private key PEM")?;
    let provider = CryptoProvider::get_default()
        .ok_or_else(|| anyhow!("Rustls crypto provider is not installed"))?;
    let certificate = CertifiedKey::from_der(certificates, key, provider)?;
    certificate.keys_match()?;
    Ok(Arc::new(certificate))
}

#[derive(Debug)]
pub struct StaticCertResolver(SiteCertificates);

impl StaticCertResolver {
    pub fn cert_expiry_entries(&self) -> Vec<(String, i64)> {
        self.0.cert_expiry_entries()
    }

    pub fn resolve_matching_sni(&self, normalized_sni: &str) -> Option<Arc<CertifiedKey>> {
        self.resolve_exact_sni(normalized_sni)
            .or_else(|| self.resolve_wildcard_sni(normalized_sni))
    }

    pub(crate) fn resolve_exact_sni(&self, normalized_sni: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(cert) = self.0.by_exact_san.get(normalized_sni) {
            return Some(cert.clone());
        }
        if let Ok(ip) = normalized_sni
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            && let Some(cert) = self.0.by_exact_san.get(&ip.to_string())
        {
            return Some(cert.clone());
        }
        None
    }

    pub(crate) fn resolve_wildcard_sni(&self, normalized_sni: &str) -> Option<Arc<CertifiedKey>> {
        let (label, suffix) = normalized_sni.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        self.0.by_wildcard_san.get(suffix).cloned()
    }

    pub(crate) fn resolve_fallback(&self) -> Arc<CertifiedKey> {
        self.0.fallback.clone()
    }

    pub(crate) fn has_exact_host(&self, normalized_host: &str) -> bool {
        self.0.by_host.contains_key(normalized_host) || self.has_exact_san(normalized_host)
    }

    pub(crate) fn has_exact_san(&self, normalized_host: &str) -> bool {
        self.resolve_exact_sni(normalized_host).is_some()
    }

    pub(crate) fn has_wildcard_san(&self, suffix: &str) -> bool {
        self.0.by_wildcard_san.contains_key(suffix)
    }

    pub fn static_cert_covers_host(&self, host: &str) -> bool {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return false;
        }
        if normalized == "*" {
            return !self.0.certs.is_empty();
        }
        if let Ok(ip) = normalized
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
        {
            return self.0.by_exact_san.contains_key(&ip.to_string());
        }
        if let Some(suffix) = normalized.strip_prefix("*.") {
            return !suffix.is_empty() && self.0.by_wildcard_san.contains_key(suffix);
        }
        self.0.by_exact_san.contains_key(&normalized)
            || self.resolve_wildcard_sni(&normalized).is_some()
    }

    pub fn covers_host(&self, host: &str) -> bool {
        self.static_cert_covers_host(host)
    }

    pub(crate) fn all_certs_match_some_concrete_host(&self, concrete_hosts: &[String]) -> bool {
        self.0.certs.iter().all(|cert| {
            concrete_hosts
                .iter()
                .any(|h| certificate_host_match_score(cert, h).unwrap_or(0) > 0)
        })
    }
}

impl ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().map(normalize_host);
        self.0.resolve(sni.as_deref(), None)
    }
}

pub struct StreamCertResolver {
    store: Arc<CertificateStore>,
    acme_exact: std::collections::HashSet<String>,
    acme_wildcards: HashMap<String, String>,
    acme_sole_fallback: Option<String>,
    static_certs: Option<Arc<StaticCertResolver>>,
    internal_certs: Option<Arc<crate::local_pki::InternalStreamCertResolver>>,
}

impl StreamCertResolver {
    pub fn new(
        stream: &crate::config::StreamConfig,
        store: Arc<CertificateStore>,
        static_certs: Option<Arc<StaticCertResolver>>,
        internal_certs: Option<Arc<crate::local_pki::InternalStreamCertResolver>>,
    ) -> Self {
        let mut acme_exact = std::collections::HashSet::new();
        let mut acme_wildcards = HashMap::new();
        for route in &stream.routes {
            if !stream.route_uses_acme(route) {
                continue;
            }
            if let Some(raw_sni) = route.sni.as_deref() {
                let normalized = normalize_host(raw_sni);
                if let Some(suffix) = normalized.strip_prefix("*.") {
                    if !suffix.is_empty() {
                        acme_wildcards
                            .entry(suffix.to_owned())
                            .or_insert(normalized);
                    }
                } else if !normalized.is_empty() && normalized != "*" {
                    acme_exact.insert(normalized);
                }
            }
        }
        let acme_sole_fallback = (static_certs.is_none()
            && internal_certs.is_none()
            && acme_exact.len() == 1
            && acme_wildcards.is_empty())
        .then(|| acme_exact.iter().next().cloned())
        .flatten();
        Self {
            store,
            acme_exact,
            acme_wildcards,
            acme_sole_fallback,
            static_certs,
            internal_certs,
        }
    }
}

impl std::fmt::Debug for StreamCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamCertResolver")
            .field("acme_exact", &self.acme_exact.len())
            .field("acme_wildcards", &self.acme_wildcards.len())
            .field("has_static", &self.static_certs.is_some())
            .field("has_internal", &self.internal_certs.is_some())
            .finish()
    }
}

impl ResolvesServerCert for StreamCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().map(normalize_host);
        if let Some(host) = sni.as_deref() {
            if self.acme_exact.contains(host) {
                return self.store.resolve_stream_cert(host);
            }
            if let Some(static_certs) = &self.static_certs
                && static_certs.has_exact_host(host)
            {
                return static_certs.resolve_matching_sni(host);
            }
            if let Some(internal) = &self.internal_certs
                && internal.has_exact_route(host)
            {
                return internal.resolve(client_hello);
            }
            if let Some((label, suffix)) = host.split_once('.')
                && !label.is_empty()
                && !label.contains('.')
                && let Some(pattern) = self.acme_wildcards.get(suffix)
            {
                return self.store.resolve_stream_cert(pattern);
            }
        }
        if let Some(internal) = &self.internal_certs {
            return internal.resolve(client_hello);
        }
        if let Some(static_certs) = &self.static_certs {
            return static_certs.resolve(client_hello);
        }
        if sni.is_none()
            && let Some(sole) = &self.acme_sole_fallback
        {
            return self.store.resolve_stream_cert(sole);
        }
        None
    }
}

pub async fn load_static_cert_resolver(
    pairs: &[CertificateFilePair],
    hosts: &[String],
) -> Result<Arc<StaticCertResolver>> {
    load_static_cert_resolver_with_fallback(pairs, hosts, 0).await
}

pub async fn load_static_cert_resolver_with_fallback(
    pairs: &[CertificateFilePair],
    hosts: &[String],
    fallback_index: usize,
) -> Result<Arc<StaticCertResolver>> {
    let pair_refs: Vec<(&Path, &Path)> = pairs
        .iter()
        .map(|p| (p.certificate_file.as_path(), p.private_key_file.as_path()))
        .collect();
    let mut cache = HashMap::new();
    let certs =
        load_site_pem_pairs_with_fallback(&pair_refs, hosts, fallback_index, &mut cache).await?;
    Ok(Arc::new(StaticCertResolver(certs)))
}

pub async fn load_stream_static_cert_resolver(
    stream: &crate::config::StreamConfig,
) -> Result<Arc<StaticCertResolver>> {
    let mut cache = HashMap::new();
    let certs = load_and_validate_stream_pem_pairs(stream, &mut cache).await?;
    Ok(Arc::new(StaticCertResolver(certs)))
}

pub fn build_stream_tls_acceptor_with_alpn(
    resolver: Arc<dyn ResolvesServerCert>,
    config: &Config,
    alpn_protocols: &[String],
) -> Result<tokio_rustls::TlsAcceptor> {
    let mut provider = CryptoProvider::get_default()
        .context("TLS provider is not installed")?
        .as_ref()
        .clone();
    crate::server::configure_tls_cipher_suites(&mut provider, config);
    let builder = match config.tls_min_version {
        TlsMinVersion::Tls13 => rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?,
        TlsMinVersion::Tls12 => rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?,
    };
    let mut tls = builder.with_no_client_auth().with_cert_resolver(resolver);
    tls.ignore_client_order = config.effective_tls_prefer_server_ciphers();
    tls.alpn_protocols = alpn_protocols
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    if config.tls_session_tickets {
        tls.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
    } else {
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(tls)))
}

pub fn build_stream_tls_acceptor(
    config: &Config,
    resolver: Arc<dyn ResolvesServerCert>,
    alpn: &[String],
) -> Result<tokio_rustls::TlsAcceptor> {
    build_stream_tls_acceptor_with_alpn(resolver, config, alpn)
}

pub async fn validate_configured_certificates(config: &Config) -> Result<()> {
    let mut cache: HashMap<(PathBuf, PathBuf), Arc<CertifiedKey>> = HashMap::new();
    for site in config.sites.iter().filter(|site| site.tls) {
        let pairs = site.configured_certificates();
        if !pairs.is_empty() {
            load_site_pem_pairs(&pairs, &site.hosts, &mut cache)
                .await
                .with_context(|| format!("invalid configured certificate for {:?}", site.hosts))?;
        }
    }
    for stream in config
        .streams
        .iter()
        .filter(|stream| stream.mode == StreamMode::TlsTerminate)
    {
        if stream.certificates.is_empty() {
            continue;
        }
        load_and_validate_stream_pem_pairs(stream, &mut cache).await?;
    }
    Ok(())
}

async fn load_and_validate_stream_pem_pairs(
    stream: &crate::config::StreamConfig,
    cache: &mut HashMap<(PathBuf, PathBuf), Arc<CertifiedKey>>,
) -> Result<SiteCertificates> {
    let pairs: Vec<(&Path, &Path)> = stream
        .certificates
        .iter()
        .map(|p| (p.certificate_file.as_path(), p.private_key_file.as_path()))
        .collect();
    let is_catchall_sni =
        |sni: Option<&str>| matches!(sni.map(str::trim), None | Some("") | Some("*"));
    let static_routes: Vec<&crate::config::StreamRouteConfig> = stream
        .routes
        .iter()
        .filter(|r| !stream.route_uses_acme(r) && !stream.route_uses_tls_internal(r))
        .collect();
    let has_static_catchall = static_routes
        .iter()
        .any(|r| is_catchall_sni(r.sni.as_deref()));
    let hosts: Vec<String> = if has_static_catchall {
        Vec::new()
    } else {
        static_routes
            .iter()
            .filter_map(|r| r.sni.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
            .map(ToOwned::to_owned)
            .collect()
    };
    let site_certs = load_site_pem_pairs(&pairs, &hosts, cache)
        .await
        .with_context(|| {
            format!(
                "invalid configured TLS certificate for stream listener {}",
                stream.listen
            )
        })?;
    if stream.uses_tls_internal() {
        let has_legacy_unannotated_catchall = !stream.has_explicit_route_tls_internal()
            && stream
                .routes
                .iter()
                .filter(|r| !stream.route_uses_acme(r))
                .any(|r| is_catchall_sni(r.sni.as_deref()));
        if !has_static_catchall && !has_legacy_unannotated_catchall {
            let non_acme_snis: Vec<String> = stream
                .routes
                .iter()
                .filter(|r| !stream.route_uses_acme(r))
                .filter_map(|r| r.sni.as_deref().map(normalize_host))
                .filter(|s| !s.is_empty() && s != "*")
                .collect();
            for cert in &site_certs.certs {
                let matches_any = non_acme_snis
                    .iter()
                    .any(|sni| certificate_matches_stream_route_sni(cert, sni));
                if !matches_any {
                    bail!(
                        "invalid configured TLS certificate for stream listener {}: certificate does not match any configured stream route SNI",
                        stream.listen
                    );
                }
            }
        }
    }
    Ok(site_certs)
}

fn certificate_matches_stream_route_sni(cert: &CertifiedKey, normalized_sni: &str) -> bool {
    if certificate_host_match_score(cert, normalized_sni).unwrap_or(0) > 0 {
        return true;
    }
    if normalized_sni.starts_with("*.") {
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        if let Ok(ee) = cert.end_entity_cert()
            && let Ok((_, parsed)) = x509_parser::parse_x509_certificate(ee.as_ref())
        {
            return parsed.extensions().iter().any(|ext| {
                matches!(
                    ext.parsed_extension(),
                    ParsedExtension::SubjectAlternativeName(san)
                        if san.general_names.iter().any(|name| {
                            matches!(
                                name,
                                GeneralName::DNSName(dns)
                                    if dns_pattern_matches(normalized_sni, &normalize_host(dns))
                            )
                        })
                )
            });
        }
    }
    false
}

async fn load_site_pem_pairs(
    pairs: &[(&Path, &Path)],
    hosts: &[String],
    cache: &mut HashMap<(PathBuf, PathBuf), Arc<CertifiedKey>>,
) -> Result<SiteCertificates> {
    load_site_pem_pairs_with_fallback(pairs, hosts, 0, cache).await
}

async fn load_site_pem_pairs_with_fallback(
    pairs: &[(&Path, &Path)],
    hosts: &[String],
    fallback_index: usize,
    cache: &mut HashMap<(PathBuf, PathBuf), Arc<CertifiedKey>>,
) -> Result<SiteCertificates> {
    let mut loaded = Vec::with_capacity(pairs.len());
    for &(cert_path, key_path) in pairs {
        let cache_key = (cert_path.to_path_buf(), key_path.to_path_buf());
        let cert = if let Some(existing) = cache.get(&cache_key) {
            existing.clone()
        } else {
            let (certificate, private_key) =
                tokio::try_join!(tokio::fs::read(cert_path), tokio::fs::read(key_path))?;
            let cert = parse_certified_key(&certificate, &private_key)?;
            validate_certificate_validity(&cert)?;
            cache.insert(cache_key, cert.clone());
            cert
        };
        loaded.push(cert);
    }

    build_site_certificates(&loaded, hosts, fallback_index)
}

fn build_site_certificates(
    loaded: &[Arc<CertifiedKey>],
    hosts: &[String],
    fallback_index: usize,
) -> Result<SiteCertificates> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};

    if loaded.is_empty() {
        bail!("site has no configured certificates");
    }
    let fallback = loaded.get(fallback_index).unwrap_or(&loaded[0]).clone();

    let mut by_host = HashMap::with_capacity(hosts.len());
    for host in hosts {
        let normalized = normalize_host(host);
        if normalized == "*" {
            by_host.insert(normalized, fallback.clone());
            continue;
        }
        let mut best: Option<(u8, &Arc<CertifiedKey>)> = None;
        for cert in loaded {
            let score = certificate_host_match_score(cert, &normalized)?;
            if score > 0 && best.is_none_or(|(best_score, _)| score > best_score) {
                best = Some((score, cert));
            }
        }
        let Some((_, chosen)) = best else {
            bail!("certificate does not include host {normalized} in Subject Alternative Names");
        };
        by_host.insert(normalized, chosen.clone());
    }

    let mut by_exact_san = HashMap::new();
    let mut by_wildcard_san = HashMap::new();
    for cert in loaded {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.end_entity_cert()?.as_ref())
            .map_err(|error| anyhow!("invalid X.509 certificate: {error}"))?;
        for extension in parsed.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => {
                            let normalized_dns = normalize_host(dns);
                            if let Some(suffix) = normalized_dns.strip_prefix("*.") {
                                if !suffix.is_empty() {
                                    by_wildcard_san
                                        .entry(suffix.to_owned())
                                        .or_insert_with(|| cert.clone());
                                }
                            } else if !normalized_dns.is_empty() {
                                by_exact_san
                                    .entry(normalized_dns)
                                    .or_insert_with(|| cert.clone());
                            }
                        }
                        GeneralName::IPAddress(bytes) => {
                            let ip_str = match bytes.len() {
                                4 => Some(
                                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                                        bytes[0], bytes[1], bytes[2], bytes[3],
                                    ))
                                    .to_string(),
                                ),
                                16 => <[u8; 16]>::try_from(*bytes).ok().map(|octets| {
                                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
                                        .to_string()
                                }),
                                _ => None,
                            };
                            if let Some(ip_str) = ip_str {
                                by_exact_san.entry(ip_str).or_insert_with(|| cert.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(SiteCertificates {
        fallback,
        by_host,
        by_exact_san,
        by_wildcard_san,
        certs: loaded.to_vec(),
    })
}

fn validate_certificate_validity(certificate: &CertifiedKey) -> Result<()> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.end_entity_cert()?.as_ref())
        .map_err(|error| anyhow!("invalid X.509 certificate: {error}"))?;
    if !parsed.validity().is_valid() {
        bail!("TLS certificate is expired or not yet valid");
    }
    Ok(())
}

fn certificate_host_match_score(certificate: &CertifiedKey, normalized_host: &str) -> Result<u8> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};

    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.end_entity_cert()?.as_ref())
        .map_err(|error| anyhow!("invalid X.509 certificate: {error}"))?;
    let ip_candidate = normalized_host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .ok();
    let mut best = 0u8;
    for extension in parsed.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
            for name in &san.general_names {
                let score = match name {
                    GeneralName::DNSName(pattern) if ip_candidate.is_none() => {
                        if pattern.eq_ignore_ascii_case(normalized_host) {
                            2
                        } else if dns_pattern_matches(pattern, normalized_host) {
                            1
                        } else {
                            0
                        }
                    }
                    GeneralName::IPAddress(address)
                        if ip_candidate.is_some_and(|ip| match ip {
                            std::net::IpAddr::V4(ip) => ip.octets().as_slice() == *address,
                            std::net::IpAddr::V6(ip) => ip.octets().as_slice() == *address,
                        }) =>
                    {
                        2
                    }
                    _ => 0,
                };
                best = best.max(score);
            }
        }
    }
    Ok(best)
}

async fn load_pem_pair_with_validity(
    cert: &Path,
    key: &Path,
    hosts: &[String],
) -> Result<(Arc<CertifiedKey>, CertificateValidity)> {
    let (certificate, private_key) = tokio::try_join!(tokio::fs::read(cert), tokio::fs::read(key))?;
    let certificate = parse_certified_key(&certificate, &private_key)?;
    let validity = validate_and_inspect_certificate(&certificate, hosts)?;
    Ok((certificate, validity))
}

#[derive(Clone, Copy, Debug)]
struct CertificateValidity {
    remaining: Duration,
    renew_before: Duration,
    not_after_unix: i64,
}

impl CertificateValidity {
    fn from_bounds(not_before: i64, not_after: i64, now: i64) -> Self {
        let total_secs = not_after.saturating_sub(not_before).max(0) as u64;
        let remaining_secs = not_after.saturating_sub(now).max(0) as u64;
        let renew_before_secs = (total_secs / 3).min(RENEW_BEFORE.as_secs());
        Self {
            remaining: Duration::from_secs(remaining_secs),
            renew_before: Duration::from_secs(renew_before_secs),
            not_after_unix: not_after,
        }
    }

    fn needs_renewal(self) -> bool {
        self.remaining <= self.renew_before
    }

    fn time_until_renewal(self) -> Duration {
        self.remaining.saturating_sub(self.renew_before)
    }
}

fn inspect_certificate_validity(certificate: &CertifiedKey) -> Result<CertificateValidity> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.end_entity_cert()?.as_ref())
        .map_err(|error| anyhow!("invalid X.509 certificate: {error}"))?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs() as i64;
    Ok(CertificateValidity::from_bounds(
        parsed.validity().not_before.to_datetime().unix_timestamp(),
        parsed.validity().not_after.to_datetime().unix_timestamp(),
        now,
    ))
}

fn validate_and_inspect_certificate(
    certificate: &CertifiedKey,
    hosts: &[String],
) -> Result<CertificateValidity> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.end_entity_cert()?.as_ref())
        .map_err(|error| anyhow!("invalid X.509 certificate: {error}"))?;
    if !parsed.validity().is_valid() {
        bail!("TLS certificate is expired or not yet valid");
    }
    parsed_certificate_covers_hosts(&parsed, hosts)?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs() as i64;
    Ok(CertificateValidity::from_bounds(
        parsed.validity().not_before.to_datetime().unix_timestamp(),
        parsed.validity().not_after.to_datetime().unix_timestamp(),
        now,
    ))
}

fn parsed_certificate_covers_hosts(
    certificate: &x509_parser::certificate::X509Certificate<'_>,
    hosts: &[String],
) -> Result<()> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};

    for host in hosts {
        let host = normalize_host(host);
        if host == "*" {
            continue;
        }
        let ip_candidate = host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .ok();
        let covered = certificate.extensions().iter().any(|extension| {
            matches!(extension.parsed_extension(), ParsedExtension::SubjectAlternativeName(san)
            if san.general_names.iter().any(|name| {
                if let Some(ip) = ip_candidate {
                    matches!(name, GeneralName::IPAddress(address) if match ip {
                        std::net::IpAddr::V4(v4) => v4.octets().as_slice() == *address,
                        std::net::IpAddr::V6(v6) => v6.octets().as_slice() == *address,
                    })
                } else {
                    matches!(name, GeneralName::DNSName(pattern) if dns_pattern_matches(pattern, &host))
                }
            }))
        });
        if !covered {
            bail!("certificate does not include host {host} in Subject Alternative Names");
        }
    }
    Ok(())
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some((first, rest)) = host.split_once('.') else {
            return false;
        };
        !first.is_empty() && rest.eq_ignore_ascii_case(suffix)
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}

fn identifier_allowed(hosts: &[String], identifier: &str) -> bool {
    let target = normalize_host(identifier);
    hosts.iter().any(|host| {
        let normalized = normalize_host(host);
        normalized == target || normalized.strip_prefix("*.") == Some(target.as_str())
    })
}

fn next_retry_backoff(current: Duration) -> Duration {
    (current * 2).min(MAX_RETRY_BACKOFF)
}

fn unpruned_canonical_hosts(hosts: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = hosts.iter().map(|host| normalize_host(host)).collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

fn canonical_hosts(hosts: &[String]) -> Vec<String> {
    let normalized = unpruned_canonical_hosts(hosts);
    let wildcards: Vec<String> = normalized
        .iter()
        .filter(|host| host.starts_with("*."))
        .cloned()
        .collect();
    if wildcards.is_empty() {
        return normalized;
    }
    normalized
        .into_iter()
        .filter(|host| {
            host.starts_with("*.")
                || !wildcards
                    .iter()
                    .any(|wildcard| dns_pattern_matches(wildcard, host))
        })
        .collect()
}

async fn create_secret_dir_all(base: &Path, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        tokio::fs::create_dir_all(base).await?;
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path).await?;
        let mode = std::fs::Permissions::from_mode(0o700);
        let mut current = path;
        loop {
            if current == base {
                break;
            }
            tokio::fs::set_permissions(current, mode.clone()).await?;
            match current.parent() {
                Some(parent) if parent.starts_with(base) => current = parent,
                _ => break,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = base;
        tokio::fs::create_dir_all(path).await?;
    }
    Ok(())
}

async fn write_atomic(path: &Path, contents: &[u8], secret: bool) -> Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    use tokio::io::AsyncWriteExt;

    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("could not generate a temporary filename"))?;
    let temporary = path.with_extension(format!("{}.tmp", hex_digest(&nonce)));
    let mut options = tokio::fs::OpenOptions::new();
    #[cfg(unix)]
    if secret {
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options
        .write(true)
        .create_new(true)
        .open(&temporary)
        .await?;
    let written = async {
        file.write_all(contents).await?;
        file.flush().await?;
        file.sync_all().await
    }
    .await;
    drop(file);
    let result = match written {
        Ok(()) => tokio::fs::rename(&temporary, path).await,
        Err(error) => Err(error),
    };
    if result.is_err() {
        let _ = tokio::fs::remove_file(&temporary).await;
    }
    result?;
    #[cfg(unix)]
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        tokio::fs::File::open(parent).await?.sync_all().await?;
    }
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 15)]));
    }
    result
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_host_cow(host: &str) -> Cow<'_, str> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SiteConfig;

    #[test]
    fn certificate_names_match_only_their_dns_labels() {
        assert!(dns_pattern_matches("example.com", "example.com"));
        assert!(dns_pattern_matches("EXAMPLE.com", "example.com"));
        assert!(dns_pattern_matches("*.example.com", "www.example.com"));
        assert!(!dns_pattern_matches("*.example.com", "example.com"));
        assert!(!dns_pattern_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_pattern_matches("example.com", "notexample.com"));
    }

    #[test]
    fn certificate_directory_is_normalized_sorted_and_length_bounded() {
        let store = CertificateStore::new(Arc::new(Config::default()), None);
        let first =
            store.certificate_directory(&["B.Example.COM.".to_owned(), "a.example.com".to_owned()]);
        let second =
            store.certificate_directory(&["a.example.com.".to_owned(), "b.example.com".to_owned()]);
        assert_eq!(first, second);

        let long_wildcard = format!("*.{}.example.com", "a".repeat(240));
        let dir = store.certificate_directory(&[long_wildcard]);
        let leaf = dir.file_name().unwrap().to_str().unwrap();
        assert!(leaf.len() <= 64 + 1 + 16);
    }

    #[test]
    fn proportional_renewal_window_supports_short_lived_certs() {
        let now = 1_700_000_000_i64;
        // 90-day cert with 40 days remaining -> no renewal (threshold 30 days)
        let cert90_fresh =
            CertificateValidity::from_bounds(now - 50 * 86400, now + 40 * 86400, now);
        assert_eq!(cert90_fresh.renew_before, Duration::from_secs(30 * 86400));
        assert!(!cert90_fresh.needs_renewal());

        // 90-day cert with 29 days remaining -> renew
        let cert90_due = CertificateValidity::from_bounds(now - 61 * 86400, now + 29 * 86400, now);
        assert!(cert90_due.needs_renewal());

        // 6-day shortlived cert with 4 days remaining -> no renewal (threshold 2 days)
        let cert6_fresh = CertificateValidity::from_bounds(now - 2 * 86400, now + 4 * 86400, now);
        assert_eq!(cert6_fresh.renew_before, Duration::from_secs(2 * 86400));
        assert!(!cert6_fresh.needs_renewal());

        // 6-day shortlived cert with 1 day remaining -> renew
        let cert6_due = CertificateValidity::from_bounds(now - 5 * 86400, now + 86400, now);
        assert!(cert6_due.needs_renewal());
    }

    #[test]
    fn bracketed_ipv6_hosts_pass_san_validation() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let generated = rcgen::generate_simple_self_signed(vec!["::1".to_owned()]).unwrap();
        let cert = parse_certified_key(
            generated.cert.pem().as_bytes(),
            generated.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        validate_and_inspect_certificate(&cert, &["[::1]".to_owned()]).unwrap();
        validate_and_inspect_certificate(&cert, &["::1".to_owned()]).unwrap();
    }

    #[test]
    fn dns01_identifier_allowlist_checks_configured_hosts() {
        let hosts = canonical_hosts(&["*.example.com".to_owned(), "api.example.net.".to_owned()]);
        assert!(identifier_allowed(&hosts, "example.com"));
        assert!(identifier_allowed(&hosts, "*.example.com"));
        assert!(identifier_allowed(&hosts, "API.EXAMPLE.NET."));
        assert!(!identifier_allowed(&hosts, "*.*.example.com"));
        assert!(!identifier_allowed(&hosts, "evil.org"));
        assert!(!identifier_allowed(&hosts, "other.example.com"));

        // Apex-only host must NOT accept wildcard identifier.
        let apex_only = canonical_hosts(&["example.com".to_owned()]);
        assert!(identifier_allowed(&apex_only, "example.com"));
        assert!(!identifier_allowed(&apex_only, "*.example.com"));
    }

    #[test]
    fn ip_hosts_only_match_ip_san_not_wildcard_dns_san() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let generated = rcgen::generate_simple_self_signed(vec!["*.0.0.1".to_owned()]).unwrap();
        let cert = parse_certified_key(
            generated.cert.pem().as_bytes(),
            generated.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert!(validate_and_inspect_certificate(&cert, &["127.0.0.1".to_owned()]).is_err());
    }

    #[tokio::test]
    async fn load_existing_falls_back_to_legacy_v052_certificate_directory() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-acme-legacy-{}", std::process::id()));
        let raw_hosts = vec!["www.example.test".to_owned(), "example.test".to_owned()];
        let config = Config {
            data_dir: root.clone(),
            sites: vec![SiteConfig {
                hosts: raw_hosts.clone(),
                tls: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let store = CertificateStore::new(Arc::new(config), None);
        let legacy_dir = store.legacy_certificate_directory(&raw_hosts);
        assert_ne!(legacy_dir, store.certificate_directory(&raw_hosts));
        create_secret_dir_all(&root, &legacy_dir).await.unwrap();
        let generated = rcgen::generate_simple_self_signed(raw_hosts.clone()).unwrap();
        let bundle = format!(
            "{}\n{}",
            generated.cert.pem(),
            generated.signing_key.serialize_pem()
        );
        write_atomic(&legacy_dir.join("bundle.pem"), bundle.as_bytes(), true)
            .await
            .unwrap();

        assert!(store.load_existing(&raw_hosts).await.is_some());
        store.provision(None).await.unwrap();
        assert!(!store.has_pending_http01());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn retry_backoff_respects_letsencrypt_hourly_limit() {
        let mut elapsed = Duration::ZERO;
        let mut backoff = INITIAL_RETRY_BACKOFF;
        let mut attempts_in_first_hour = 1; // initial attempt at t=0
        while elapsed < Duration::from_secs(3600) {
            elapsed += backoff;
            backoff = next_retry_backoff(backoff);
            if elapsed < Duration::from_secs(3600) {
                attempts_in_first_hour += 1;
            }
        }
        assert!(
            attempts_in_first_hour <= 5,
            "exceeded 5 failed attempts in 1 hour: {attempts_in_first_hour}"
        );
    }

    #[test]
    fn http_challenges_normalize_host_and_recover_from_poison() {
        let challenges = HttpChallenges::default();
        let guard = challenges
            .present("Example.COM.", "tok_123-ABC", "keyauth-val")
            .unwrap();
        assert_eq!(
            challenges.get("EXAMPLE.com.", "tok_123-ABC").as_deref(),
            Some("keyauth-val")
        );
        assert_eq!(challenges.get("other.com", "tok_123-ABC"), None);
        drop(guard);
        assert_eq!(challenges.get("example.com", "tok_123-ABC"), None);

        // Poison the RwLock and ensure present/get/Drop do not panic.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = challenges.0.write().unwrap();
            panic!("intentional poison");
        }));
        let guard = challenges
            .present("recovered.test", "tok_after_poison", "val")
            .unwrap();
        assert_eq!(
            challenges
                .get("recovered.test", "tok_after_poison")
                .as_deref(),
            Some("val")
        );
        drop(guard);
        assert_eq!(challenges.get("recovered.test", "tok_after_poison"), None);
    }

    #[test]
    fn sni_resolver_fallback_selection_for_ip_and_single_site() {
        let config = Config {
            sites: vec![
                SiteConfig {
                    hosts: vec!["[::1]".to_owned()],
                    tls: true,
                    ..Default::default()
                },
                SiteConfig {
                    hosts: vec!["*.example.test".to_owned()],
                    tls: true,
                    ..Default::default()
                },
                SiteConfig {
                    hosts: vec!["exact.example.test".to_owned()],
                    tls: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let store = CertificateStore::new(Arc::new(config.clone()), None);
        let certs = store.listener_certificates(config.https_addr);
        assert_eq!(certs.resolve_index(Some("exact.example.test")), Some(2));
        assert_eq!(certs.resolve_index(Some("EXACT.example.test.")), Some(2));
        assert_eq!(certs.resolve_index(Some("app.example.test")), Some(1));
        assert_eq!(certs.resolve_index(Some("a.b.example.test")), None);
        assert_eq!(certs.resolve_index(Some("unknown.test")), None);
        // SNI-less client falls back to IP-literal site.
        assert_eq!(certs.resolve_index(None), Some(0));

        // Multi-DNS-site listener with no IP host has no SNI-less fallback.
        let multi_dns = Config {
            sites: vec![
                SiteConfig {
                    hosts: vec!["one.test".to_owned()],
                    tls: true,
                    ..Default::default()
                },
                SiteConfig {
                    hosts: vec!["two.test".to_owned()],
                    tls: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let multi_store = CertificateStore::new(Arc::new(multi_dns.clone()), None);
        assert_eq!(
            multi_store
                .listener_certificates(multi_dns.https_addr)
                .resolve_index(None),
            None
        );

        // Single-site DNS listener allows SNI-less fallback.
        let single_dns = Config {
            sites: vec![SiteConfig {
                hosts: vec!["solo.test".to_owned()],
                tls: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let single_store = CertificateStore::new(Arc::new(single_dns.clone()), None);
        assert_eq!(
            single_store
                .listener_certificates(single_dns.https_addr)
                .resolve_index(None),
            Some(0)
        );

        assert_eq!(
            normalize_host_cow("example.test"),
            Cow::Borrowed("example.test")
        );
        assert_eq!(
            normalize_host_cow("Example.TEST."),
            Cow::Owned::<str>("example.test".to_owned())
        );
    }

    #[tokio::test]
    async fn has_pending_http01_skips_bootstrap_when_cached_certs_are_fresh() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-acme-pending-{}", std::process::id()));
        let mut config = Config {
            data_dir: root.clone(),
            ..Default::default()
        };
        config.sites = vec![SiteConfig {
            hosts: vec!["fresh.example.test".to_owned()],
            tls: true,
            ..Default::default()
        }];
        let store = CertificateStore::new(Arc::new(config), None);
        assert!(store.has_pending_http01());

        let generated =
            rcgen::generate_simple_self_signed(vec!["fresh.example.test".to_owned()]).unwrap();
        let dir = store.certificate_directory(&["fresh.example.test".to_owned()]);
        create_secret_dir_all(&root, &dir).await.unwrap();
        let bundle = format!(
            "{}\n{}",
            generated.cert.pem(),
            generated.signing_key.serialize_pem()
        );
        write_atomic(&dir.join("bundle.pem"), bundle.as_bytes(), true)
            .await
            .unwrap();

        store.provision(None).await.unwrap();
        assert!(!store.has_pending_http01());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn acquire_file_lock_cancels_promptly() {
        let root = std::env::temp_dir().join(format!("raddy-acme-lock-{}", std::process::id()));
        let lock_path = root.join("acme.lock");
        let _held = acquire_file_lock(&root, &lock_path, LockMode::Exclusive, None)
            .await
            .unwrap();
        let stop = CancellationToken::new();
        let cancel_handle = stop.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_handle.cancel();
        });
        let err = acquire_file_lock(&root, &lock_path, LockMode::Exclusive, Some(&stop))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"));
        drop(_held);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn certificate_cache_isolated_by_ca() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-acme-ca-{}", std::process::id()));
        let hosts = ["example.test".to_owned()];
        let production = CertificateStore::new(
            Arc::new(Config {
                data_dir: root.clone(),
                ..Default::default()
            }),
            None,
        );
        let staging = CertificateStore::new(
            Arc::new(Config {
                data_dir: root.clone(),
                acme_ca: "https://staging.example.test/directory".to_owned(),
                ..Default::default()
            }),
            None,
        );
        let dir = staging.certificate_directory(&hosts);
        create_secret_dir_all(&root, &dir).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
            let parent_mode = std::fs::metadata(dir.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700);
        }
        let certificate = rcgen::generate_simple_self_signed(hosts.to_vec()).unwrap();
        let bundle = format!(
            "{}\n{}",
            certificate.cert.pem(),
            certificate.signing_key.serialize_pem()
        );
        write_atomic(&dir.join("bundle.pem"), bundle.as_bytes(), true)
            .await
            .unwrap();
        assert!(staging.load_existing(&hosts).await.is_some());
        assert!(production.load_existing(&hosts).await.is_none());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn cleanup_recovers_journal_on_restart() {
        use http_body_util::Full;
        use hyper::{Response, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use serde_json::json;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let root = std::env::temp_dir().join(format!("raddy-acme-cleanup-{}", std::process::id()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut settings = crate::cloudflare::CloudflareConfig::new("a".repeat(40));
        settings.api_base = format!("http://{}", listener.local_addr().unwrap());
        settings.retries = 0;
        let deletes = Arc::new(AtomicUsize::new(0));
        let seen = deletes.clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let service = service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let seen = seen.clone();
                            async move {
                                let (success, result) = match (
                                    request.method().as_str(),
                                    request.uri().path(),
                                ) {
                                    ("GET", "/zones") => {
                                        (true, json!([{"id":"zone","name":"example.test"}]))
                                    }
                                    ("GET", "/zones/zone/dns_records") => (
                                        true,
                                        json!([
                                            {"id":"stale","type":"TXT","name":"_acme-challenge.example.test","content":"pending"},
                                            {"id":"other","type":"TXT","name":"_acme-challenge.example.test","content":"unrelated"}
                                        ]),
                                    ),
                                    ("DELETE", "/zones/zone/dns_records/stale") => (
                                        seen.fetch_add(1, Ordering::Relaxed) != 0,
                                        json!({"id":"stale"}),
                                    ),
                                    _ => (false, json!(null)),
                                };
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    bytes::Bytes::from(
                                        json!({"success":success,"result":result}).to_string(),
                                    ),
                                )))
                            }
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        let config = Arc::new(Config {
            data_dir: root.clone(),
            ..Default::default()
        });
        let store = CertificateStore::new(config.clone(), None);
        let path = store
            .remember_challenge(&PendingChallenge {
                provider: DnsChallengeProvider::Cloudflare,
                zone: "example.test".to_owned(),
                record: DnsRecord::txt("_acme-challenge.example.test", "pending"),
            })
            .await
            .unwrap();
        drop(store);
        let client = Arc::new(Cloudflare::new(settings).unwrap());
        let store = CertificateStore::new(config.clone(), Some(client.clone()));
        store.retry_cleanup(None).await;
        assert!(path.exists());
        drop(store);
        CertificateStore::new(config, Some(client))
            .retry_cleanup(None)
            .await;
        assert!(!path.exists());
        assert_eq!(deletes.load(Ordering::Relaxed), 2);
        server.abort();
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn mismatched_certificate_and_key_are_rejected() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let first = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let second = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let pem = first.cert.pem();
        assert!(
            parse_certified_key(
                pem.as_bytes(),
                second.signing_key.serialize_pem().as_bytes()
            )
            .is_err()
        );
        let bundle = format!("{pem}\n{}", first.signing_key.serialize_pem());
        let cert = parse_certified_key(bundle.as_bytes(), bundle.as_bytes()).unwrap();
        validate_and_inspect_certificate(&cert, &["example.test".to_owned()]).unwrap();
    }

    #[tokio::test]
    async fn secret_files_are_not_readable_by_others() {
        let directory = std::env::temp_dir().join(format!("raddy-acme-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("private_key.pem");
        let old_temp = path.with_extension("tmp");
        std::fs::write(&old_temp, b"stale").unwrap();
        write_atomic(&path, b"secret", true).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "private key must not be group or world readable"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        assert_eq!(std::fs::read(&old_temp).unwrap(), b"stale");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn public_files_keep_default_permissions() {
        let directory =
            std::env::temp_dir().join(format!("raddy-acme-public-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("certificate.pem");
        write_atomic(&path, b"public", false).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"public");
        std::fs::remove_dir_all(directory).unwrap();
    }

    static METRICS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn self_signed_with_days(hosts: &[&str], valid_days: i64) -> (String, String, i64) {
        let mut params = rcgen::CertificateParams::new(
            hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        let not_before = SystemTime::now() - Duration::from_secs(3600);
        let not_after = SystemTime::now() + Duration::from_secs((valid_days as u64) * 86_400);
        params.not_before = not_before.into();
        params.not_after = not_after.into();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let parsed = parse_certified_key(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let expected_not_after = inspect_certificate_validity(&parsed)
            .unwrap()
            .not_after_unix;
        (cert_pem, key_pem, expected_not_after)
    }

    #[tokio::test]
    async fn cert_expiry_metrics_update_on_pem_load_and_renewal() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!(
            "raddy-acme-metrics-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let (pem_cert_90, pem_key_90, pem_exp_90) =
            self_signed_with_days(&["pem.metrics.test"], 90);
        let (pem_cert_15, pem_key_15, pem_exp_15) =
            self_signed_with_days(&["pem.metrics.test"], 15);
        let pem_cert_90_path = root.join("pem90.crt");
        let pem_key_90_path = root.join("pem90.key");
        let pem_cert_15_path = root.join("pem15.crt");
        let pem_key_15_path = root.join("pem15.key");
        std::fs::write(&pem_cert_90_path, &pem_cert_90).unwrap();
        std::fs::write(&pem_key_90_path, &pem_key_90).unwrap();
        std::fs::write(&pem_cert_15_path, &pem_cert_15).unwrap();
        std::fs::write(&pem_key_15_path, &pem_key_15).unwrap();

        let (acme_cert_20, acme_key_20, acme_exp_20) =
            self_signed_with_days(&["acme.metrics.test"], 20);

        let config = Config {
            data_dir: root.clone(),
            sites: vec![
                SiteConfig {
                    hosts: vec!["PEM.METRICS.TEST.".to_owned()],
                    tls: true,
                    certificate_file: Some(pem_cert_90_path),
                    private_key_file: Some(pem_key_90_path),
                    ..Default::default()
                },
                // Same host on a secondary HTTPS port with an earlier expiry: snapshot must keep min!
                SiteConfig {
                    listen: Some("127.0.0.1:9443".parse().unwrap()),
                    hosts: vec!["pem.metrics.test".to_owned()],
                    tls: true,
                    certificate_file: Some(pem_cert_15_path),
                    private_key_file: Some(pem_key_15_path),
                    ..Default::default()
                },
                SiteConfig {
                    hosts: vec!["acme.metrics.test".to_owned()],
                    tls: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let store = CertificateStore::new(Arc::new(config), None);
        let acme_dir = store.certificate_directory(&["acme.metrics.test".to_owned()]);
        create_secret_dir_all(&root, &acme_dir).await.unwrap();
        let initial_bundle = format!("{acme_cert_20}\n{acme_key_20}");
        write_atomic(
            &acme_dir.join("bundle.pem"),
            initial_bundle.as_bytes(),
            true,
        )
        .await
        .unwrap();

        // 1) Initial provision loads PEM + cached ACME certs without clobbering global metrics
        //    before listener bindings commit; explicit publish_cert_expiries() exports deduplicated min expiries.
        let pre_provision_sentinel = vec![("pre.commit.test".to_owned(), 7_777_777_777_i64)];
        crate::metrics::global().set_cert_expiries(pre_provision_sentinel.clone());
        store.provision(None).await.unwrap();
        assert_eq!(
            crate::metrics::global().cert_expiries(),
            pre_provision_sentinel,
            "provision() must not overwrite global metrics before Runtime::apply commits"
        );
        let snapshot = store.cert_expiry_snapshot();
        assert_eq!(
            snapshot,
            vec![
                ("acme.metrics.test".to_owned(), acme_exp_20),
                ("pem.metrics.test".to_owned(), pem_exp_15),
            ]
        );
        assert!(pem_exp_15 < pem_exp_90);
        store.publish_cert_expiries();
        let prom = crate::metrics::global().render_prometheus();
        assert!(
            prom.contains("raddy_cert_expiry_seconds{host=\"acme.metrics.test\"}"),
            "{prom}"
        );
        assert!(
            prom.contains("raddy_cert_expiry_seconds{host=\"pem.metrics.test\"}"),
            "{prom}"
        );

        // 2) Simulate renewal replacing the cached ACME bundle with a fresh 120-day cert.
        let (acme_cert_120, acme_key_120, acme_exp_120) =
            self_signed_with_days(&["acme.metrics.test"], 120);
        assert!(acme_exp_120 > acme_exp_20);
        let renewed_bundle = format!("{acme_cert_120}\n{acme_key_120}");
        write_atomic(
            &acme_dir.join("bundle.pem"),
            renewed_bundle.as_bytes(),
            true,
        )
        .await
        .unwrap();

        let complete = store.refresh(true, None).await.unwrap();
        assert!(complete);
        let renewed_snapshot = store.cert_expiry_snapshot();
        assert_eq!(
            renewed_snapshot,
            vec![
                ("acme.metrics.test".to_owned(), acme_exp_120),
                ("pem.metrics.test".to_owned(), pem_exp_15),
            ]
        );
        assert_eq!(crate::metrics::global().cert_expiries(), renewed_snapshot);

        // 3) A cancelled old-generation renewal must NOT overwrite global cert expiry metrics.
        let sentinel = vec![("sentinel.newgen.test".to_owned(), 9_999_999_999_i64)];
        crate::metrics::global().set_cert_expiries(sentinel.clone());
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let _ = store.refresh(true, Some(&cancelled)).await.unwrap();
        assert_eq!(crate::metrics::global().cert_expiries(), sentinel);

        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn concurrent_refresh_partial_failure_cancels_siblings_and_cleans_up_dns01() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        use http_body_util::Full;
        use hyper::{Response, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use serde_json::json;
        use std::sync::Mutex as StdMutex;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!(
            "raddy-acme-partial-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deleted = Arc::new(StdMutex::new(Vec::<String>::new()));
        let deleted_bg = deleted.clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let deleted = deleted_bg.clone();
                tokio::spawn(async move {
                    let service = service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let deleted = deleted.clone();
                            async move {
                                let (status, success, result) = match (
                                    request.method().as_str(),
                                    request.uri().path(),
                                ) {
                                    ("GET", "/zones") => (
                                        hyper::StatusCode::OK,
                                        true,
                                        json!([{"id":"z1","name":"example.test","status":"active"}]),
                                    ),
                                    ("GET", "/zones/z1/dns_records") => (
                                        hyper::StatusCode::OK,
                                        true,
                                        json!([
                                            {"id":"rec-ok-1","type":"TXT","name":"_acme-challenge.a.example.test","content":"\"tok-a\""},
                                            {"id":"rec-ok-2","type":"TXT","name":"_acme-challenge.b.example.test","content":"\"tok-b\""},
                                            {"id":"rec-fail","type":"TXT","name":"_acme-challenge.c.example.test","content":"\"tok-c\""}
                                        ]),
                                    ),
                                    ("DELETE", "/zones/z1/dns_records/rec-ok-1") => {
                                        deleted.lock().unwrap().push("rec-ok-1".to_owned());
                                        (hyper::StatusCode::OK, true, json!({"id":"rec-ok-1"}))
                                    }
                                    ("DELETE", "/zones/z1/dns_records/rec-ok-2") => {
                                        deleted.lock().unwrap().push("rec-ok-2".to_owned());
                                        (hyper::StatusCode::OK, true, json!({"id":"rec-ok-2"}))
                                    }
                                    ("DELETE", "/zones/z1/dns_records/rec-fail") => {
                                        (hyper::StatusCode::FORBIDDEN, false, json!(null))
                                    }
                                    _ => (hyper::StatusCode::NOT_FOUND, false, json!(null)),
                                };
                                let body = if success {
                                    json!({"success": true, "errors": [], "result": result})
                                } else {
                                    json!({"success": false, "errors": [{"code": 10000, "message": "denied"}], "result": null})
                                };
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(Full::new(bytes::Bytes::from(body.to_string())))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });

        let mut cf_cfg = crate::cloudflare::CloudflareConfig::new("a".repeat(40));
        cf_cfg.api_base = format!("http://{addr}");
        cf_cfg.retries = 0;
        let cf = Arc::new(Cloudflare::new(cf_cfg).unwrap());

        // Site 0 has an invalid PEM path (fails immediately); Site 1 is an ACME DNS-01 site
        // whose exclusive per-cert lock we hold so it blocks until sibling_stop cancels it!
        let config = Config {
            data_dir: root.clone(),
            sites: vec![
                SiteConfig {
                    hosts: vec!["aaa-fail.example.test".to_owned()],
                    tls: true,
                    certificate_file: Some(root.join("missing.crt")),
                    private_key_file: Some(root.join("missing.key")),
                    ..Default::default()
                },
                SiteConfig {
                    hosts: vec!["zzz-sibling.example.test".to_owned()],
                    tls: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let store = CertificateStore::new(Arc::new(config), Some(cf));

        // Hold exclusive lock on sibling cert so it cannot progress until cancelled by sibling_stop.
        let sibling_lock_path =
            store.certificate_lock_path(&["zzz-sibling.example.test".to_owned()]);
        let _held_lock = acquire_file_lock(&root, &sibling_lock_path, LockMode::Exclusive, None)
            .await
            .unwrap();

        let sentinel = vec![("live.generation.test".to_owned(), 8_888_888_888_i64)];
        crate::metrics::global().set_cert_expiries(sentinel.clone());

        // Partial failure must cancel the blocked sibling promptly (well under 5s, vs 300s lock timeout)
        // and must NOT clobber the live generation's cert expiry metrics!
        let refresh_res = tokio::time::timeout(Duration::from_secs(5), store.refresh(false, None))
            .await
            .expect("sibling cancellation must unblock refresh promptly");
        assert!(refresh_res.is_err());
        assert_eq!(crate::metrics::global().cert_expiries(), sentinel);
        drop(_held_lock);

        // Verify concurrent DNS-01 cleanup deletes all succeeded records + journals
        // while keeping failed records' journal files for deferred recovery.
        let mut pending_batch = Vec::new();
        for (sub, tok) in [("a", "tok-a"), ("b", "tok-b"), ("c", "tok-c")] {
            let pending = PendingChallenge {
                provider: DnsChallengeProvider::Cloudflare,
                zone: "example.test".to_owned(),
                record: DnsRecord::txt(format!("_acme-challenge.{sub}.example.test"), tok),
            };
            let path = store.remember_challenge(&pending).await.unwrap();
            pending_batch.push((path, pending));
        }
        let path_a = pending_batch[0].0.clone();
        let path_b = pending_batch[1].0.clone();
        let path_c = pending_batch[2].0.clone();
        store.cleanup_dns_challenges(pending_batch).await;

        assert!(
            !path_a.exists(),
            "cleaned challenge A journal must be removed"
        );
        assert!(
            !path_b.exists(),
            "cleaned challenge B journal must be removed"
        );
        assert!(
            path_c.exists(),
            "failed challenge C journal must remain for retry_cleanup"
        );
        let mut got = deleted.lock().unwrap().clone();
        got.sort();
        assert_eq!(got, vec!["rec-ok-1", "rec-ok-2"]);

        server.abort();
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn hostup_cleanup_journal_roundtrip_and_legacy_compat() {
        use http_body_util::Full;
        use hyper::{Response, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Backwards-compatibility: legacy journal without `provider` defaults to Cloudflare.
        let legacy_json = r#"{"zone":"example.test","record":{"type":"TXT","name":"_acme-challenge.example.test","content":"old-tok","ttl":60}}"#;
        let legacy_parsed: PendingChallenge = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy_parsed.provider, DnsChallengeProvider::Cloudflare);
        assert_eq!(legacy_parsed.zone, "example.test");
        assert_eq!(legacy_parsed.record.content, "old-tok");

        // 2. HostUp journal round-trip + deferred retry_cleanup via HostUp API v2.
        let root = std::env::temp_dir().join(format!(
            "raddy-acme-hostup-cleanup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deletes = Arc::new(AtomicUsize::new(0));
        let seen = deletes.clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let service = service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let seen = seen.clone();
                            async move {
                                let (status, body) = match (
                                    request.method().as_str(),
                                    request.uri().path(),
                                ) {
                                    ("GET", "/api/v2/dns-zones") => (
                                        hyper::StatusCode::OK,
                                        json!({
                                            "data": [{"id": "hu-z1", "name": "example.test", "status": "active"}],
                                            "hasMore": false
                                        })
                                        .to_string(),
                                    ),
                                    ("GET", "/api/v2/dns-zones/hu-z1/records") => (
                                        hyper::StatusCode::OK,
                                        json!({
                                            "zone": {"id": "hu-z1", "name": "example.test"},
                                            "records": [
                                                {"id": "rec-hu-1", "type": "TXT", "name": "_acme-challenge.example.test", "value": "hostup-tok", "ttl": 60},
                                                {"id": "rec-other", "type": "TXT", "name": "_acme-challenge.example.test", "value": "keep-me", "ttl": 60}
                                            ]
                                        })
                                        .to_string(),
                                    ),
                                    ("DELETE", "/api/v2/dns-zones/hu-z1/records/rec-hu-1") => {
                                        if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                                            (
                                                hyper::StatusCode::INTERNAL_SERVER_ERROR,
                                                json!({"status": 500, "title": "Transient"}).to_string(),
                                            )
                                        } else {
                                            (hyper::StatusCode::NO_CONTENT, String::new())
                                        }
                                    }
                                    _ => (hyper::StatusCode::NOT_FOUND, "{}".to_owned()),
                                };
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(Full::new(bytes::Bytes::from(body)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });

        let mut config = Config {
            data_dir: root.clone(),
            ..Default::default()
        };
        config.hostup.api_token = "hu-test-secret".to_owned();
        config.hostup.api_base = Some(format!("http://{addr}/api/v2"));
        config.hostup.retries = 0;
        let config = Arc::new(config);

        let store = CertificateStore::new(config.clone(), None);
        let pending = PendingChallenge {
            provider: DnsChallengeProvider::Hostup,
            zone: "example.test".to_owned(),
            record: DnsRecord::txt("_acme-challenge.example.test", "hostup-tok"),
        };
        let serialized = serde_json::to_string(&pending).unwrap();
        assert!(serialized.contains("\"provider\":\"hostup\""));
        let path = store.remember_challenge(&pending).await.unwrap();

        // Also leave a Cloudflare journal entry behind; HostUp-only store must leave it untouched.
        let cf_path = store
            .remember_challenge(&PendingChallenge {
                provider: DnsChallengeProvider::Cloudflare,
                zone: "cf.test".to_owned(),
                record: DnsRecord::txt("_acme-challenge.cf.test", "cf-tok"),
            })
            .await
            .unwrap();

        // First retry_cleanup sees 500 -> keeps HostUp journal file.
        store.retry_cleanup(None).await;
        assert!(path.exists());
        assert!(cf_path.exists());

        // Second retry_cleanup succeeds -> removes HostUp journal, leaves Cloudflare journal intact.
        store.retry_cleanup(None).await;
        assert!(!path.exists());
        assert!(cf_path.exists());
        assert_eq!(deletes.load(Ordering::Relaxed), 2);

        server.abort();
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[test]
    fn mixed_provider_dispatch_distinguishes_cloudflare_hostup_and_http01() {
        let mut config = Config::default();
        config.hostup.api_token = "hu-token".to_owned();
        config.sites = vec![
            SiteConfig {
                hosts: vec!["hu.example.test".to_owned()],
                tls: true,
                dns_provider: Some(DnsChallengeProvider::Hostup),
                ..Default::default()
            },
            SiteConfig {
                hosts: vec!["cf.example.test".to_owned()],
                tls: true,
                dns_provider: Some(DnsChallengeProvider::Cloudflare),
                ..Default::default()
            },
        ];
        let store = CertificateStore::new(Arc::new(config), None);
        assert_eq!(
            store.site_dns_provider(&store.config.sites[0]),
            Some(DnsChallengeProvider::Hostup)
        );
        assert_eq!(
            store.site_dns_provider(&store.config.sites[1]),
            Some(DnsChallengeProvider::Cloudflare)
        );
        assert!(!store.needs_http01());
        assert!(!store.has_pending_http01());
    }

    #[tokio::test]
    async fn retry_cleanup_with_hostup_env_does_not_hijack_http01_sites() {
        let root = std::env::temp_dir().join(format!(
            "raddy-acme-http01-no-hijack-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let mut config = Config {
            data_dir: root.clone(),
            ..Default::default()
        };
        // Point api_token_env at CARGO_PKG_NAME (always set to "raddy" during cargo test)
        // while leaving inline hostup.api_token empty and site 0 on HTTP-01.
        config.hostup.api_token_env = "CARGO_PKG_NAME".to_owned();
        config.sites = vec![
            SiteConfig {
                hosts: vec!["http01.example.test".to_owned()],
                tls: true,
                ..Default::default()
            },
            SiteConfig {
                hosts: vec!["hostup.example.test".to_owned()],
                tls: true,
                dns_provider: Some(DnsChallengeProvider::Hostup),
                ..Default::default()
            },
        ];

        let store = CertificateStore::new(Arc::new(config), None);
        assert_eq!(store.site_dns_provider(&store.config.sites[0]), None);
        assert_eq!(
            store.site_dns_provider(&store.config.sites[1]),
            Some(DnsChallengeProvider::Hostup)
        );
        assert!(store.needs_http01());
        assert!(store.has_pending_http01());

        // Explicitly trigger lazy HostUp client init from the env var (and also run retry_cleanup).
        assert!(
            store.hostup_client().await.unwrap().is_some(),
            "hostup_client should initialize when env token is present"
        );
        store.retry_cleanup(None).await;

        // Site 0 MUST remain HTTP-01 (not hijacked into HostUp DNS-01).
        assert_eq!(store.site_dns_provider(&store.config.sites[0]), None);
        assert_eq!(
            store.site_dns_provider(&store.config.sites[1]),
            Some(DnsChallengeProvider::Hostup)
        );
        assert!(store.needs_http01());
        assert!(store.has_pending_http01());

        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[test]
    fn ensure_fqdn_appends_trailing_dot_idempotently() {
        assert_eq!(ensure_fqdn("example.com"), "example.com.");
        assert_eq!(ensure_fqdn("example.com."), "example.com.");
        assert_eq!(
            ensure_fqdn("_acme-challenge.example.com"),
            "_acme-challenge.example.com."
        );
        assert_eq!(ensure_fqdn(""), "");
    }

    #[tokio::test]
    async fn retry_cleanup_skips_exclusive_lock_when_empty_and_provision_honors_cancel() {
        let root = std::env::temp_dir().join(format!(
            "raddy-acme-fast-cleanup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let mut config = Config {
            data_dir: root.clone(),
            ..Default::default()
        };
        config.hostup.api_token = "hu-lock-skip-token".to_owned();
        let store = CertificateStore::new(Arc::new(config), None);

        // Hold exclusive acme.lock; retry_cleanup must skip locking when acme-cleanup/ is absent.
        let lock_path = root.join("acme.lock");
        let _held = acquire_file_lock(&root, &lock_path, LockMode::Exclusive, None)
            .await
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "lock file must be created with 0600 permissions"
            );
        }
        tokio::time::timeout(Duration::from_secs(2), store.retry_cleanup(None))
            .await
            .expect("retry_cleanup must not block on acme.lock when cleanup dir is absent");

        // provision(Some(&cancelled)) returns cancelled promptly.
        let stop = CancellationToken::new();
        stop.cancel();
        let err = store.provision(Some(&stop)).await.unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");

        drop(_held);
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn multiple_tls_certificates_per_site_resolve_by_sni_and_prefer_exact_over_wildcard() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-multi-tls-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let write_cert =
            |name: &str, sans: &[&str], days: i64| -> (PathBuf, PathBuf, Vec<u8>, i64) {
                let (cert_pem, key_pem, exp) = self_signed_with_days(sans, days);
                let cert_path = dir.join(format!("{name}.crt"));
                let key_path = dir.join(format!("{name}.key"));
                std::fs::write(&cert_path, &cert_pem).unwrap();
                std::fs::write(&key_path, &key_pem).unwrap();
                let parsed = parse_certified_key(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
                (
                    cert_path,
                    key_path,
                    parsed.end_entity_cert().unwrap().as_ref().to_vec(),
                    exp,
                )
            };

        let (wild_crt, wild_key, wild_der, wild_exp) = write_cert("wild", &["*.example.test"], 90);
        let (a_crt, a_key, a_der, a_exp) = write_cert("a", &["a.example.test"], 15);
        let (b_crt, b_key, b_der, b_exp) = write_cert("b", &["b.other.test"], 45);

        let cfg = crate::caddyfile::parse(&format!(
            "a.example.test, *.example.test, b.other.test {{\n\
             tls {} {}\n\
             tls {} {}\n\
             tls {} {}\n\
             respond ok\n\
             }}",
            wild_crt.display(),
            wild_key.display(),
            a_crt.display(),
            a_key.display(),
            b_crt.display(),
            b_key.display(),
        ))
        .unwrap();

        validate_configured_certificates(&cfg).await.unwrap();
        let store = CertificateStore::new(Arc::new(cfg.clone()), None);
        store.provision(None).await.unwrap();

        let site_certs = read_lock(&store.certificates[0]).clone().unwrap();
        assert_eq!(
            site_certs
                .resolve(Some("a.example.test"), Some("a.example.test"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            a_der.as_slice()
        );
        assert_eq!(
            site_certs
                .resolve(Some("a.example.test"), Some("*.example.test"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            a_der.as_slice()
        );
        assert_eq!(
            site_certs
                .resolve(Some("sub.example.test"), Some("*.example.test"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            wild_der.as_slice()
        );
        assert_eq!(
            site_certs
                .resolve(Some("b.other.test"), Some("b.other.test"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            b_der.as_slice()
        );
        // SNI-less handshake falls back to first configured cert (wild).
        assert_eq!(
            site_certs
                .resolve(None, None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            wild_der.as_slice()
        );

        // cert_expiry_snapshot covers all certs for each site host (earliest per host).
        let snap = store.cert_expiry_snapshot();
        assert_eq!(
            snap,
            vec![
                ("*.example.test".to_owned(), wild_exp),
                ("a.example.test".to_owned(), a_exp),
                ("b.other.test".to_owned(), b_exp),
            ]
        );

        let missing_cfg = crate::caddyfile::parse(&format!(
            "a.example.test, missing.test {{\n\
             tls {} {}\n\
             tls {} {}\n\
             respond ok\n\
             }}",
            a_crt.display(),
            a_key.display(),
            b_crt.display(),
            b_key.display(),
        ))
        .unwrap();
        let err = validate_configured_certificates(&missing_cfg)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("missing.test") || err.contains("invalid configured certificate"),
            "{err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn catchall_multi_tls_selects_non_first_wildcard_and_exports_exact_san_expiries() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-multi-tls-catchall-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let write_cert =
            |name: &str, sans: &[&str], days: i64| -> (PathBuf, PathBuf, Vec<u8>, i64) {
                let (cert_pem, key_pem, exp) = self_signed_with_days(sans, days);
                let cert_path = dir.join(format!("{name}.crt"));
                let key_path = dir.join(format!("{name}.key"));
                std::fs::write(&cert_path, &cert_pem).unwrap();
                std::fs::write(&key_path, &key_pem).unwrap();
                let parsed = parse_certified_key(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
                (
                    cert_path,
                    key_path,
                    parsed.end_entity_cert().unwrap().as_ref().to_vec(),
                    exp,
                )
            };

        let (a_wild_crt, a_wild_key, a_wild_der, a_wild_exp) =
            write_cert("a-wild", &["*.a.example.test"], 90);
        let (b_wild_crt, b_wild_key, b_wild_der, b_wild_exp) =
            write_cert("b-wild", &["*.b.example.test"], 30);
        let (api_crt, api_key, api_der, api_exp) = write_cert("api-b", &["api.b.example.test"], 5);

        let cfg = crate::caddyfile::parse(&format!(
            "https://* {{\n\
             tls {} {}\n\
             tls {} {}\n\
             tls {} {}\n\
             respond ok\n\
             }}",
            a_wild_crt.display(),
            a_wild_key.display(),
            b_wild_crt.display(),
            b_wild_key.display(),
            api_crt.display(),
            api_key.display(),
        ))
        .unwrap();

        validate_configured_certificates(&cfg).await.unwrap();
        let store = CertificateStore::new(Arc::new(cfg.clone()), None);
        store.provision(None).await.unwrap();

        let site_certs = read_lock(&store.certificates[0]).clone().unwrap();
        // HIGH-14: Second wildcard SAN cert is selected for single-label match.
        assert_eq!(
            site_certs
                .resolve(Some("app.b.example.test"), Some("*"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            b_wild_der.as_slice()
        );
        // Exact SAN takes priority over wildcard SAN.
        assert_eq!(
            site_certs
                .resolve(Some("api.b.example.test"), Some("*"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            api_der.as_slice()
        );
        // Multi-label subdomain does NOT match single-label wildcard SAN; falls back to loaded[0].
        assert_eq!(
            site_certs
                .resolve(Some("deep.app.b.example.test"), Some("*"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            a_wild_der.as_slice()
        );
        // Apex does NOT match wildcard SAN; falls back to loaded[0].
        assert_eq!(
            site_certs
                .resolve(Some("b.example.test"), Some("*"))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            a_wild_der.as_slice()
        );

        // MED-18: Wildcard site with exact-SAN cert must export exact-SAN expiry in snapshot.
        let wild_site_cfg = crate::caddyfile::parse(&format!(
            "*.b.example.test {{\n\
             tls {} {}\n\
             tls {} {}\n\
             respond ok\n\
             }}",
            b_wild_crt.display(),
            b_wild_key.display(),
            api_crt.display(),
            api_key.display(),
        ))
        .unwrap();
        let wild_store = CertificateStore::new(Arc::new(wild_site_cfg), None);
        wild_store.provision(None).await.unwrap();
        let snap = wild_store.cert_expiry_snapshot();
        assert_eq!(
            snap,
            vec![
                ("*.b.example.test".to_owned(), b_wild_exp),
                ("api.b.example.test".to_owned(), api_exp),
            ]
        );
        assert!(api_exp < b_wild_exp && b_wild_exp < a_wild_exp);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn l4_tls_resolver_fallback_alpn_and_cert_expiry_merging() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-l4-tls-m01-m06-m07-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let write_cert =
            |name: &str, sans: &[&str], days: i64| -> (PathBuf, PathBuf, Vec<u8>, i64) {
                let (cert_pem, key_pem, exp) = self_signed_with_days(sans, days);
                let cert_path = dir.join(format!("{name}.crt"));
                let key_path = dir.join(format!("{name}.key"));
                std::fs::write(&cert_path, &cert_pem).unwrap();
                std::fs::write(&key_path, &key_pem).unwrap();
                let parsed = parse_certified_key(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
                (
                    cert_path,
                    key_path,
                    parsed.end_entity_cert().unwrap().as_ref().to_vec(),
                    exp,
                )
            };

        let (a_crt, a_key, a_der, a_exp) = write_cert("a", &["a.example.test"], 90);
        let (def_crt, def_key, def_der, def_exp) =
            write_cert("default", &["default.example.test"], 20);
        let (web_crt, web_key, _web_der, web_exp) = write_cert("web", &["web.example.test"], 45);

        // M-07: Declaring SNI block before catch-all tcp://:443 must still select tcp://:443's cert as fallback.
        let cfg = crate::caddyfile::parse(&format!(
            "tls://a.example.test:443 {{\n\
             tls {} {}\n\
             tls_alpn custom/1\n\
             proxy 127.0.0.1:8081\n\
             }}\n\
             tcp://:443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:8080\n\
             }}\n\
             https://web.example.test:8443 {{\n\
             tls {} {}\n\
             respond ok\n\
             }}",
            a_crt.display(),
            a_key.display(),
            def_crt.display(),
            def_key.display(),
            web_crt.display(),
            web_key.display(),
        ))
        .unwrap();

        let stream = &cfg.streams[0];
        let hosts: Vec<String> = stream
            .routes
            .iter()
            .filter_map(|r| r.sni.clone())
            .filter(|s| s != "*")
            .collect();
        let resolver = load_static_cert_resolver(&stream.certificates, &hosts)
            .await
            .unwrap();

        assert_eq!(
            resolver
                .0
                .resolve(None, None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            def_der.as_slice(),
            "missing SNI must resolve to catch-all default cert"
        );
        assert_eq!(
            resolver
                .0
                .resolve(Some("unknown.example.test"), None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            def_der.as_slice(),
            "unknown SNI must resolve to catch-all default cert"
        );
        assert_eq!(
            resolver
                .0
                .resolve(Some("a.example.test"), None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            a_der.as_slice(),
            "matching SNI must resolve to its SAN cert"
        );

        // M-07 explicit fallback_index API also selects the requested fallback cert.
        let pairs = vec![
            CertificateFilePair {
                certificate_file: a_crt,
                private_key_file: a_key,
            },
            CertificateFilePair {
                certificate_file: def_crt,
                private_key_file: def_key,
            },
        ];
        let explicit_fallback = load_static_cert_resolver_with_fallback(&pairs, &hosts, 1)
            .await
            .unwrap();
        assert_eq!(
            explicit_fallback
                .0
                .resolve(Some("unknown.example.test"), None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            def_der.as_slice()
        );
        assert_eq!(
            explicit_fallback
                .0
                .resolve(Some("a.example.test"), None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref(),
            a_der.as_slice()
        );

        // M-01: Multiple acceptors with distinct ALPN lists share one Arc<StaticCertResolver>.
        let _acc_custom =
            build_stream_tls_acceptor_with_alpn(resolver.clone(), &cfg, &["custom/1".to_owned()])
                .unwrap();
        let _acc_empty = build_stream_tls_acceptor_with_alpn(resolver.clone(), &cfg, &[]).unwrap();

        // M-06: StaticCertResolver exports expiry entries and CertificateStore merges & preserves them.
        let l4_expiries = resolver.cert_expiry_entries();
        assert_eq!(
            l4_expiries,
            vec![
                ("a.example.test".to_owned(), a_exp),
                ("default.example.test".to_owned(), def_exp),
            ]
        );

        let store = CertificateStore::new(Arc::new(cfg), None);
        store.provision(None).await.unwrap();
        store.set_extra_cert_expiries(l4_expiries);
        store.publish_cert_expiries();
        let merged_snap = store.cert_expiry_snapshot();
        assert_eq!(
            merged_snap,
            vec![
                ("a.example.test".to_owned(), a_exp),
                ("default.example.test".to_owned(), def_exp),
                ("web.example.test".to_owned(), web_exp),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn l4_stream_acme_cache_load_hot_swap_wildcard_precedence_and_expiry_metrics() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-l4-stream-acme-unit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Static certificate for exact `special.wild.example.test` (must win over `*.wild.example.test` ACME wildcard!).
        let (static_pem, static_key, static_exp) =
            self_signed_with_days(&["special.wild.example.test"], 45);
        let static_crt_path = dir.join("special.crt");
        let static_key_path = dir.join("special.key");
        std::fs::write(&static_crt_path, &static_pem).unwrap();
        std::fs::write(&static_key_path, &static_key).unwrap();
        let static_der = parse_certified_key(static_pem.as_bytes(), static_key.as_bytes())
            .unwrap()
            .end_entity_cert()
            .unwrap()
            .as_ref()
            .to_vec();

        let cf_token = "0123456789abcdef0123456789abcdef01234567";
        let mut cfg = crate::caddyfile::parse(&format!(
            "tls://vless.example.test:18443 {{\n\
             tls acme\n\
             tls_alpn h2\n\
             proxy 127.0.0.1:9001\n\
             }}\n\
             tls://*.wild.example.test:18443 {{\n\
             tls {{\n\
                 dns cloudflare {cf_token}\n\
             }}\n\
             proxy 127.0.0.1:9002\n\
             }}\n\
             tls://special.wild.example.test:18443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:9003\n\
             }}",
            static_crt_path.display(),
            static_key_path.display(),
        ))
        .unwrap();
        cfg.data_dir = dir.join("data");
        cfg.validate().unwrap();
        validate_configured_certificates(&cfg).await.unwrap();

        // First verify pure HTTP-01 L4 stream (`needs_http01` + `has_pending_http01` before cache seed).
        let mut http01_cfg = crate::caddyfile::parse(
            "tls://http01-only.example.test:18442 {\n\
             tls acme\n\
             proxy 127.0.0.1:9001\n\
             }",
        )
        .unwrap();
        http01_cfg.data_dir = dir.join("data-http01");
        let http01_store = CertificateStore::new(Arc::new(http01_cfg), None);
        assert!(http01_store.needs_http01());
        assert!(http01_store.has_pending_http01());
        // Cold-boot `provision()` on HTTP-01 defers issuance to `spawn_renewals` until port 80 is live.
        http01_store.provision(None).await.unwrap();
        assert!(http01_store.has_pending_http01());

        let cfg_arc = Arc::new(cfg.clone());
        let store = CertificateStore::new(cfg_arc.clone(), None);
        // With `cloudflare.api_token` configured, ACME routes promote to DNS-01 (no HTTP-01 needed).
        assert!(!store.needs_http01());

        // Pre-seed cached bundles on disk for `vless.example.test` (expiring in 60d) and `*.wild.example.test` (75d).
        let seed_bundle = |store: &CertificateStore, host: &str, days: i64| -> (Vec<u8>, i64) {
            let (cert_pem, key_pem, exp) = self_signed_with_days(&[host], days);
            let parsed = parse_certified_key(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
            let der = parsed.end_entity_cert().unwrap().as_ref().to_vec();
            let cert_dir = store.certificate_directory(&[host.to_owned()]);
            std::fs::create_dir_all(&cert_dir).unwrap();
            std::fs::write(
                cert_dir.join("bundle.pem"),
                format!("{cert_pem}\n{key_pem}"),
            )
            .unwrap();
            (der, exp)
        };
        let (vless_der_v1, vless_exp_v1) = seed_bundle(&store, "vless.example.test", 60);
        let (wild_der, wild_exp) = seed_bundle(&store, "*.wild.example.test", 75);

        store.provision(None).await.unwrap();
        assert!(!store.has_pending_http01());

        let stream = &cfg.streams[0];
        let static_hosts: Vec<String> = stream
            .routes
            .iter()
            .filter(|r| !stream.route_uses_acme(r))
            .filter_map(|r| r.sni.clone())
            .collect();
        assert_eq!(static_hosts, vec!["special.wild.example.test"]);
        let static_resolver = load_static_cert_resolver(&stream.certificates, &static_hosts)
            .await
            .unwrap();
        store.set_extra_cert_expiries(static_resolver.cert_expiry_entries());
        store.publish_cert_expiries();

        assert_eq!(
            store.cert_expiry_snapshot(),
            vec![
                ("*.wild.example.test".to_owned(), wild_exp),
                ("special.wild.example.test".to_owned(), static_exp),
                ("vless.example.test".to_owned(), vless_exp_v1),
            ]
        );

        let resolver = Arc::new(StreamCertResolver::new(
            stream,
            store.clone(),
            Some(static_resolver),
            None,
        ));
        let acceptor = build_stream_tls_acceptor_with_alpn(
            resolver,
            &cfg,
            &["h2".to_owned(), "http/1.1".to_owned()],
        )
        .unwrap();

        // Spin up a local TLS listener using `acceptor` to test real rustls handshakes AND
        // verify hot renewal swaps the certificate on new handshakes while an existing TLS
        // stream stays alive uninterrupted!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = [0u8; 4];
                        while tls.read_exact(&mut buf).await.is_ok() {
                            if tls.write_all(&buf).await.is_err() {
                                break;
                            }
                            let _ = tls.flush().await;
                        }
                    }
                });
            }
        });

        #[derive(Debug)]
        struct AcceptAnyCert;
        impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
            {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let mut client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        client_cfg.resumption = rustls::client::Resumption::disabled();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let connect_sni = |sni: &'static str| {
            let connector = connector.clone();
            async move {
                let tcp = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                let sn = rustls::pki_types::ServerName::try_from(sni).unwrap();
                connector.connect(sn, tcp).await.unwrap()
            }
        };

        // 1) Open a persistent L4 TLS connection to `vless.example.test` (must get `vless_der_v1`).
        let mut persistent_vless = connect_sni("VLESS.EXAMPLE.TEST").await;
        assert_eq!(
            persistent_vless.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
            vless_der_v1.as_slice()
        );
        assert_eq!(
            persistent_vless.get_ref().1.alpn_protocol(),
            Some(&b"h2"[..])
        );
        persistent_vless.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        persistent_vless.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        // 2) Wildcard `app.wild.example.test` gets `wild_der`, while exact `special.wild.example.test`
        // gets `static_der` (exact static SAN beats wildcard ACME!).
        let wild_tls = connect_sni("app.wild.example.test").await;
        assert_eq!(
            wild_tls.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
            wild_der.as_slice()
        );
        let special_tls = connect_sni("special.wild.example.test").await;
        assert_eq!(
            special_tls.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
            static_der.as_slice()
        );

        // 3) Hot certificate rotation in `CertificateStore`: write renewed 90-day bundle for
        // `vless.example.test` and run `store.refresh(true, None)`. New handshakes immediately
        // serve `vless_der_v2` AND expiry metrics update, while `persistent_vless` keeps streaming!
        let (vless_der_v2, vless_exp_v2) = seed_bundle(&store, "vless.example.test", 90);
        assert_ne!(vless_der_v1, vless_der_v2);
        assert!(vless_exp_v2 > vless_exp_v1);
        store.refresh(true, None).await.unwrap();

        let rotated_vless = connect_sni("vless.example.test").await;
        assert_eq!(
            rotated_vless.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
            vless_der_v2.as_slice()
        );
        assert!(
            store
                .cert_expiry_snapshot()
                .contains(&("vless.example.test".to_owned(), vless_exp_v2))
        );

        // Persistent stream opened before renewal continues transferring bytes cleanly!
        persistent_vless.write_all(b"pong").await.unwrap();
        persistent_vless.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");

        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn acme_wildcard_redundant_subdomain_deduplication_cache_reuse_and_san_coverage() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();

        // 1. Single-label subdomains covered by `*.eu4.flow.gripe` are pruned from ACME order hosts,
        // while apex `eu4.flow.gripe` and multi-label `a.b.eu4.flow.gripe` remain intact!
        assert_eq!(
            canonical_hosts(&[
                "*.eu4.flow.gripe".to_owned(),
                "test.eu4.flow.gripe".to_owned(),
                "API.EU4.FLOW.GRIPE.".to_owned(),
            ]),
            vec!["*.eu4.flow.gripe".to_owned()]
        );
        assert_eq!(
            canonical_hosts(&[
                "test.eu4.flow.gripe".to_owned(),
                "*.eu4.flow.gripe".to_owned(),
                "eu4.flow.gripe".to_owned(),
                "a.b.eu4.flow.gripe".to_owned(),
            ]),
            vec![
                "*.eu4.flow.gripe".to_owned(),
                "a.b.eu4.flow.gripe".to_owned(),
                "eu4.flow.gripe".to_owned(),
            ]
        );
        // Nested wildcards (`*.eu4.flow.gripe` + `*.sub.eu4.flow.gripe`) preserve both wildcards
        // while pruning single-label children of each.
        assert_eq!(
            canonical_hosts(&[
                "*.eu4.flow.gripe".to_owned(),
                "*.sub.eu4.flow.gripe".to_owned(),
                "x.sub.eu4.flow.gripe".to_owned(),
                "sub.eu4.flow.gripe".to_owned(),
            ]),
            vec![
                "*.eu4.flow.gripe".to_owned(),
                "*.sub.eu4.flow.gripe".to_owned(),
            ]
        );

        // 2. Config::validate() still requires DNS-01 whenever the host list includes a wildcard.
        let missing_dns = crate::caddyfile::parse(
            "https://*.eu4.flow.gripe:9443, https://test.eu4.flow.gripe:9443 {\n    respond ok\n}",
        );
        assert!(
            missing_dns.is_err(),
            "wildcard + redundant subdomain without DNS-01 provider must still fail validation"
        );

        // 3. Cached `["*.eu4.flow.gripe"]` certificate on disk is reused by a site listing
        // `["*.eu4.flow.gripe", "test.eu4.flow.gripe"]`, SAN verification passes, and
        // `ListenerCertificates` resolves SNI `test.eu4.flow.gripe` & `other.eu4.flow.gripe`!
        let dir = std::env::temp_dir().join(format!(
            "raddy-wildcard-dedup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cf_token = "0123456789abcdef0123456789abcdef01234567";
        let mut cfg = crate::caddyfile::parse(&format!(
            "{{\n    cloudflare {cf_token}\n}}\n\
             https://*.eu4.flow.gripe:19443, https://test.eu4.flow.gripe:19443 {{\n\
                 respond \"ok\"\n\
             }}\n\
             *.eu4.flow.gripe {{\n\
                 respond \"main\"\n\
             }}"
        ))
        .unwrap();
        cfg.data_dir = dir.join("data");
        cfg.validate().unwrap();

        let store = CertificateStore::new(Arc::new(cfg), None);
        let wild_only_dir = store.certificate_directory(&["*.eu4.flow.gripe".to_owned()]);
        let combined_dir = store.certificate_directory(&[
            "*.eu4.flow.gripe".to_owned(),
            "test.eu4.flow.gripe".to_owned(),
        ]);
        assert_eq!(
            wild_only_dir, combined_dir,
            "wildcard + redundant subdomain must map to the exact same cache directory as wildcard alone"
        );

        let (cert_pem, key_pem, _exp) = self_signed_with_days(&["*.eu4.flow.gripe"], 75);
        let parsed_wild = parse_certified_key(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        validate_and_inspect_certificate(
            &parsed_wild,
            &[
                "*.eu4.flow.gripe".to_owned(),
                "test.eu4.flow.gripe".to_owned(),
            ],
        )
        .expect("wildcard SAN cert must cover [*.eu4.flow.gripe, test.eu4.flow.gripe]");

        std::fs::create_dir_all(&wild_only_dir).unwrap();
        std::fs::write(
            wild_only_dir.join("bundle.pem"),
            format!("{cert_pem}\n{key_pem}"),
        )
        .unwrap();

        // `provision` succeeds completely offline by reusing the cached `*.eu4.flow.gripe` bundle
        // for BOTH `sites[0]` (`*.eu4.flow.gripe, test.eu4.flow.gripe`) and `sites[1]` (`*.eu4.flow.gripe`)!
        store.provision(None).await.unwrap();
        assert!(!store.any_automatic_cert_needs_renewal());

        let listener_19443 = store.listener_certificates("0.0.0.0:19443".parse().unwrap());
        assert_eq!(
            listener_19443.resolve_index(Some("test.eu4.flow.gripe")),
            Some(0)
        );
        assert_eq!(
            listener_19443.resolve_index(Some("other.eu4.flow.gripe")),
            Some(0)
        );
        assert_eq!(listener_19443.resolve_index(Some("eu4.flow.gripe")), None);

        let site0_certs = read_lock(&store.certificates[0]).clone().unwrap();
        assert!(
            site0_certs
                .resolve(Some("test.eu4.flow.gripe"), Some("test.eu4.flow.gripe"))
                .is_some()
        );
        assert!(
            site0_certs
                .resolve(Some("other.eu4.flow.gripe"), Some("*.eu4.flow.gripe"))
                .is_some()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cert_expiry_snapshot_reports_exact_pem_expiry_over_earlier_wildcard_pem() {
        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-l08-expiry-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Wildcard PEM expires SOONER (10 days), exact PEM for app.example.test expires LATER (90 days).
        let (wild_pem, wild_key, wild_exp) = self_signed_with_days(&["*.example.test"], 10);
        let (app_pem, app_key, app_exp) = self_signed_with_days(&["app.example.test"], 90);
        assert!(app_exp > wild_exp);
        let wild_crt_path = dir.join("wild.crt");
        let wild_key_path = dir.join("wild.key");
        let app_crt_path = dir.join("app.crt");
        let app_key_path = dir.join("app.key");
        std::fs::write(&wild_crt_path, &wild_pem).unwrap();
        std::fs::write(&wild_key_path, &wild_key).unwrap();
        std::fs::write(&app_crt_path, &app_pem).unwrap();
        std::fs::write(&app_key_path, &app_key).unwrap();

        let cfg = crate::caddyfile::parse(&format!(
            "app.example.test, *.example.test {{\n\
             tls {} {}\n\
             tls {} {}\n\
             respond ok\n\
             }}",
            wild_crt_path.display(),
            wild_key_path.display(),
            app_crt_path.display(),
            app_key_path.display(),
        ))
        .unwrap();

        let store = CertificateStore::new(Arc::new(cfg), None);
        store.provision(None).await.unwrap();
        let snap = store.cert_expiry_snapshot();
        assert_eq!(
            snap,
            vec![
                ("*.example.test".to_owned(), wild_exp),
                ("app.example.test".to_owned(), app_exp),
            ],
            "app.example.test must report exact PEM expiry ({app_exp}), not wildcard expiry ({wild_exp})"
        );

        // Also verify StaticCertResolver::static_cert_covers_host (M-32).
        let static_res = load_static_cert_resolver(
            &[
                CertificateFilePair {
                    certificate_file: wild_crt_path,
                    private_key_file: wild_key_path,
                },
                CertificateFilePair {
                    certificate_file: app_crt_path,
                    private_key_file: app_key_path,
                },
            ],
            &[],
        )
        .await
        .unwrap();
        assert!(static_res.static_cert_covers_host("app.example.test"));
        assert!(static_res.static_cert_covers_host("other.example.test"));
        assert!(static_res.static_cert_covers_host("*.example.test"));
        assert!(!static_res.static_cert_covers_host("example.test"));
        assert!(!static_res.static_cert_covers_host("deep.sub.example.test"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn effective_data_dir_fallback_and_concurrent_dns01_challenge_refcounting() {
        use http_body_util::Full;
        use hyper::{Response, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _metrics_guard = METRICS_TEST_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!(
            "raddy-h07-m34-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let legacy_data_dir = root.join("legacy-cwd-data");
        let effective_dir = root.join("effective-state-dir");
        std::fs::create_dir_all(&legacy_data_dir).unwrap();
        std::fs::create_dir_all(&effective_dir).unwrap();

        // 1. H-07: Seed a cached bundle only in `config.data_dir` (`legacy_data_dir`) while
        //    forcing `store.data_dir` to `effective_dir`, and verify read-only fallback load works
        //    while new locks/journals use `effective_dir`!
        let hosts = vec!["fallback.example.test".to_owned()];
        let seed_cfg = Arc::new(Config {
            data_dir: legacy_data_dir.clone(),
            sites: vec![SiteConfig {
                hosts: hosts.clone(),
                tls: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        let seed_store = CertificateStore::new(seed_cfg.clone(), None);
        assert_eq!(seed_store.effective_data_dir(), legacy_data_dir.as_path());
        let legacy_cert_dir = seed_store.certificate_directory(&hosts);
        std::fs::create_dir_all(&legacy_cert_dir).unwrap();
        let generated = rcgen::generate_simple_self_signed(hosts.clone()).unwrap();
        std::fs::write(
            legacy_cert_dir.join("bundle.pem"),
            format!(
                "{}\n{}",
                generated.cert.pem(),
                generated.signing_key.serialize_pem()
            ),
        )
        .unwrap();

        let migrated_store = CertificateStore {
            certificates: vec![RwLock::new(None)],
            stream_certificates: HashMap::new(),
            extra_cert_expiries: RwLock::new(Vec::new()),
            data_dir: effective_dir.clone(),
            config: seed_cfg,
            local_pki: OnceCell::new(),
            cloudflare: OnceCell::new(),
            hostup: OnceCell::new(),
            injected_cloudflare: false,
            injected_hostup: false,
            account: OnceCell::new(),
            http_challenges: Arc::default(),
            active_dns_challenges: std::sync::Mutex::new(HashMap::new()),
            resolvers: OnceCell::new(),
        };
        assert_eq!(migrated_store.effective_data_dir(), effective_dir.as_path());
        assert!(
            migrated_store.load_existing(&hosts).await.is_some(),
            "CertificateStore must allow read-only fallback from config.data_dir when effective_data_dir has no cached cert yet"
        );

        // 2. M-34: Concurrent DNS-01 orders sharing identical `(zone, _acme-challenge.name, digest)`
        //    must reference-count the TXT record so the first order finishing/failing does NOT delete
        //    the live TXT record or cleanup journal while the sibling order is still in flight!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_count = Arc::new(AtomicUsize::new(0));
        let delete_count = Arc::new(AtomicUsize::new(0));
        let post_bg = Arc::clone(&post_count);
        let del_bg = Arc::clone(&delete_count);
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let post_bg = Arc::clone(&post_bg);
                let del_bg = Arc::clone(&del_bg);
                tokio::spawn(async move {
                    let service = service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let post_bg = Arc::clone(&post_bg);
                            let del_bg = Arc::clone(&del_bg);
                            async move {
                                let (status, body) = match (
                                    request.method().as_str(),
                                    request.uri().path(),
                                ) {
                                    ("GET", "/zones") => (
                                        hyper::StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": [{"id": "z1", "name": "example.test", "status": "active"}]}),
                                    ),
                                    ("POST", "/zones/z1/dns_records") => {
                                        post_bg.fetch_add(1, Ordering::AcqRel);
                                        (
                                            hyper::StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": {"id": "txt-shared", "type": "TXT", "name": "_acme-challenge.example.test", "content": "\"shared-digest\"", "ttl": 60}}),
                                        )
                                    }
                                    ("GET", "/zones/z1/dns_records") => (
                                        hyper::StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": [{"id": "txt-shared", "type": "TXT", "name": "_acme-challenge.example.test", "content": "\"shared-digest\"", "ttl": 60}]}),
                                    ),
                                    ("DELETE", "/zones/z1/dns_records/txt-shared") => {
                                        del_bg.fetch_add(1, Ordering::AcqRel);
                                        (
                                            hyper::StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": {"id": "txt-shared"}}),
                                        )
                                    }
                                    _ => (
                                        hyper::StatusCode::NOT_FOUND,
                                        json!({"success": false, "errors": []}),
                                    ),
                                };
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(Full::new(bytes::Bytes::from(body.to_string())))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });

        let mut cf_cfg = crate::cloudflare::CloudflareConfig::new("a".repeat(40));
        cf_cfg.api_base = format!("http://{addr}");
        cf_cfg.retries = 0;
        let cf = Arc::new(Cloudflare::new(cf_cfg).unwrap());
        let dns_client = Dns01Client::Cloudflare(cf.clone());

        let store = CertificateStore::new(
            Arc::new(Config {
                data_dir: effective_dir.clone(),
                ..Default::default()
            }),
            Some(cf),
        );
        let shared_pending = PendingChallenge {
            provider: DnsChallengeProvider::Cloudflare,
            zone: "example.test".to_owned(),
            record: DnsRecord::txt("_acme-challenge.example.test", "shared-digest"),
        };

        let mut cleanup_order_a = Vec::new();
        let mut cleanup_order_b = Vec::new();
        store
            .present_dns_challenge(&dns_client, &shared_pending, &mut cleanup_order_a)
            .await
            .unwrap();
        store
            .present_dns_challenge(&dns_client, &shared_pending, &mut cleanup_order_b)
            .await
            .unwrap();
        assert_eq!(post_count.load(Ordering::Acquire), 1);
        let journal_path = cleanup_order_a[0].0.clone();
        assert!(journal_path.starts_with(&effective_dir));
        assert!(journal_path.exists());

        // Order A finishes/fails first: TXT record & journal MUST stay alive for Order B!
        store.cleanup_dns_challenges(cleanup_order_a).await;
        assert_eq!(
            delete_count.load(Ordering::Acquire),
            0,
            "first order finishing must not delete shared TXT record while sibling is in flight"
        );
        assert!(journal_path.exists());

        // Order B finishes: TXT record & journal are now deleted cleanly!
        store.cleanup_dns_challenges(cleanup_order_b).await;
        assert_eq!(delete_count.load(Ordering::Acquire), 1);
        assert!(!journal_path.exists());

        server.abort();

        // 3. M-34 in-flight DELETE race: when Task A's release is sleeping mid-DELETE, Task B's
        //    `present_dns_challenge` for the exact same `(provider, zone, name, content)` MUST
        //    wait for Task A's DELETE to finish and then re-create the TXT record + journal so
        //    the TXT record remains live while Task B is active!
        let race_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let race_addr = race_listener.local_addr().unwrap();
        let race_posts = Arc::new(AtomicUsize::new(0));
        let race_deletes = Arc::new(AtomicUsize::new(0));
        let live_txt = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let delete_started = Arc::new(tokio::sync::Notify::new());
        let allow_delete_finish = Arc::new(tokio::sync::Notify::new());

        let rp_bg = Arc::clone(&race_posts);
        let rd_bg = Arc::clone(&race_deletes);
        let live_bg = Arc::clone(&live_txt);
        let del_started_bg = Arc::clone(&delete_started);
        let allow_del_bg = Arc::clone(&allow_delete_finish);
        let race_server = tokio::spawn(async move {
            while let Ok((socket, _)) = race_listener.accept().await {
                let rp_bg = Arc::clone(&rp_bg);
                let rd_bg = Arc::clone(&rd_bg);
                let live_bg = Arc::clone(&live_bg);
                let del_started_bg = Arc::clone(&del_started_bg);
                let allow_del_bg = Arc::clone(&allow_del_bg);
                tokio::spawn(async move {
                    let service = service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let rp_bg = Arc::clone(&rp_bg);
                            let rd_bg = Arc::clone(&rd_bg);
                            let live_bg = Arc::clone(&live_bg);
                            let del_started_bg = Arc::clone(&del_started_bg);
                            let allow_del_bg = Arc::clone(&allow_del_bg);
                            async move {
                                let (status, body) = match (
                                    request.method().as_str(),
                                    request.uri().path(),
                                ) {
                                    ("GET", "/zones") => (
                                        hyper::StatusCode::OK,
                                        json!({"success": true, "errors": [], "result": [{"id": "z1", "name": "example.test", "status": "active"}]}),
                                    ),
                                    ("POST", "/zones/z1/dns_records") => {
                                        rp_bg.fetch_add(1, Ordering::AcqRel);
                                        live_bg.store(true, Ordering::Release);
                                        (
                                            hyper::StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": {"id": "txt-race", "type": "TXT", "name": "_acme-challenge.example.test", "content": "\"race-digest\"", "ttl": 60}}),
                                        )
                                    }
                                    ("GET", "/zones/z1/dns_records") => {
                                        let records = if live_bg.load(Ordering::Acquire) {
                                            json!([{"id": "txt-race", "type": "TXT", "name": "_acme-challenge.example.test", "content": "\"race-digest\"", "ttl": 60}])
                                        } else {
                                            json!([])
                                        };
                                        (
                                            hyper::StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": records}),
                                        )
                                    }
                                    ("DELETE", "/zones/z1/dns_records/txt-race") => {
                                        let idx = rd_bg.fetch_add(1, Ordering::AcqRel);
                                        if idx == 0 {
                                            del_started_bg.notify_one();
                                            allow_del_bg.notified().await;
                                        }
                                        live_bg.store(false, Ordering::Release);
                                        (
                                            hyper::StatusCode::OK,
                                            json!({"success": true, "errors": [], "result": {"id": "txt-race"}}),
                                        )
                                    }
                                    _ => (
                                        hyper::StatusCode::NOT_FOUND,
                                        json!({"success": false, "errors": []}),
                                    ),
                                };
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(Full::new(bytes::Bytes::from(body.to_string())))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });

        let mut race_cf_cfg = crate::cloudflare::CloudflareConfig::new("a".repeat(40));
        race_cf_cfg.api_base = format!("http://{race_addr}");
        race_cf_cfg.retries = 0;
        let race_cf = Arc::new(Cloudflare::new(race_cf_cfg).unwrap());
        let race_dns_client = Dns01Client::Cloudflare(race_cf.clone());
        let race_store = CertificateStore::new(
            Arc::new(Config {
                data_dir: effective_dir.clone(),
                ..Default::default()
            }),
            Some(race_cf),
        );
        let race_pending = PendingChallenge {
            provider: DnsChallengeProvider::Cloudflare,
            zone: "example.test".to_owned(),
            record: DnsRecord::txt("_acme-challenge.example.test", "race-digest"),
        };

        let mut race_cleanup_a = Vec::new();
        race_store
            .present_dns_challenge(&race_dns_client, &race_pending, &mut race_cleanup_a)
            .await
            .unwrap();
        assert_eq!(race_posts.load(Ordering::Acquire), 1);
        assert!(live_txt.load(Ordering::Acquire));

        let store_for_a = Arc::clone(&race_store);
        let task_a_cleanup = tokio::spawn(async move {
            store_for_a.cleanup_dns_challenges(race_cleanup_a).await;
        });

        // Wait until Task A is actively inside the HTTP DELETE call.
        delete_started.notified().await;

        let b_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let b_finished_bg = Arc::clone(&b_finished);
        let store_for_b = Arc::clone(&race_store);
        let client_for_b = race_dns_client.clone();
        let pending_for_b = race_pending.clone();
        let task_b_present = tokio::spawn(async move {
            let mut cleanup_b = Vec::new();
            store_for_b
                .present_dns_challenge(&client_for_b, &pending_for_b, &mut cleanup_b)
                .await
                .unwrap();
            b_finished_bg.store(true, Ordering::Release);
            cleanup_b
        });

        // Give Task B time to reach the per-key async lock while Task A is paused mid-DELETE.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !b_finished.load(Ordering::Acquire),
            "Task B present_dns_challenge must wait for Task A's in-flight DELETE to finish"
        );
        assert_eq!(race_posts.load(Ordering::Acquire), 1);

        // Allow Task A's DELETE to finish; Task B must then re-create the TXT record & journal!
        allow_delete_finish.notify_one();
        task_a_cleanup.await.unwrap();
        let race_cleanup_b = task_b_present.await.unwrap();
        assert!(
            live_txt.load(Ordering::Acquire),
            "TXT record must remain present on DNS while Task B is active"
        );
        assert_eq!(race_deletes.load(Ordering::Acquire), 1);
        assert_eq!(race_posts.load(Ordering::Acquire), 2);
        let b_journal = race_cleanup_b[0].0.clone();
        assert!(b_journal.exists(), "Task B journal must remain on disk");

        race_store.cleanup_dns_challenges(race_cleanup_b).await;
        assert!(!live_txt.load(Ordering::Acquire));
        assert_eq!(race_deletes.load(Ordering::Acquire), 2);
        assert!(!b_journal.exists());
        race_server.abort();

        // 4. M-32: `load_stream_static_cert_resolver` and `validate_configured_certificates`
        //    enforce SAN coverage on static-PEM routes even when `tls_internal` routes coexist!
        let gen_cert = |name: &str, sans: &[&str]| -> CertificateFilePair {
            let g = rcgen::generate_simple_self_signed(
                sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            )
            .unwrap();
            let crt = root.join(format!("{name}.crt"));
            let key = root.join(format!("{name}.key"));
            std::fs::write(&crt, g.cert.pem()).unwrap();
            std::fs::write(&key, g.signing_key.serialize_pem()).unwrap();
            CertificateFilePair {
                certificate_file: crt,
                private_key_file: key,
            }
        };
        let wild_pair = gen_cert("m32-wild", &["*.example.test"]);
        let catchall_pair = gen_cert("m32-catchall", &["default.other.test"]);

        // Valid mixed static wildcard PEM (`api.example.test`) + `tls internal` (`dev.internal`).
        let ok_mixed_cfg = crate::caddyfile::parse(&format!(
            "tls://api.example.test:19443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:9001\n\
             }}\n\
             tls://dev.internal:19443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:9002\n\
             }}",
            wild_pair.certificate_file.display(),
            wild_pair.private_key_file.display(),
        ))
        .unwrap();
        validate_configured_certificates(&ok_mixed_cfg)
            .await
            .unwrap();
        let loaded_res = load_stream_static_cert_resolver(&ok_mixed_cfg.streams[0])
            .await
            .unwrap();
        assert!(loaded_res.covers_host("api.example.test"));

        // Invalid mixed config: static route `typo.wrong.org` is NOT covered by `*.example.test`,
        // even though sibling `tls internal` route `api.example.test` happens to match `*.example.test`!
        let bad_mixed_cfg = crate::caddyfile::parse(&format!(
            "tls://typo.wrong.org:19443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:9001\n\
             }}\n\
             tls://api.example.test:19443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:9002\n\
             }}",
            wild_pair.certificate_file.display(),
            wild_pair.private_key_file.display(),
        ))
        .unwrap();
        assert!(
            validate_configured_certificates(&bad_mixed_cfg)
                .await
                .is_err()
        );
        assert!(
            load_stream_static_cert_resolver(&bad_mixed_cfg.streams[0])
                .await
                .is_err()
        );

        // Static catch-all `tls://*:19443 { tls catchall.crt catchall.key }` + `tls internal`
        // allows `catchall.crt` (`default.other.test`).
        let ok_static_catchall_cfg = crate::caddyfile::parse(&format!(
            "tls://*:19443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:9001\n\
             }}\n\
             tls://dev.internal:19443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:9002\n\
             }}",
            catchall_pair.certificate_file.display(),
            catchall_pair.private_key_file.display(),
        ))
        .unwrap();
        validate_configured_certificates(&ok_static_catchall_cfg)
            .await
            .unwrap();
        load_stream_static_cert_resolver(&ok_static_catchall_cfg.streams[0])
            .await
            .unwrap();

        // Conversely, when `*` is an INTERNAL catch-all (`tls://*:19443 { tls internal }`),
        // an unrelated static cert on `tls://api.example.test:19443` MUST be rejected!
        let bad_internal_catchall_cfg = crate::caddyfile::parse(&format!(
            "tls://api.example.test:19443 {{\n\
             tls {} {}\n\
             proxy 127.0.0.1:9001\n\
             }}\n\
             tls://*:19443 {{\n\
             tls internal\n\
             proxy 127.0.0.1:9002\n\
             }}",
            catchall_pair.certificate_file.display(),
            catchall_pair.private_key_file.display(),
        ))
        .unwrap();
        assert!(
            validate_configured_certificates(&bad_internal_catchall_cfg)
                .await
                .is_err()
        );
        assert!(
            load_stream_static_cert_resolver(&bad_internal_catchall_cfg.streams[0])
                .await
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn f3_06_dns_cleanup_timeout_still_decrements_refcount_and_retry_cleanup_skips_active_refs()
     {
        use http_body_util::Full;
        use hyper::{Response, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deletes = Arc::new(AtomicUsize::new(0));
        let deletes_srv = deletes.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let deletes_conn = deletes_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let deletes_req = deletes_conn.clone();
                        async move {
                            let method = req.method().clone();
                            let path = req.uri().path().to_owned();
                            let body = match (method.as_str(), path.as_str()) {
                                ("GET", "/zones") => {
                                    r#"{"success":true,"errors":[],"result":[{"id":"z1","name":"example.test"}]}"#
                                }
                                ("GET", "/zones/z1/dns_records") => {
                                    r#"{"success":true,"errors":[],"result":[{"id":"r1","type":"TXT","name":"_acme-challenge.f306.example.test","content":"tok-f306"}]}"#
                                }
                                ("POST", "/zones/z1/dns_records") => {
                                    r#"{"success":true,"errors":[],"result":{"id":"r1","type":"TXT","name":"_acme-challenge.f306.example.test","content":"tok-f306"}}"#
                                }
                                ("DELETE", "/zones/z1/dns_records/r1") => {
                                    deletes_req.fetch_add(1, Ordering::Relaxed);
                                    r#"{"success":true,"errors":[],"result":{"id":"r1"}}"#
                                }
                                _ => r#"{"success":true,"errors":[],"result":[]}"#,
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                bytes::Bytes::from(body),
                            )))
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        let root = std::env::temp_dir().join(format!(
            "raddy-f306-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut cf_cfg = crate::cloudflare::CloudflareConfig::new("a".repeat(40));
        cf_cfg.api_base = format!("http://{addr}");
        cf_cfg.retries = 0;
        let cf = Arc::new(Cloudflare::new(cf_cfg).unwrap());
        let cfg = Config {
            data_dir: root.clone(),
            ..Default::default()
        };
        let store = CertificateStore::new(Arc::new(cfg), Some(cf.clone()));
        let dns_client = Dns01Client::Cloudflare(cf);
        let pending = PendingChallenge {
            provider: DnsChallengeProvider::Cloudflare,
            zone: "example.test".to_owned(),
            record: DnsRecord::txt("_acme-challenge.f306.example.test", "tok-f306"),
        };

        // 1) Present challenge (count = 1), verify `retry_cleanup` SKIPS deleting journal while count > 0!
        let mut cleanup = Vec::new();
        store
            .present_dns_challenge(&dns_client, &pending, &mut cleanup)
            .await
            .unwrap();
        let journal_path = cleanup[0].0.clone();
        assert!(journal_path.exists());

        store.retry_cleanup(None).await;
        assert!(
            journal_path.exists() && deletes.load(Ordering::Relaxed) == 0,
            "F3-06: retry_cleanup must skip journal entries whose in-memory refcount is > 0"
        );

        // 2) Simulate an already-expired `DNS_CLEANUP_GRACE` deadline during `release_dns_challenge_ref`:
        //    `count` MUST still decrement 1 -> 0 while deferring network DELETE to journal!
        let expired_deadline = tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(10))
            .unwrap_or_else(tokio::time::Instant::now);
        let timed_out = store
            .release_dns_challenge_ref(&journal_path, pending.clone(), Some(expired_deadline))
            .await;
        assert!(timed_out, "expired deadline must report timeout");
        assert!(
            journal_path.exists(),
            "journal must remain on disk when cleanup grace expires"
        );
        let key = CertificateStore::dns_challenge_key(&pending);
        let slot = store.dns_challenge_slot(&key);
        assert_eq!(
            slot.count.load(Ordering::Acquire),
            0,
            "F3-06: refcount must still decrement to 0 even when cleanup grace deadline expired"
        );

        // 3) Now that `count == 0`, `retry_cleanup` cleans up the deferred TXT record & journal!
        store.retry_cleanup(None).await;
        assert!(
            !journal_path.exists() && deletes.load(Ordering::Relaxed) == 1,
            "F3-06: retry_cleanup must delete deferred TXT record once refcount is 0"
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
