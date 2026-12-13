use std::{
    collections::BTreeMap,
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::cloudflare::CloudflareConfig;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsCipherPreference {
    #[default]
    Auto,
    Client,
    Aes128,
    Chacha20,
}

fn automatic_tls_cipher_suite() -> Option<rustls::CipherSuite> {
    #[cfg(target_arch = "x86_64")]
    if !std::is_x86_feature_detected!("aes") || !std::is_x86_feature_detected!("pclmulqdq") {
        return Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    }
    #[cfg(target_arch = "aarch64")]
    if !std::arch::is_aarch64_feature_detected!("aes")
        || !std::arch::is_aarch64_feature_detected!("pmull")
    {
        return Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    }
    None
}

impl TlsCipherPreference {
    pub(crate) fn suite(self) -> Option<rustls::CipherSuite> {
        match self {
            Self::Auto => automatic_tls_cipher_suite(),
            Self::Client => None,
            Self::Aes128 => Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            Self::Chacha20 => Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(skip)]
    pub(crate) source_files: Vec<PathBuf>,
    #[serde(default = "default_http_addr")]
    pub http_addr: SocketAddr,
    #[serde(default = "default_https_addr")]
    pub https_addr: SocketAddr,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default = "default_acme_ca")]
    pub acme_ca: String,
    #[serde(default)]
    pub cloudflare: CloudflareSettings,
    #[serde(default)]
    pub tls_cipher_preference: TlsCipherPreference,
    #[serde(default = "default_true")]
    pub redirect_http: bool,
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_max_header_size")]
    pub max_header_size: usize,
    #[serde(default)]
    pub max_connections: usize,
    #[serde(default = "default_static_cache_entries")]
    pub static_cache_entries: usize,
    #[serde(default = "default_static_cache_ttl")]
    pub static_cache_ttl_secs: u64,
    #[serde(default)]
    pub sites: Vec<SiteConfig>,
    #[serde(default)]
    pub streams: Vec<StreamConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proxy_protocol_accept: BTreeMap<u16, ProxyAccept>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ProxyAccept {
    Required(Vec<String>),
    FromTrusted { from_trusted: Vec<String> },
}

pub(crate) struct ProxyTrust {
    pub networks: Vec<ipnet::IpNet>,
    pub direct_tls: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamMode {
    #[default]
    Tcp,
    TlsPassthrough,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    pub listen: SocketAddr,
    #[serde(rename = "type", default)]
    pub mode: StreamMode,
    pub routes: Vec<StreamRouteConfig>,
    #[serde(default = "default_stream_connect_timeout")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_stream_idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_stream_handshake_timeout")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_stream_handshake_limit")]
    pub max_handshake_bytes: usize,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRouteConfig {
    #[serde(default)]
    pub sni: Option<String>,
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub proxy_protocol: Option<crate::proxy_protocol::Version>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareSettings {
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub zone_token: Option<String>,
    #[serde(default)]
    pub api_base: Option<String>,
    #[serde(default = "default_cloudflare_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_cloudflare_retries")]
    pub retries: usize,
}

impl Default for CloudflareSettings {
    fn default() -> Self {
        Self {
            api_token: String::new(),
            zone_token: None,
            api_base: None,
            timeout_secs: default_cloudflare_timeout(),
            retries: default_cloudflare_retries(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    pub hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub tls: bool,
    #[serde(default)]
    pub certificate_file: Option<PathBuf>,
    #[serde(default)]
    pub private_key_file: Option<PathBuf>,
    #[serde(default)]
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub proxy: ProxySettings,
    #[serde(default)]
    pub root: Option<PathBuf>,
    #[serde(default)]
    pub index: Vec<String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responses: Vec<RespondConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<crate::routes::HttpRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_routes: Vec<crate::routes::ErrorRoute>,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            http1_pool: true,
            lb_policy: ProxyPolicy::default(),
            lb_retries: 0,
            connect_timeout_secs: None,
            response_header_timeout_secs: None,
            stream_idle_timeout_secs: None,
            health_uri: None,
            health_interval_secs: None,
            health_timeout_secs: None,
            header_up: Vec::new(),
            header_down: Vec::new(),
            proxy_protocol: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxySettings {
    pub http1_pool: bool,
    pub lb_policy: ProxyPolicy,
    pub lb_retries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_header_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_idle_timeout_secs: Option<u64>,
    pub health_uri: Option<String>,
    pub health_interval_secs: Option<u64>,
    pub health_timeout_secs: Option<u64>,
    pub header_up: Vec<ProxyHeader>,
    pub header_down: Vec<ProxyHeader>,
    pub proxy_protocol: Option<crate::proxy_protocol::Version>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPolicy {
    #[default]
    RoundRobin,
    First,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyHeader {
    pub name: String,
    pub value: Option<String>,
}

impl ProxySettings {
    pub(crate) fn validate(&self) -> Result<()> {
        if [
            self.connect_timeout_secs,
            self.response_header_timeout_secs,
            self.stream_idle_timeout_secs,
        ]
        .contains(&Some(0))
        {
            bail!("reverse_proxy timeouts must be positive");
        }
        if let Some(path) = &self.health_uri {
            if !path.starts_with('/')
                || path.contains('#')
                || path.parse::<http::uri::PathAndQuery>().is_err()
            {
                bail!("health_uri must be an origin path with an optional query");
            }
        } else if self.health_interval_secs.is_some() || self.health_timeout_secs.is_some() {
            bail!("health_interval and health_timeout require health_uri");
        }
        if self.health_interval_secs == Some(0) || self.health_timeout_secs == Some(0) {
            bail!("health_interval and health_timeout must be positive");
        }
        for (headers, upstream) in [(&self.header_up, true), (&self.header_down, false)] {
            for header in headers {
                header.validate(upstream)?;
            }
        }
        Ok(())
    }
}

impl ProxyHeader {
    pub(crate) fn validate(&self, upstream: bool) -> Result<()> {
        let name = self.name.strip_prefix(['+', '-']).unwrap_or(&self.name);
        if name.starts_with(['+', '-', '?', '>']) {
            bail!("invalid proxy header operator in {:?}", self.name);
        }
        let name =
            http::HeaderName::from_bytes(name.as_bytes()).context("invalid proxy header name")?;
        if matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "upgrade"
                | "transfer-encoding"
                | "content-length"
                | "trailer"
                | "te"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "sec-websocket-accept"
        ) || upstream && name == http::header::HOST && self.name.starts_with(['+', '-'])
        {
            bail!("cannot mutate protocol-managed header {name}");
        }
        match (&self.value, self.name.starts_with('-')) {
            (None, true) => {}
            (Some(value), false) => {
                http::HeaderValue::from_str(value).context("invalid proxy header value")?;
            }
            _ => bail!("proxy header requires a value for set/append and no value for deletion"),
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RespondConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_response_status")]
    pub status: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub implicit_status: bool,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub close: bool,
}

fn default_response_status() -> u16 {
    200
}

impl RespondConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if !(200..=599).contains(&self.status) {
            bail!("respond status must be a final HTTP status in 200..=599");
        }
        if let Some(path) = &self.path {
            crate::routes::validate_match_path(path)?;
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            http_addr: default_http_addr(),
            https_addr: default_https_addr(),
            data_dir: default_data_dir(),
            email: None,
            acme_ca: default_acme_ca(),
            cloudflare: CloudflareSettings::default(),
            tls_cipher_preference: TlsCipherPreference::default(),
            redirect_http: true,
            request_timeout_secs: default_request_timeout(),
            max_header_size: default_max_header_size(),
            max_connections: 0,
            static_cache_entries: default_static_cache_entries(),
            static_cache_ttl_secs: default_static_cache_ttl(),
            sites: Vec::new(),
            streams: Vec::new(),
            proxy_protocol_accept: BTreeMap::new(),
            source_files: Vec::new(),
        }
    }
}

impl Config {
    pub async fn load(path: &Path) -> Result<Self> {
        if path.extension().is_none_or(|extension| extension != "json") {
            let source = path.to_owned();
            return tokio::task::spawn_blocking(move || crate::caddyfile::parse_file(&source))
                .await?
                .with_context(|| format!("invalid Caddyfile configuration in {}", path.display()));
        }
        let text = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read configuration {}", path.display()))?;
        let mut value: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("invalid JSON configuration in {}", path.display()))?;
        expand_json_env(&mut value, &mut 0)?;
        let mut config: Self = serde_json::from_value(value)
            .with_context(|| format!("invalid JSON configuration in {}", path.display()))?;
        config
            .source_files
            .push(tokio::fs::canonicalize(path).await?);
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.sites.is_empty() && self.streams.is_empty() {
            bail!("configuration must contain at least one site or stream");
        }
        self.validate_listener_ports()?;
        self.proxy_protocol_networks()?;
        if self.request_timeout_secs == 0 {
            bail!("request_timeout_secs must be greater than zero");
        }
        if self.max_header_size < 8192 {
            bail!("max_header_size must be at least 8192 bytes");
        }
        if self
            .https_listeners()
            .iter()
            .any(|address| address.port() == 0)
        {
            bail!("https_addr must use a fixed port when TLS is enabled");
        }
        let mut site_names = std::collections::BTreeSet::new();
        for (index, site) in self.sites.iter().enumerate() {
            if !site.tls && site.listen.is_some() {
                bail!("sites[{index}].listen is only supported for HTTPS");
            }
            if site.hosts.is_empty() {
                bail!("sites[{index}].hosts must not be empty");
            }
            if !site.upstreams.is_empty() && site.root.is_some() {
                bail!("sites[{index}] cannot configure both upstreams and root");
            }
            site.proxy
                .validate()
                .with_context(|| format!("invalid sites[{index}].proxy"))?;
            for (route, response) in site.responses.iter().enumerate() {
                response
                    .validate()
                    .with_context(|| format!("invalid sites[{index}].responses[{route}]"))?;
            }
            if site.certificate_file.is_some() != site.private_key_file.is_some() {
                bail!("sites[{index}] must set both certificate_file and private_key_file");
            }
            if site.tls && site.certificate_file.is_none() {
                let uses_cloudflare =
                    !self.cloudflare.api_token.is_empty() || self.cloudflare.zone_token.is_some();
                if uses_cloudflare {
                    self.cloudflare_config()?.validate()?;
                }
                for host in &site.hosts {
                    if !uses_cloudflare && host.contains('*') {
                        bail!(
                            "automatic wildcard certificate for {host} requires DNS-01: configure a Cloudflare token or provide a PEM certificate"
                        );
                    }
                    validate_sni_pattern(host)?;
                    if host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok()
                    {
                        let challenge = if uses_cloudflare { "DNS-01" } else { "HTTP-01" };
                        bail!("automatic {challenge} issuance requires a DNS name, not {host}");
                    }
                }
            }
            for host in &site.hosts {
                if host.is_empty()
                    || host.contains('/')
                    || host.contains("://")
                    || host.chars().any(char::is_whitespace)
                {
                    bail!("invalid host name {host:?} in sites[{index}]");
                }
                let normalized = host.trim_end_matches('.').to_ascii_lowercase();
                if normalized.is_empty()
                    || !site_names.insert((
                        site.tls.then(|| site.listen.unwrap_or(self.https_addr)),
                        normalized.clone(),
                    ))
                {
                    bail!("empty or duplicate site name {host:?} in sites[{index}]");
                }
                if normalized == "*" && site.tls {
                    bail!(
                        "a wildcard-only host cannot receive an ACME certificate; list concrete names"
                    );
                }
            }
            for (name, value) in &site.response_headers {
                http::HeaderName::from_bytes(name.as_bytes())?;
                ProxyHeader {
                    name: name.clone(),
                    value: Some(value.clone()),
                }
                .validate(false)
                .with_context(|| format!("invalid sites[{index}].response_headers"))?;
            }
            validate_http_upstreams(&site.upstreams)?;
            if (!site.routes.is_empty() || !site.error_routes.is_empty())
                && (!site.responses.is_empty() || !site.upstreams.is_empty() || site.root.is_some())
            {
                bail!("sites[{index}].routes cannot be combined with legacy site handlers");
            }
            crate::routes::validate_routes(&site.routes, 0)
                .with_context(|| format!("invalid sites[{index}].routes"))?;
            for route in &site.error_routes {
                route
                    .validate()
                    .with_context(|| format!("invalid sites[{index}].error_routes"))?;
            }
        }
        for (index, stream) in self.streams.iter().enumerate() {
            if stream.listen.port() == 0 {
                bail!("streams[{index}].listen must use a fixed port in 1..65535");
            }
            if stream.connect_timeout_secs == 0
                || stream.idle_timeout_secs == 0
                || stream.handshake_timeout_secs == 0
                || !(5..=65536).contains(&stream.max_handshake_bytes)
            {
                bail!(
                    "streams[{index}] timeouts must be positive and max_handshake_bytes must be 5..=65536"
                );
            }
            if stream.routes.is_empty() {
                bail!("streams[{index}].routes must not be empty");
            }
            if stream.mode == StreamMode::Tcp && stream.routes.len() != 1 {
                bail!("TCP streams[{index}] must have exactly one default route");
            }
            let mut sni_names = BTreeMap::new();
            for route in &stream.routes {
                if route.upstreams.is_empty() {
                    bail!("streams[{index}] route requires at least one upstream");
                }
                match (&stream.mode, route.sni.as_deref()) {
                    (StreamMode::Tcp, None | Some("*")) => {}
                    (StreamMode::Tcp, Some(_)) => bail!("TCP route cannot use SNI"),
                    (StreamMode::TlsPassthrough, None) => {
                        bail!("TLS passthrough route requires sni; use \"*\" for fallback")
                    }
                    (StreamMode::TlsPassthrough, Some(name)) => {
                        validate_sni_pattern(name)?;
                        let normalized = name.trim_end_matches('.').to_ascii_lowercase();
                        if sni_names.insert(normalized.clone(), ()).is_some() {
                            bail!("duplicate SNI route {normalized}");
                        }
                    }
                }
                for upstream in &route.upstreams {
                    validate_tcp_upstream(upstream)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn https_listeners(&self) -> std::collections::BTreeSet<SocketAddr> {
        self.sites
            .iter()
            .filter(|s| s.tls)
            .map(|s| s.listen.unwrap_or(self.https_addr))
            .collect()
    }

    fn validate_listener_ports(&self) -> Result<()> {
        let mut by_port = BTreeMap::new();
        let mut https_names = std::collections::BTreeSet::new();
        for site in self.sites.iter().filter(|s| s.tls) {
            let addr = site.listen.unwrap_or(self.https_addr);
            if addr.port() == self.http_addr.port() {
                bail!(
                    "HTTP and HTTPS listeners cannot share TCP port {}",
                    addr.port()
                );
            }
            if by_port
                .insert(addr.port(), addr)
                .is_some_and(|prev| prev != addr)
            {
                bail!(
                    "HTTPS sites on port {} must use the same bind address",
                    addr.port()
                );
            }
            for host in &site.hosts {
                https_names.insert((addr, host.trim_end_matches('.').to_ascii_lowercase()));
            }
        }
        let mut streams: BTreeMap<u16, (SocketAddr, bool, bool)> = BTreeMap::new();
        for (index, stream) in self.streams.iter().enumerate() {
            let port = stream.listen.port();
            if !self.sites.is_empty() && port == self.http_addr.port() {
                bail!(
                    "streams[{index}] conflicts with the HTTP listener on TCP port {port}; use a separate stream port"
                );
            }
            if let Some(addr) = by_port.get(&port) {
                if stream.listen != *addr {
                    bail!(
                        "streams[{index}] and HTTPS must use the same bind address to share TCP port {port}: {} != {}",
                        stream.listen.ip(),
                        addr.ip()
                    );
                }
                if stream.mode == StreamMode::TlsPassthrough {
                    for route in &stream.routes {
                        if let Some(name) = &route.sni
                            && https_names
                                .contains(&(*addr, name.trim_end_matches('.').to_ascii_lowercase()))
                        {
                            bail!(
                                "duplicate SNI pattern {name:?} between TLS passthrough and HTTPS on TCP port {port}"
                            );
                        }
                    }
                }
            }
            let (address, tcp, tls) = streams.entry(port).or_insert((stream.listen, false, false));
            if stream.listen != *address {
                bail!(
                    "stream blocks must use the same bind address to share TCP port {port}: {} != {}",
                    stream.listen.ip(),
                    address.ip()
                );
            }
            let used = match stream.mode {
                StreamMode::Tcp => tcp,
                StreamMode::TlsPassthrough => tls,
            };
            if std::mem::replace(used, true) {
                bail!(
                    "streams[{index}] conflicts with another stream listener of the same mode on TCP port {port}"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn proxy_protocol_networks(&self) -> Result<BTreeMap<u16, ProxyTrust>> {
        self.proxy_protocol_accept
            .iter()
            .map(|(&port, policy)| {
                let (sources, direct_tls) = match policy {
                    ProxyAccept::Required(sources) => (sources, false),
                    ProxyAccept::FromTrusted { from_trusted } => (from_trusted, true),
                };
                if direct_tls && !self.sites.iter().any(|site| site.tls && site.listen.unwrap_or(self.https_addr).port() == port)
                    && !self.streams.iter().any(|stream| stream.listen.port() == port && stream.mode == StreamMode::TlsPassthrough) {
                    bail!("proxy_protocol_accept from_trusted requires an HTTPS or TLS passthrough listener on port {port}");
                }
                if port == 0 || sources.is_empty() {
                    bail!(
                        "proxy_protocol_accept requires a fixed port and trusted source addresses"
                    );
                }
                let has_listener = !self.sites.is_empty() && self.http_addr.port() == port
                    || self.sites.iter().any(|site| {
                        site.tls && site.listen.unwrap_or(self.https_addr).port() == port
                    })
                    || self
                        .streams
                        .iter()
                        .any(|stream| stream.listen.port() == port);
                if !has_listener {
                    bail!("proxy_protocol_accept port {port} has no listener");
                }
                let networks = sources
                    .iter()
                    .map(|source| {
                        let network = source
                            .parse::<ipnet::IpNet>()
                            .or_else(|_| source.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                            .with_context(|| {
                                format!("invalid PROXY protocol trusted source {source:?}")
                            })?;
                        let network = match network {
                            ipnet::IpNet::V6(v6) if v6.prefix_len() >= 96 => {
                                if let Some(v4) = v6.network().to_ipv4_mapped() {
                                    ipnet::IpNet::V4(
                                        ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
                                            .expect("v6 prefix_len >= 96 yields valid v4 prefix"),
                                    )
                                } else {
                                    ipnet::IpNet::V6(v6)
                                }
                            }
                            other => other,
                        };
                        if network.prefix_len() == 0 {
                            bail!("proxy_protocol_accept cannot trust all addresses");
                        }
                        Ok(network)
                    })
                    .collect::<Result<_>>()?;
                Ok((port, ProxyTrust { networks, direct_tls }))
            })
            .collect()
    }

    pub fn cloudflare_config(&self) -> Result<CloudflareConfig> {
        let mut config = CloudflareConfig::new(self.cloudflare.api_token.clone());
        config.zone_token = self.cloudflare.zone_token.clone();
        if let Some(base) = &self.cloudflare.api_base {
            config.api_base = base.clone();
        }
        config.timeout = Duration::from_secs(self.cloudflare.timeout_secs.max(1));
        config.retries = self.cloudflare.retries;
        Ok(config)
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }
}

pub(crate) fn validate_http_upstreams(upstreams: &[String]) -> Result<()> {
    for upstream in upstreams {
        let url =
            url::Url::parse(upstream).with_context(|| format!("invalid upstream {upstream:?}"))?;
        if !matches!(url.scheme(), "http" | "https" | "h2c") || url.host_str().is_none() {
            bail!("upstream must be an absolute http://, https:// or h2c:// URL: {upstream}");
        }
        if url.port() == Some(0) {
            bail!("upstream port must be in 1..65535: {upstream}");
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("upstream must be an origin URL without credentials, query or fragment");
        }
        if !url.path().is_empty() && url.path() != "/" {
            bail!(
                "upstream paths are not supported; use an origin URL such as http://127.0.0.1:9000"
            );
        }
        let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
        authority
            .parse::<http::uri::Authority>()
            .with_context(|| format!("invalid upstream authority in {upstream:?}"))?;
    }
    Ok(())
}

impl SiteConfig {
    pub fn matches_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        self.hosts.iter().any(|pattern| {
            let pattern = pattern.trim_end_matches('.');
            pattern == "*"
                || pattern.eq_ignore_ascii_case(host)
                || pattern.strip_prefix("*.").is_some_and(|suffix| {
                    host.split_once('.').is_some_and(|(label, rest)| {
                        !label.is_empty() && rest.eq_ignore_ascii_case(suffix)
                    })
                })
        })
    }

    pub fn index_files(&self) -> Vec<&str> {
        if self.index.is_empty() {
            vec!["index.html", "index.htm"]
        } else {
            self.index.iter().map(String::as_str).collect()
        }
    }
}

fn validate_sni_pattern(pattern: &str) -> Result<()> {
    let name = pattern.trim_end_matches('.').to_ascii_lowercase();
    if name == "*" {
        return Ok(());
    }
    let domain = name.strip_prefix("*.").unwrap_or(&name);
    if name.is_empty()
        || domain.split('.').any(|label| {
            label.is_empty()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || label.starts_with('-')
                || label.ends_with('-')
        })
        || name != "*" && name.contains('*') && !name.starts_with("*.")
    {
        bail!("invalid SNI pattern {pattern:?}");
    }
    Ok(())
}

fn validate_tcp_upstream(upstream: &str) -> Result<()> {
    if let Ok(addr) = upstream.parse::<SocketAddr>() {
        if addr.port() == 0 {
            bail!("invalid TCP upstream {upstream:?}; port must be 1..65535");
        }
        return Ok(());
    }
    let (host, port) = upstream
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid TCP upstream {upstream:?}; expected host:port"))?;
    if host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.chars().any(char::is_whitespace)
        || host.contains(':') && !(host.starts_with('[') && host.ends_with(']'))
    {
        bail!("invalid TCP upstream {upstream:?}; expected host:port");
    }
    if host.starts_with('[')
        && (!host.ends_with(']')
            || host[1..host.len() - 1]
                .parse::<std::net::Ipv6Addr>()
                .is_err())
    {
        bail!("invalid TCP upstream {upstream:?}; malformed IPv6 address");
    }
    if port.parse::<u16>().ok().filter(|port| *port > 0).is_none() {
        bail!("invalid TCP upstream {upstream:?}; port must be 1..65535");
    }
    Ok(())
}

const MAX_ENV_EXPANDED_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn expand_env_placeholders(input: &str) -> Result<String> {
    expand_env_placeholders_with(input, |name| env::var(name).ok())
}

pub(crate) fn expand_env_placeholders_with(
    input: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String> {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{env.") {
        output.push_str(&rest[..start]);
        let after_start = &rest[start + 5..];
        let Some(end) = after_start.find('}') else {
            bail!("unterminated environment placeholder");
        };
        let name = &after_start[..end];
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            bail!("invalid environment variable name {name:?}");
        }
        let value =
            lookup(name).ok_or_else(|| anyhow!("environment variable {name} is not set"))?;
        if output.len().saturating_add(value.len()) > MAX_ENV_EXPANDED_BYTES {
            bail!("expanded environment value exceeds {MAX_ENV_EXPANDED_BYTES} bytes");
        }
        output.push_str(&value);
        rest = &after_start[end + 1..];
    }
    if output.len().saturating_add(rest.len()) > MAX_ENV_EXPANDED_BYTES {
        bail!("expanded environment value exceeds {MAX_ENV_EXPANDED_BYTES} bytes");
    }
    output.push_str(rest);
    Ok(output)
}

fn expand_json_env(value: &mut serde_json::Value, total_bytes: &mut usize) -> Result<()> {
    expand_json_env_with(value, total_bytes, &|name| env::var(name).ok())
}

fn expand_json_env_with(
    value: &mut serde_json::Value,
    total_bytes: &mut usize,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<()> {
    match value {
        serde_json::Value::String(text) => {
            if text.contains("{env.") {
                let expanded = expand_env_placeholders_with(text, lookup)?;
                *total_bytes = total_bytes.saturating_add(expanded.len());
                if *total_bytes > MAX_ENV_EXPANDED_BYTES {
                    bail!("expanded JSON configuration exceeds {MAX_ENV_EXPANDED_BYTES} bytes");
                }
                *text = expanded;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                expand_json_env_with(item, total_bytes, lookup)?;
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                expand_json_env_with(item, total_bytes, lookup)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn default_http_addr() -> SocketAddr {
    "0.0.0.0:80".parse().expect("valid default address")
}
fn default_https_addr() -> SocketAddr {
    "0.0.0.0:443".parse().expect("valid default address")
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("./raddy-data")
}
fn default_acme_ca() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_request_timeout() -> u64 {
    60
}
fn default_max_header_size() -> usize {
    64 * 1024
}
fn default_static_cache_entries() -> usize {
    1024
}
fn default_static_cache_ttl() -> u64 {
    30
}
fn default_stream_connect_timeout() -> u64 {
    10
}
fn default_stream_idle_timeout() -> u64 {
    300
}
fn default_stream_handshake_timeout() -> u64 {
    10
}
fn default_stream_handshake_limit() -> usize {
    16384
}
fn default_cloudflare_timeout() -> u64 {
    30
}
fn default_cloudflare_retries() -> usize {
    3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(port: u16) -> StreamConfig {
        StreamConfig {
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            mode: StreamMode::Tcp,
            routes: vec![StreamRouteConfig {
                sni: None,
                upstreams: vec!["127.0.0.1:9000".to_owned()],
                proxy_protocol: None,
            }],
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            handshake_timeout_secs: 10,
            max_handshake_bytes: 16384,
        }
    }

    fn site(_port: u16, tls: bool) -> SiteConfig {
        SiteConfig {
            hosts: vec!["example.com".to_owned()],
            tls,
            ..SiteConfig::default()
        }
    }

    #[test]
    fn http_and_https_cannot_share_one_port() {
        let addr = "127.0.0.1:8443".parse().unwrap();
        let config = Config {
            http_addr: addr,
            https_addr: addr,
            sites: vec![site(8443, true)],
            ..Config::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("HTTP and HTTPS listeners cannot share"),
            "{error}"
        );
    }

    #[test]
    fn a_stream_cannot_use_the_http_listener_port() {
        let config = Config {
            http_addr: "127.0.0.1:8080".parse().unwrap(),
            sites: vec![site(8080, false)],
            streams: vec![stream(8080)],
            ..Config::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("conflicts with the HTTP listener"),
            "{error}"
        );
    }

    #[test]
    fn tcp_and_https_share_the_same_bind_address() {
        let config = Config {
            https_addr: "127.0.0.1:8443".parse().unwrap(),
            sites: vec![SiteConfig {
                certificate_file: Some("cert.pem".into()),
                private_key_file: Some("key.pem".into()),
                ..site(8443, true)
            }],
            streams: vec![stream(8443)],
            ..Config::default()
        };
        config.validate().unwrap();
        let mut config = config;
        config.streams[0].listen.set_ip("0.0.0.0".parse().unwrap());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("must use the same bind address")
        );
    }

    #[test]
    fn two_streams_cannot_share_one_port() {
        let config = Config {
            streams: vec![stream(9000), stream(9000)],
            ..Config::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("conflicts with another stream listener"),
            "{error}"
        );
    }

    #[test]
    fn a_tls_passthrough_may_use_the_https_port_without_termination() {
        let config = Config {
            https_addr: "127.0.0.1:8443".parse().unwrap(),
            sites: vec![site(8443, false)],
            streams: vec![StreamConfig {
                mode: StreamMode::TlsPassthrough,
                routes: vec![StreamRouteConfig {
                    sni: Some("example.com".to_owned()),
                    upstreams: vec!["127.0.0.1:9000".to_owned()],
                    proxy_protocol: None,
                }],
                ..stream(8443)
            }],
            ..Config::default()
        };
        config.validate().unwrap();
    }

    #[test]
    fn cloudflare_defaults_match_when_omitted_in_json() {
        let cfg: Config = serde_json::from_str(r#"{"sites":[]}"#).unwrap();
        assert_eq!(cfg.cloudflare.timeout_secs, 30);
        assert_eq!(cfg.cloudflare.retries, 3);
        let explicit: Config = serde_json::from_str(r#"{"cloudflare":{}}"#).unwrap();
        assert_eq!(explicit.cloudflare.timeout_secs, 30);
        assert_eq!(explicit.cloudflare.retries, 3);
    }

    #[test]
    fn dns01_validates_hostnames_and_rejects_ips_and_bad_wildcards() {
        let token = "a".repeat(40);
        for bad_host in ["127.0.0.1", "[::1]", "foo.*.example.com", "*."] {
            let config = Config {
                cloudflare: CloudflareSettings {
                    api_token: token.clone(),
                    ..CloudflareSettings::default()
                },
                sites: vec![SiteConfig {
                    hosts: vec![bad_host.to_owned()],
                    tls: true,
                    ..SiteConfig::default()
                }],
                ..Config::default()
            };
            assert!(config.validate().is_err(), "{bad_host}");
        }
    }

    #[test]
    fn proxy_protocol_canonicalizes_ipv4_mapped_ipv6_sources() {
        let mut config = Config {
            streams: vec![stream(9000)],
            ..Config::default()
        };
        config.proxy_protocol_accept.insert(
            9000,
            ProxyAccept::Required(vec![
                "::ffff:10.0.0.1".to_owned(),
                "::ffff:10.0.0.0/120".to_owned(),
            ]),
        );
        let nets = config.proxy_protocol_networks().unwrap();
        assert_eq!(nets[&9000].networks[0].to_string(), "10.0.0.1/32");
        assert_eq!(nets[&9000].networks[1].to_string(), "10.0.0.0/24");

        config.proxy_protocol_accept.insert(
            9000,
            ProxyAccept::Required(vec!["::ffff:0:0/96".to_owned()]),
        );
        assert!(config.proxy_protocol_networks().is_err());
    }

    #[test]
    fn max_handshake_bytes_allows_up_to_65536() {
        let mut config = Config {
            streams: vec![stream(9000)],
            ..Config::default()
        };
        config.streams[0].max_handshake_bytes = 65536;
        config.validate().unwrap();
        config.streams[0].max_handshake_bytes = 65537;
        assert!(config.validate().is_err());
    }

    #[test]
    fn upstreams_reject_port_zero_and_invalid_h2c_authority() {
        assert!(validate_tcp_upstream("127.0.0.1:0").is_err());
        assert!(validate_tcp_upstream("[::1]:0").is_err());
        assert!(validate_tcp_upstream("localhost:0").is_err());
        assert!(validate_tcp_upstream("[not:ip]:443").is_err());
        assert!(validate_tcp_upstream("127.0.0.1:443").is_ok());

        assert!(validate_http_upstreams(&["http://127.0.0.1:0".to_owned()]).is_err());
        assert!(validate_http_upstreams(&["h2c://foo%20bar:80".to_owned()]).is_err());
        assert!(validate_http_upstreams(&["h2c://127.0.0.1:8080".to_owned()]).is_ok());
    }

    #[test]
    fn json_config_rejects_unknown_fields_and_safely_expands_env() {
        assert!(serde_json::from_str::<Config>(r#"{"unknown_option": true}"#).is_err());
        assert!(serde_json::from_str::<ProxySettings>(r#"{"http_pool": false}"#).is_err());

        let mut value: serde_json::Value = serde_json::json!({
            "sites": [{
                "hosts": ["example.test"],
                "tls": false,
                "responses": [{"body": "msg: {env.MSG}"}]
            }]
        });
        expand_json_env_with(&mut value, &mut 0, &|name| match name {
            "MSG" => Some(r#"quote" and \slash and "redirect_http": false"#.to_owned()),
            _ => None,
        })
        .unwrap();
        let config: Config = serde_json::from_value(value).unwrap();
        assert!(config.redirect_http);
        assert_eq!(
            config.sites[0].responses[0].body,
            r#"msg: quote" and \slash and "redirect_http": false"#
        );
    }
}
