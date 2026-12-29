use std::{
    collections::BTreeMap,
    env, fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cloudflare::CloudflareConfig;

/// Address for the local metrics/health HTTP listener (`metrics_addr`).
///
/// Accepts either a TCP socket address (e.g. `127.0.0.1:9100`) or a Unix domain
/// socket path (e.g. `unix:///etc/raddy/metrics.sock`, `unix//etc/raddy/metrics.sock`,
/// `unix:/etc/raddy/metrics.sock`, or `unix/metrics.sock`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MetricsAddr {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl MetricsAddr {
    pub fn tcp(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(addr) => Some(*addr),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }

    #[cfg(unix)]
    pub fn unix_path(&self) -> Option<&Path> {
        match self {
            Self::Tcp(_) => None,
            Self::Unix(path) => Some(path.as_path()),
        }
    }
}

impl From<SocketAddr> for MetricsAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::Tcp(addr)
    }
}

impl fmt::Display for MetricsAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            #[cfg(unix)]
            Self::Unix(path) => {
                if path.is_absolute() {
                    write!(f, "unix://{}", path.display())
                } else {
                    write!(f, "unix/{}", path.display())
                }
            }
        }
    }
}

impl FromStr for MetricsAddr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if let Some(path) = parse_unix_socket_path(trimmed) {
            validate_unix_socket_path_for(path, trimmed, "metrics_addr")?;
            #[cfg(unix)]
            {
                return Ok(Self::Unix(PathBuf::from(path)));
            }
            #[cfg(not(unix))]
            {
                bail!(
                    "Unix domain socket metrics_addr is only supported on Unix platforms: {trimmed:?}"
                );
            }
        }
        if trimmed.starts_with("unix:") || trimmed.starts_with("unix/") {
            bail!(
                "invalid Unix domain socket metrics_addr {trimmed:?}; expected unix:///abs/path.sock, unix//abs/path.sock, or unix/rel/path.sock"
            );
        }
        let addr = trimmed
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid metrics_addr {trimmed:?}"))?;
        Ok(Self::Tcp(addr))
    }
}

impl Serialize for MetricsAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MetricsAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsCipherPreference {
    #[default]
    Auto,
    Client,
    Aes128,
    Chacha20,
    /// Match nginx + OpenSSL 3 cipher preference:
    /// TLS 1.3: AES_256_GCM -> CHACHA20 -> AES_128_GCM;
    /// TLS 1.2: ECDHE-ECDSA-AES128-GCM -> ECDHE-RSA-AES128-GCM -> AES256 -> CHACHA20,
    /// enforcing server order (`ignore_client_order = true`).
    Nginx,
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
            Self::Client | Self::Nginx => None,
            Self::Aes128 => Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            Self::Chacha20 => Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        }
    }
}

pub fn parse_tls_cipher_suite_name(raw: &str) -> Option<rustls::CipherSuite> {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "TLS_AES_256_GCM_SHA384" | "TLS13_AES_256_GCM_SHA384" | "AES_256_GCM_SHA384" => {
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        }
        "TLS_AES_128_GCM_SHA256" | "TLS13_AES_128_GCM_SHA256" | "AES_128_GCM_SHA256" => {
            Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        }
        "TLS_CHACHA20_POLY1305_SHA256"
        | "TLS13_CHACHA20_POLY1305_SHA256"
        | "CHACHA20_POLY1305_SHA256" => Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        "ECDHE_ECDSA_AES128_GCM_SHA256" | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        }
        "ECDHE_ECDSA_AES256_GCM_SHA384" | "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
        }
        "ECDHE_ECDSA_CHACHA20_POLY1305"
        | "ECDHE_ECDSA_CHACHA20_POLY1305_SHA256"
        | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        "ECDHE_RSA_AES128_GCM_SHA256" | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            Some(rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
        }
        "ECDHE_RSA_AES256_GCM_SHA384" | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            Some(rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
        }
        "ECDHE_RSA_CHACHA20_POLY1305"
        | "ECDHE_RSA_CHACHA20_POLY1305_SHA256"
        | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Some(rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        _ => None,
    }
}

const SUPPORTED_TLS_CIPHERS: &[rustls::CipherSuite] = &[
    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

const SUPPORTED_TLS_CIPHER_HELP: &str = "supported TLS 1.2/1.3 AEAD suites: \
TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256, \
ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256, \
ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, \
ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-CHACHA20-POLY1305 \
(and OpenSSL aliases such as HIGH:!aNULL:!MD5)";

fn suite_strength_bits(suite: rustls::CipherSuite) -> u16 {
    match suite {
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 256,
        _ => 128,
    }
}

fn match_openssl_cipher_term(term: &str) -> Result<Vec<rustls::CipherSuite>> {
    if let Some(suite) = parse_tls_cipher_suite_name(term) {
        return Ok(vec![suite]);
    }
    let norm = term.trim().to_ascii_uppercase().replace('-', "_");
    let matched: Vec<rustls::CipherSuite> = match norm.as_str() {
        "HIGH"
        | "DEFAULT"
        | "ALL"
        | "COMPLEMENTOFDEFAULT"
        | "COMPLEMENTOFALL"
        | "KEECDH"
        | "EECDH"
        | "ECDHE"
        | "AEAD"
        | "SHA2" => SUPPORTED_TLS_CIPHERS.to_vec(),
        "TLSV1.3" | "TLSV1_3" | "TLS13" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                )
            })
            .collect(),
        "TLSV1.2" | "TLSV1_2" | "TLS12" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                !matches!(
                    s,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                )
            })
            .collect(),
        "AES" | "AESGCM" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                !matches!(
                    s,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                )
            })
            .collect(),
        "AES128" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                )
            })
            .collect(),
        "AES256" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                )
            })
            .collect(),
        "CHACHA20" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                )
            })
            .collect(),
        "ECDSA" | "AECDSA" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                )
            })
            .collect(),
        "RSA" | "ARSA" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                )
            })
            .collect(),
        "SHA256" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                )
            })
            .collect(),
        "SHA384" => SUPPORTED_TLS_CIPHERS
            .iter()
            .copied()
            .filter(|s| {
                matches!(
                    s,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                )
            })
            .collect(),
        "ANULL" | "ENULL" | "NULL" | "MD5" | "RC4" | "DES" | "3DES" | "LOW" | "MEDIUM" | "EXP"
        | "EXPORT" | "EXPORT40" | "EXPORT56" | "PSK" | "SRP" | "DSS" | "SEED" | "IDEA"
        | "CAMELLIA" | "ARIA" | "SHA" | "SHA1" | "KRSA" | "DH" | "DHE" | "EDH" | "ADH"
        | "AECDH" | "SSLV2" | "SSLV3" | "TLSV1" | "TLSV1.0" | "TLSV1.1" | "AESCCM" | "AESCCM8" => {
            Vec::new()
        }
        _ => {
            bail!(
                "unsupported TLS cipher or OpenSSL alias {term:?}; rustls only supports TLS 1.2/1.3 AEAD suites ({SUPPORTED_TLS_CIPHER_HELP})"
            );
        }
    };
    Ok(matched)
}

fn match_openssl_cipher_expr(expr: &str) -> Result<Vec<rustls::CipherSuite>> {
    let mut parts = expr.split('+').map(str::trim).filter(|s| !s.is_empty());
    let Some(first) = parts.next() else {
        return Ok(Vec::new());
    };
    let mut set = match_openssl_cipher_term(first)?;
    for part in parts {
        let other = match_openssl_cipher_term(part)?;
        set.retain(|suite| other.contains(suite));
    }
    Ok(set)
}

pub fn resolve_tls_cipher_suites(specs: &[String]) -> Result<Vec<rustls::CipherSuite>> {
    let mut selected: Vec<rustls::CipherSuite> = Vec::new();
    let mut permanently_excluded: Vec<rustls::CipherSuite> = Vec::new();
    let mut had_token = false;

    for spec in specs {
        for raw in spec.split([':', ',', ' ']) {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            had_token = true;
            if let Some(rest) = token.strip_prefix('!') {
                let matched = match_openssl_cipher_expr(rest)?;
                for suite in matched {
                    if !permanently_excluded.contains(&suite) {
                        permanently_excluded.push(suite);
                    }
                    selected.retain(|s| *s != suite);
                }
            } else if let Some(rest) = token.strip_prefix('-') {
                let matched = match_openssl_cipher_expr(rest)?;
                selected.retain(|s| !matched.contains(s));
            } else if let Some(rest) = token.strip_prefix('+') {
                let matched = match_openssl_cipher_expr(rest)?;
                let mut moved = Vec::new();
                selected.retain(|s| {
                    if matched.contains(s) {
                        moved.push(*s);
                        false
                    } else {
                        true
                    }
                });
                selected.extend(moved);
            } else if let Some(directive) = token.strip_prefix('@') {
                let upper = directive.to_ascii_uppercase();
                if upper == "STRENGTH" {
                    selected.sort_by_key(|s| std::cmp::Reverse(suite_strength_bits(*s)));
                } else if let Some(level) = upper.strip_prefix("SECLEVEL=") {
                    let level: u8 = level
                        .parse()
                        .map_err(|_| anyhow!("invalid OpenSSL @SECLEVEL directive {token:?}"))?;
                    if level >= 5 {
                        selected.retain(|s| suite_strength_bits(*s) >= 256);
                        permanently_excluded.extend(
                            SUPPORTED_TLS_CIPHERS
                                .iter()
                                .copied()
                                .filter(|s| suite_strength_bits(*s) < 256),
                        );
                    }
                } else {
                    bail!(
                        "unsupported OpenSSL cipher directive {token:?}; {SUPPORTED_TLS_CIPHER_HELP}"
                    );
                }
            } else {
                let matched = match_openssl_cipher_expr(token)?;
                if matched.is_empty() {
                    bail!(
                        "unsupported or legacy TLS cipher {token:?}: rustls supports only TLS 1.2/1.3 AEAD suites; {SUPPORTED_TLS_CIPHER_HELP}"
                    );
                }
                for suite in matched {
                    if !permanently_excluded.contains(&suite) && !selected.contains(&suite) {
                        selected.push(suite);
                    }
                }
            }
        }
    }

    if !had_token || selected.is_empty() {
        bail!(
            "tls_ciphers produced an empty cipher suite list from {specs:?}; {SUPPORTED_TLS_CIPHER_HELP}"
        );
    }
    Ok(selected)
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsMinVersion {
    #[default]
    #[serde(alias = "1.2", alias = "tls1.2")]
    Tls12,
    #[serde(alias = "1.3", alias = "tls1.3")]
    Tls13,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsAlpnMode {
    /// Strictly enforce RFC 7301 ALPN matching (`h2`, `http/1.1`; send `no_application_protocol` on mismatch).
    #[default]
    Strict,
    /// Match nginx 1.21.4+: accept `h2`, `http/1.1`, `http/1.0`, `http/0.9` and send fatal
    /// `no_application_protocol` alert on unknown ALPN. Handshakes without ALPN proceed as HTTP/1.1.
    Nginx,
    /// Ignore unknown client ALPN values and fall back to HTTP/1.1 without sending a fatal alert.
    Permissive,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Http1Profile {
    #[default]
    Default,
    /// Match nginx HTTP/1.1 wire behavior: Title-Case headers, nginx header order
    /// (`Server`, `Date`, `Content-Type`, `Content-Length`, `Connection`), `Server: nginx`,
    /// byte-identical nginx HTML error pages (400/404/408/413/414/494/497), and close after 400.
    Nginx,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum H2Profile {
    #[default]
    Default,
    /// Match nginx HTTP/2 SETTINGS wire format (`3=128, 4=65536, 5=16777215`,
    /// `WINDOW_UPDATE 2147418112`, no `SETTINGS_MAX_HEADER_LIST_SIZE`, frame order
    /// `SETTINGS -> WINDOW_UPDATE -> SETTINGS ACK`).
    Nginx,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerProfile {
    #[default]
    Default,
    /// Composite profile matching nginx 1.28 + OpenSSL 3 across TLS, HTTP/1.1, HTTP/2, and timeouts.
    #[serde(alias = "nginx-1.28-openssl-3", alias = "nginx")]
    Nginx128Openssl3,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BlockingTelemetryConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_db: Option<PathBuf>,
    pub top_asns: usize,
    pub failed_hello_ring: usize,
    pub small_drop_min_bytes: u64,
    pub small_drop_max_bytes: u64,
    #[serde(default = "default_blocking_telemetry_stall_timeout_secs")]
    pub stall_timeout_secs: u64,
    #[serde(default = "default_blocking_telemetry_max_sni_labels")]
    pub max_sni_labels: usize,
}

fn default_blocking_telemetry_stall_timeout_secs() -> u64 {
    5
}

fn default_blocking_telemetry_max_sni_labels() -> usize {
    64
}

impl Default for BlockingTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            asn_db: None,
            top_asns: 32,
            failed_hello_ring: 0,
            small_drop_min_bytes: 14 * 1024,
            small_drop_max_bytes: 64 * 1024,
            stall_timeout_secs: default_blocking_telemetry_stall_timeout_secs(),
            max_sni_labels: default_blocking_telemetry_max_sni_labels(),
        }
    }
}

impl BlockingTelemetryConfig {
    pub(crate) fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if let Some(path) = &self.asn_db
            && path.as_os_str().is_empty()
        {
            bail!("blocking_telemetry.asn_db must not be empty");
        }
        if self.top_asns == 0 || self.top_asns > 1024 {
            bail!("blocking_telemetry.top_asns must be between 1 and 1024");
        }
        if self.max_sni_labels == 0 || self.max_sni_labels > 1024 {
            bail!("blocking_telemetry.max_sni_labels must be between 1 and 1024");
        }
        if self.failed_hello_ring > 4096 {
            bail!("blocking_telemetry.failed_hello_ring must be <= 4096");
        }
        if self.small_drop_min_bytes == 0 || self.small_drop_min_bytes >= self.small_drop_max_bytes
        {
            bail!("blocking_telemetry small_drop_min_bytes must be > 0 and < small_drop_max_bytes");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TcpKeepaliveConfig {
    pub enabled: bool,
    pub idle_secs: u64,
    pub interval_secs: u64,
    pub retries: u32,
}

impl Default for TcpKeepaliveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            idle_secs: 60,
            interval_secs: 15,
            retries: 4,
        }
    }
}

impl TcpKeepaliveConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.enabled && (self.idle_secs == 0 || self.interval_secs == 0 || self.retries == 0) {
            bail!("tcp_keepalive idle_secs, interval_secs, and retries must be greater than zero");
        }
        Ok(())
    }

    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessLogMode {
    #[default]
    Off,
    Stdout,
    Stderr,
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
    #[serde(skip)]
    pub(crate) data_dir_explicit: bool,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default = "default_acme_ca")]
    pub acme_ca: String,
    #[serde(default)]
    pub cloudflare: CloudflareSettings,
    #[serde(default)]
    pub hostup: HostupSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dns_provider: Option<DnsChallengeProvider>,
    #[serde(default)]
    pub profile: ServerProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cipher_preference: Option<TlsCipherPreference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_ciphers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_prefer_server_ciphers: Option<bool>,
    #[serde(default)]
    pub tls_min_version: TlsMinVersion,
    #[serde(default = "default_true")]
    pub tls_session_tickets: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_alpn_mode: Option<TlsAlpnMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http1_profile: Option<Http1Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_header_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub redirect_http: bool,
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_max_header_size")]
    pub max_header_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_line_size: Option<usize>,
    #[serde(default)]
    pub max_connections: usize,
    #[serde(default)]
    pub max_connections_per_ip: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_addr: Option<MetricsAddr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub metrics_addr_off: bool,
    #[serde(skip)]
    pub metrics_addr_implicit: bool,
    #[serde(default)]
    pub access_log: AccessLogMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    #[serde(default, skip_serializing_if = "TcpKeepaliveConfig::is_default")]
    pub tcp_keepalive: TcpKeepaliveConfig,
    #[serde(default = "default_static_cache_entries")]
    pub static_cache_entries: usize,
    #[serde(default = "default_static_cache_ttl")]
    pub static_cache_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_keepalive_interval_secs: Option<u64>,
    #[serde(default = "default_h2_keepalive_timeout")]
    pub h2_keepalive_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_max_frame_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_profile: Option<H2Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_max_concurrent_streams: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_initial_stream_window_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_initial_connection_window_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_stream_window_limit: Option<u32>,
    #[serde(default = "default_h2c_initial_stream_window_size")]
    pub h2c_initial_stream_window_size: u32,
    #[serde(default = "default_h2c_initial_connection_window_size")]
    pub h2c_initial_connection_window_size: u32,
    #[serde(default = "default_true")]
    pub h2c_retry_stale_get: bool,
    #[serde(default, skip_serializing_if = "BlockingTelemetryConfig::is_disabled")]
    pub blocking_telemetry: BlockingTelemetryConfig,
    #[serde(
        default,
        skip_serializing_if = "crate::xhttp_session::XhttpResumptionConfig::is_disabled"
    )]
    pub xhttp_resumption: crate::xhttp_session::XhttpResumptionConfig,
    #[serde(
        default,
        skip_serializing_if = "crate::client_reports::ClientReportsConfig::is_disabled"
    )]
    pub client_reports: crate::client_reports::ClientReportsConfig,
    #[serde(
        default,
        skip_serializing_if = "crate::shaping::PacketShapingConfig::is_disabled"
    )]
    pub packet_shaping: crate::shaping::PacketShapingConfig,
    #[serde(default, skip_serializing_if = "crate::mesh::MeshConfig::is_disabled")]
    pub mesh: crate::mesh::MeshConfig,
    #[serde(default, skip_serializing_if = "crate::drr::DrrConfig::is_disabled")]
    pub drr: crate::drr::DrrConfig,
    #[serde(
        default,
        skip_serializing_if = "crate::probe_detector::ProbeDetectorConfig::is_disabled"
    )]
    pub probe_detector: crate::probe_detector::ProbeDetectorConfig,
    #[serde(default = "default_upgrade_timeout_secs")]
    pub upgrade_timeout_secs: u64,
    #[serde(default = "default_upgrade_drain_timeout_secs")]
    pub upgrade_drain_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub freebind: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies_file: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ip_headers: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_sites")]
    pub sites: Vec<SiteConfig>,
    #[serde(default, deserialize_with = "deserialize_streams")]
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

pub const DEFAULT_UDP_IDLE_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_UDP_MAX_SESSIONS: usize = 4096;
pub const MAX_UDP_MAX_SESSIONS: usize = 1_000_000;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum StreamMode {
    #[default]
    Tcp,
    TlsPassthrough,
    TlsTerminate,
    Udp,
    QuicPassthrough,
}

impl StreamMode {
    pub fn is_udp(&self) -> bool {
        matches!(self, Self::Udp | Self::QuicPassthrough)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    pub listen: SocketAddr,
    #[serde(rename = "type", default)]
    pub mode: StreamMode,
    pub routes: Vec<StreamRouteConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<CertificateFilePair>,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        alias = "internal"
    )]
    pub tls_internal: bool,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        alias = "on_demand"
    )]
    pub tls_on_demand: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", alias = "acme")]
    pub tls_acme: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_provider: Option<DnsChallengeProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_alpn: Vec<String>,
    #[serde(default = "default_stream_connect_timeout")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_stream_idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_stream_handshake_timeout")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_stream_handshake_limit")]
    pub max_handshake_bytes: usize,
    #[serde(
        default = "default_stream_max_sessions",
        skip_serializing_if = "is_default_stream_max_sessions"
    )]
    pub max_sessions: usize,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            mode: StreamMode::Tcp,
            routes: Vec::new(),
            certificates: Vec::new(),
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            tls_alpn: Vec::new(),
            connect_timeout_secs: default_stream_connect_timeout(),
            idle_timeout_secs: default_stream_idle_timeout(),
            handshake_timeout_secs: default_stream_handshake_timeout(),
            max_handshake_bytes: default_stream_handshake_limit(),
            max_sessions: default_stream_max_sessions(),
        }
    }
}

impl StreamConfig {
    pub fn effective_idle_timeout(&self) -> Option<Duration> {
        (self.idle_timeout_secs > 0).then(|| Duration::from_secs(self.idle_timeout_secs))
    }

    pub fn effective_route_alpn<'a>(&'a self, route: &'a StreamRouteConfig) -> &'a [String] {
        if !route.tls_alpn.is_empty() {
            &route.tls_alpn
        } else {
            &self.tls_alpn
        }
    }

    pub fn route_uses_acme(&self, route: &StreamRouteConfig) -> bool {
        self.mode == StreamMode::TlsTerminate
            && (route.tls_acme
                || route.dns_provider.is_some()
                || self.tls_acme
                || self.dns_provider.is_some())
    }

    pub fn uses_acme(&self) -> bool {
        self.mode == StreamMode::TlsTerminate
            && (self.tls_acme
                || self.dns_provider.is_some()
                || self
                    .routes
                    .iter()
                    .any(|r| r.tls_acme || r.dns_provider.is_some()))
    }

    pub fn has_explicit_route_tls_internal(&self) -> bool {
        self.routes.iter().any(|r| r.tls_internal)
    }

    pub fn uses_tls_internal(&self) -> bool {
        self.mode == StreamMode::TlsTerminate
            && (self.tls_internal || self.has_explicit_route_tls_internal())
    }

    pub fn route_uses_tls_internal(&self, route: &StreamRouteConfig) -> bool {
        if self.mode != StreamMode::TlsTerminate || self.route_uses_acme(route) {
            false
        } else if self.has_explicit_route_tls_internal() {
            route.tls_internal
        } else {
            self.tls_internal
        }
    }

    pub fn effective_tls_on_demand(&self) -> bool {
        self.uses_tls_internal()
            && (self.tls_on_demand
                || self
                    .routes
                    .iter()
                    .filter(|r| self.route_uses_tls_internal(r))
                    .any(|r| matches!(r.sni.as_deref().map(str::trim), None | Some("*"))))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamLbPolicy {
    #[default]
    RoundRobin,
    LeastConn,
    LowestLatency,
    IpHash,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamHealthCheckType {
    #[default]
    Tcp,
    Tls,
    Xhttp,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRouteConfig {
    #[serde(default)]
    pub sni: Option<String>,
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub proxy_protocol: Option<crate::proxy_protocol::Version>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_file: Vec<PathBuf>,
    #[serde(default)]
    pub lb_policy: StreamLbPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_duration_secs: Option<u64>,
    #[serde(
        default = "default_stream_max_fails",
        skip_serializing_if = "is_default_stream_max_fails"
    )]
    pub max_fails: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_timeout_secs: Option<u64>,
    #[serde(default)]
    pub health_check_type: StreamHealthCheckType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_tls_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_http_path: Option<String>,
    #[serde(default = "default_stream_health_threshold")]
    pub health_rise: u32,
    #[serde(default = "default_stream_health_threshold")]
    pub health_fall: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_expected_statuses: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_alpn: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        alias = "internal"
    )]
    pub tls_internal: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", alias = "acme")]
    pub tls_acme: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_provider: Option<DnsChallengeProvider>,
    #[serde(
        default,
        skip_serializing_if = "crate::bridge_probe::BridgeProbeConfig::is_disabled"
    )]
    pub bridge_probe: crate::bridge_probe::BridgeProbeConfig,
}

impl Default for StreamRouteConfig {
    fn default() -> Self {
        Self {
            sni: None,
            upstreams: Vec::new(),
            proxy_protocol: None,
            remote_ip: Vec::new(),
            remote_ip_file: Vec::new(),
            lb_policy: StreamLbPolicy::default(),
            fail_duration_secs: None,
            max_fails: default_stream_max_fails(),
            health_interval_secs: None,
            health_timeout_secs: None,
            health_check_type: StreamHealthCheckType::default(),
            health_tls_sni: None,
            health_http_path: None,
            health_rise: default_stream_health_threshold(),
            health_fall: default_stream_health_threshold(),
            health_expected_statuses: Vec::new(),
            tls_alpn: Vec::new(),
            tls_internal: false,
            tls_acme: false,
            dns_provider: None,
            bridge_probe: crate::bridge_probe::BridgeProbeConfig::default(),
        }
    }
}

impl StreamRouteConfig {
    pub fn has_ip_filter(&self) -> bool {
        !self.remote_ip.is_empty() || !self.remote_ip_file.is_empty()
    }

    pub fn compile_remote_ip(&self) -> Result<Option<crate::ip_set::IpSet>> {
        if !self.has_ip_filter() {
            return Ok(None);
        }
        Ok(Some(
            crate::ip_set::IpSet::from_cidrs(&self.remote_ip, &self.remote_ip_file)
                .context("invalid stream remote_ip matcher")?,
        ))
    }

    pub fn effective_fail_duration(&self) -> Option<Duration> {
        if self.upstreams.len() <= 1 {
            return None;
        }
        match self.fail_duration_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(Duration::from_secs(10)),
        }
    }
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

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsChallengeProvider {
    #[default]
    Cloudflare,
    Hostup,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostupSettings {
    #[serde(default)]
    pub api_token: String,
    #[serde(default = "default_hostup_api_token_env")]
    pub api_token_env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    #[serde(default = "default_hostup_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_hostup_retries")]
    pub retries: usize,
}

impl Default for HostupSettings {
    fn default() -> Self {
        Self {
            api_token: String::new(),
            api_token_env: default_hostup_api_token_env(),
            api_base: None,
            timeout_secs: default_hostup_timeout(),
            retries: default_hostup_retries(),
        }
    }
}

impl HostupSettings {
    pub fn resolve_api_token(&self) -> Option<String> {
        let trimmed = self.api_token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
        if !self.api_token_env.is_empty()
            && let Ok(val) = env::var(&self.api_token_env)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        None
    }

    pub fn validate(&self) -> Result<()> {
        if self.resolve_api_token().is_none() {
            bail!(
                "HostUp DNS-01 requires an API token (configure hostup.api_token or set {})",
                if self.api_token_env.is_empty() {
                    "HOSTUP_API_KEY"
                } else {
                    self.api_token_env.as_str()
                }
            );
        }
        if self.timeout_secs == 0 {
            bail!("hostup.timeout_secs must be greater than zero");
        }
        if let Some(base) = &self.api_base {
            let url = url::Url::parse(base)
                .with_context(|| format!("invalid hostup.api_base {base:?}"))?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                bail!("hostup.api_base must be an http:// or https:// URL: {base:?}");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateFilePair {
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
}

pub const DEFAULT_UNIX_SITE_MODE: u32 = 0o660;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSiteListenerSpec {
    pub canonical_path: PathBuf,
    pub bind_path: PathBuf,
    pub mode: u32,
    pub tls: bool,
    pub proxy_protocol: bool,
}

fn serialize_unix_listen<S>(
    path: &Option<PathBuf>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match path {
        Some(p)
            if !p.is_absolute()
                && p.to_str()
                    .is_some_and(|s| s.starts_with("unix/") || s.starts_with("unix:")) =>
        {
            serializer.serialize_str(&format!("./{}", p.display()))
        }
        Some(p) => p.serialize(serializer),
        None => serializer.serialize_none(),
    }
}

fn deserialize_unix_listen<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<PathBuf>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    if let Some(res) = parse_unix_bind_spec(&raw) {
        let (path, mode) = res.map_err(serde::de::Error::custom)?;
        if mode.is_some() {
            return Err(serde::de::Error::custom(
                "specify socket permissions via unix_mode instead of '|mode' in unix_listen",
            ));
        }
        return Ok(Some(path));
    }
    Ok(Some(PathBuf::from(raw)))
}

fn serialize_unix_mode<S>(mode: &Option<u32>, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match mode {
        Some(m) => serializer.serialize_str(&format!("{m:04o}")),
        None => serializer.serialize_none(),
    }
}

fn deserialize_unix_mode<'de, D>(deserializer: D) -> std::result::Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawUnixMode {
        Int(u64),
        Str(String),
    }

    let opt = Option::<RawUnixMode>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(RawUnixMode::Int(v)) => {
            if v == 0 || v > 0o777 {
                return Err(serde::de::Error::custom(format!(
                    "invalid unix_mode {v}: expected non-zero permission mask <= 0o777 (511 decimal) or octal string such as \"0660\" or \"0666\""
                )));
            }
            Ok(Some(v as u32))
        }
        Some(RawUnixMode::Str(s)) => parse_unix_socket_mode(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_unix_listen",
        deserialize_with = "deserialize_unix_listen"
    )]
    pub unix_listen: Option<PathBuf>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_unix_mode",
        deserialize_with = "deserialize_unix_mode"
    )]
    pub unix_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proxy_protocol: bool,
    pub hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub tls: bool,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        alias = "internal"
    )]
    pub tls_internal: bool,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        alias = "on_demand"
    )]
    pub tls_on_demand: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_provider: Option<DnsChallengeProvider>,
    #[serde(default)]
    pub certificate_file: Option<PathBuf>,
    #[serde(default)]
    pub private_key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<CertificateFilePair>,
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
    pub response_headers_ordered: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responses: Vec<RespondConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<crate::routes::HttpRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_log: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_routes: Vec<crate::routes::ErrorRoute>,
    #[serde(
        default,
        skip_serializing_if = "crate::s3_decoy::S3DecoyConfig::is_disabled"
    )]
    pub s3_decoy: crate::s3_decoy::S3DecoyConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_resumption: Option<crate::xhttp_session::XhttpResumptionConfig>,
}

impl SiteConfig {
    pub fn effective_xhttp_resumption<'a>(
        &'a self,
        global: &'a crate::xhttp_session::XhttpResumptionConfig,
    ) -> Option<&'a crate::xhttp_session::XhttpResumptionConfig> {
        if let Some(site_cfg) = self.xhttp_resumption.as_ref() {
            site_cfg.enabled.then_some(site_cfg)
        } else {
            global.enabled.then_some(global)
        }
    }

    pub fn has_b6_to_b15_active(&self, config: &Config) -> bool {
        fn route_has_b6_to_b15(route: &crate::routes::HttpRoute) -> bool {
            match &route.action {
                crate::routes::HttpAction::S3Decoy(cfg) => cfg.enabled,
                crate::routes::HttpAction::ReverseProxy { proxy, .. } => proxy.core_health.enabled,
                crate::routes::HttpAction::Handle { routes, .. }
                | crate::routes::HttpAction::Route { routes } => {
                    routes.iter().any(route_has_b6_to_b15)
                }
                _ => false,
            }
        }
        config.blocking_telemetry.enabled
            || config.client_reports.enabled
            || config.mesh.enabled
            || config.drr.enabled
            || config.probe_detector.enabled
            || self.s3_decoy.enabled
            || self.proxy.core_health.enabled
            || self
                .effective_xhttp_resumption(&config.xhttp_resumption)
                .is_some()
            || self.routes.iter().any(route_has_b6_to_b15)
            || self
                .error_routes
                .iter()
                .any(|er| er.routes.iter().any(route_has_b6_to_b15))
    }
    pub fn configured_certificates(&self) -> Vec<(&Path, &Path)> {
        let mut pairs = Vec::with_capacity(
            usize::from(self.certificate_file.is_some()) + self.certificates.len(),
        );
        if let (Some(cert), Some(key)) = (&self.certificate_file, &self.private_key_file) {
            pairs.push((cert.as_path(), key.as_path()));
        }
        for pair in &self.certificates {
            pairs.push((
                pair.certificate_file.as_path(),
                pair.private_key_file.as_path(),
            ));
        }
        pairs
    }

    pub fn has_configured_certificates(&self) -> bool {
        self.certificate_file.is_some() || !self.certificates.is_empty()
    }

    pub fn uses_acme(&self) -> bool {
        self.tls && !self.tls_internal && !self.has_configured_certificates()
    }

    pub fn effective_tls_on_demand(&self) -> bool {
        self.tls
            && self.tls_internal
            && (self.tls_on_demand || self.hosts.iter().any(|h| h.trim() == "*"))
    }

    pub fn ordered_response_headers(&self) -> Vec<(String, String)> {
        if !self.response_headers_ordered.is_empty() {
            self.response_headers_ordered.clone()
        } else {
            self.response_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }
    }
}

pub fn default_h2c_max_streams_per_conn() -> usize {
    1
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            http1_pool: true,
            h2c_max_streams_per_conn: default_h2c_max_streams_per_conn(),
            lb_policy: ProxyPolicy::default(),
            lb_retries: 0,
            connect_timeout_secs: None,
            response_header_timeout_secs: None,
            stream_idle_timeout_secs: None,
            fail_duration_secs: None,
            health_uri: None,
            health_interval_secs: None,
            health_timeout_secs: None,
            header_up: Vec::new(),
            header_down: Vec::new(),
            proxy_protocol: None,
            tls_insecure_skip_verify: false,
            tls_trusted_ca_certs: None,
            tls_server_name: None,
            h2c_retry_stale_get: None,
            core_health: CoreHealthConfig::default(),
        }
    }
}

fn default_core_health_ping_interval_secs() -> u64 {
    2
}

fn default_core_health_ping_timeout_secs() -> u64 {
    1
}

fn default_core_health_fall() -> u32 {
    2
}

fn default_core_health_rise() -> u32 {
    1
}

fn default_core_health_restart_grace_secs() -> u64 {
    15
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoreDownDecoy {
    #[default]
    S3403,
    SiteDecoy,
}

/// Core upstream `h2c` liveness & restart-resilience configuration (`B11`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CoreHealthConfig {
    pub enabled: bool,
    #[serde(default = "default_core_health_ping_interval_secs")]
    pub ping_interval_secs: u64,
    #[serde(default = "default_core_health_ping_timeout_secs")]
    pub ping_timeout_secs: u64,
    #[serde(default = "default_core_health_fall")]
    pub fall: u32,
    #[serde(default = "default_core_health_rise")]
    pub rise: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_paths: Vec<String>,
    pub decoy_mode: CoreDownDecoy,
    #[serde(default = "default_core_health_restart_grace_secs")]
    pub restart_grace_secs: u64,
}

impl Default for CoreHealthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ping_interval_secs: default_core_health_ping_interval_secs(),
            ping_timeout_secs: default_core_health_ping_timeout_secs(),
            fall: default_core_health_fall(),
            rise: default_core_health_rise(),
            secret_paths: Vec::new(),
            decoy_mode: CoreDownDecoy::S3403,
            restart_grace_secs: default_core_health_restart_grace_secs(),
        }
    }
}

impl CoreHealthConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.ping_interval_secs == 0 {
            bail!("core_health.ping_interval_secs must be positive");
        }
        if self.ping_timeout_secs == 0 {
            bail!("core_health.ping_timeout_secs must be positive");
        }
        if self.fall == 0 {
            bail!("core_health.fall must be at least 1");
        }
        if self.rise == 0 {
            bail!("core_health.rise must be at least 1");
        }
        for path in &self.secret_paths {
            if !path.starts_with('/') || path.contains(['\r', '\n', '\0', ' ']) {
                bail!("core_health.secret_paths entry {path:?} must start with '/'");
            }
        }
        Ok(())
    }

    pub fn matches_secret_path(&self, path: &str) -> bool {
        if self.secret_paths.is_empty() {
            return true;
        }
        let normalized_path = crate::server::normalize_match_path(path);
        let path_lc = normalized_path.to_ascii_lowercase();
        let trimmed_path = if path_lc.len() > 1 {
            path_lc.trim_end_matches('/')
        } else {
            path_lc.as_str()
        };
        self.secret_paths.iter().any(|prefix| {
            let prefix = prefix.trim();
            if prefix.is_empty() {
                return false;
            }
            let normalized_prefix = crate::server::normalize_match_path(prefix);
            let prefix_lc = normalized_prefix.to_ascii_lowercase();
            let trimmed_prefix = if prefix_lc.len() > 1 {
                prefix_lc.trim_end_matches('/')
            } else {
                prefix_lc.as_str()
            };
            if trimmed_prefix == "/" {
                return trimmed_path.starts_with('/');
            }
            trimmed_path == trimmed_prefix
                || trimmed_path
                    .strip_prefix(trimmed_prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxySettings {
    pub http1_pool: bool,
    #[serde(
        default = "default_h2c_max_streams_per_conn",
        alias = "max_streams_per_conn"
    )]
    pub h2c_max_streams_per_conn: usize,
    pub lb_policy: ProxyPolicy,
    pub lb_retries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_header_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_idle_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail_duration_secs: Option<u64>,
    pub health_uri: Option<String>,
    pub health_interval_secs: Option<u64>,
    pub health_timeout_secs: Option<u64>,
    pub header_up: Vec<ProxyHeader>,
    pub header_down: Vec<ProxyHeader>,
    pub proxy_protocol: Option<crate::proxy_protocol::Version>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_insecure_skip_verify: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_trusted_ca_certs: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2c_retry_stale_get: Option<bool>,
    #[serde(default, skip_serializing_if = "CoreHealthConfig::is_disabled")]
    pub core_health: CoreHealthConfig,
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
    pub fn effective_fail_duration(&self, upstream_count: usize) -> Option<Duration> {
        if upstream_count <= 1 {
            return None;
        }
        match self.fail_duration_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(Duration::from_secs(10)),
        }
    }

    pub fn effective_response_header_timeout(&self, request_timeout: Duration) -> Option<Duration> {
        match self.response_header_timeout_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(request_timeout),
        }
    }

    pub fn effective_stream_idle_timeout(&self) -> Option<Duration> {
        match self.stream_idle_timeout_secs {
            None | Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.h2c_max_streams_per_conn > u32::MAX as usize {
            bail!("h2c_max_streams_per_conn must be <= {}", u32::MAX);
        }
        if self.connect_timeout_secs == Some(0) {
            bail!("reverse_proxy connect_timeout must be positive");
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
        if self.tls_insecure_skip_verify && self.tls_trusted_ca_certs.is_some() {
            bail!("tls_insecure_skip_verify and tls_trusted_ca_certs cannot both be set");
        }
        if let Some(ca_path) = &self.tls_trusted_ca_certs
            && ca_path.as_os_str().is_empty()
        {
            bail!("tls_trusted_ca_certs path must not be empty");
        }
        if let Some(sni) = &self.tls_server_name {
            let trimmed = sni.trim();
            if trimmed.is_empty() {
                bail!("tls_server_name must not be empty");
            }
            if !matches!(trimmed, "{http.request.host}" | "{host}") {
                rustls::pki_types::ServerName::try_from(trimmed.to_owned())
                    .map_err(|_| anyhow!("invalid tls_server_name {sni:?}"))?;
            }
        }
        for (headers, upstream) in [(&self.header_up, true), (&self.header_down, false)] {
            for header in headers {
                header.validate(upstream)?;
            }
        }
        self.core_health.validate()?;
        Ok(())
    }
}

impl ProxyHeader {
    pub(crate) fn validate(&self, upstream: bool) -> Result<()> {
        self.validate_literal(upstream)?;
        if let Some(value) = &self.value {
            validate_proxy_header_placeholders(value)?;
        }
        Ok(())
    }

    pub(crate) fn validate_literal(&self, upstream: bool) -> Result<()> {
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

pub fn validate_proxy_header_placeholders(value: &str) -> Result<()> {
    let mut rest = value;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            bail!("unterminated placeholder in proxy header value {value:?}");
        };
        let name = &after[..end];
        if name.contains('{') {
            bail!("unterminated placeholder in proxy header value {value:?}");
        }
        let valid = matches!(
            name,
            "client_ip"
                | "http.vars.client_ip"
                | "remote_ip"
                | "http.request.remote.ip"
                | "remote_host"
                | "http.request.remote.host"
                | "host"
                | "http.request.host"
                | "scheme"
                | "http.request.scheme"
                | "method"
                | "http.request.method"
                | "path"
                | "http.request.uri.path"
                | "query"
                | "http.request.uri.query"
                | "uri"
                | "http.request.uri"
                | "upstream_hostport"
                | "http.reverse_proxy.upstream.hostport"
        ) || name
            .strip_prefix("http.request.header.")
            .is_some_and(|hdr| {
                !hdr.is_empty() && http::HeaderName::from_bytes(hdr.as_bytes()).is_ok()
            });
        if !valid {
            bail!("unsupported placeholder {{{name}}} in proxy header value");
        }
        rest = &after[end + 1..];
    }
    Ok(())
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_ordered: Vec<(String, String)>,
}

fn default_response_status() -> u16 {
    200
}

impl Default for RespondConfig {
    fn default() -> Self {
        Self {
            path: None,
            status: default_response_status(),
            implicit_status: false,
            body: String::new(),
            close: false,
            headers: BTreeMap::new(),
            headers_ordered: Vec::new(),
        }
    }
}

impl RespondConfig {
    pub fn ordered_headers(&self) -> Vec<(String, String)> {
        if !self.headers_ordered.is_empty() {
            self.headers_ordered.clone()
        } else {
            self.headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !(200..=599).contains(&self.status) {
            bail!("respond status must be a final HTTP status in 200..=599");
        }
        if let Some(path) = &self.path {
            crate::routes::validate_match_path(path)?;
        }
        for (name, value) in self
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(
                self.headers_ordered
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
        {
            http::HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid respond header name {name:?}"))?;
            http::HeaderValue::from_str(value)
                .with_context(|| format!("invalid respond header value for {name:?}"))?;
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
            data_dir_explicit: false,
            email: None,
            acme_ca: default_acme_ca(),
            cloudflare: CloudflareSettings::default(),
            hostup: HostupSettings::default(),
            default_dns_provider: None,
            profile: ServerProfile::default(),
            tls_cipher_preference: None,
            tls_ciphers: Vec::new(),
            tls_prefer_server_ciphers: None,
            tls_min_version: TlsMinVersion::default(),
            tls_session_tickets: true,
            tls_alpn_mode: None,
            http1_profile: None,
            server_header: None,
            client_header_timeout_secs: None,
            keepalive_timeout_secs: None,
            redirect_http: true,
            request_timeout_secs: default_request_timeout(),
            max_header_size: default_max_header_size(),
            max_request_line_size: None,
            max_connections: 0,
            max_connections_per_ip: 0,
            metrics_addr: None,
            metrics_addr_off: false,
            metrics_addr_implicit: false,
            access_log: AccessLogMode::Off,
            log_level: None,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            static_cache_entries: default_static_cache_entries(),
            static_cache_ttl_secs: default_static_cache_ttl(),
            h2_keepalive_interval_secs: None,
            h2_keepalive_timeout_secs: default_h2_keepalive_timeout(),
            h2_max_frame_size: None,
            h2_profile: None,
            h2_max_concurrent_streams: None,
            h2_initial_stream_window_size: None,
            h2_initial_connection_window_size: None,
            h2_stream_window_limit: None,
            h2c_initial_stream_window_size: default_h2c_initial_stream_window_size(),
            h2c_initial_connection_window_size: default_h2c_initial_connection_window_size(),
            h2c_retry_stale_get: true,
            blocking_telemetry: BlockingTelemetryConfig::default(),
            xhttp_resumption: crate::xhttp_session::XhttpResumptionConfig::default(),
            client_reports: crate::client_reports::ClientReportsConfig::default(),
            packet_shaping: crate::shaping::PacketShapingConfig::default(),
            mesh: crate::mesh::MeshConfig::default(),
            drr: crate::drr::DrrConfig::default(),
            probe_detector: crate::probe_detector::ProbeDetectorConfig::default(),
            upgrade_timeout_secs: default_upgrade_timeout_secs(),
            upgrade_drain_timeout_secs: default_upgrade_drain_timeout_secs(),
            upgrade_binary: None,
            freebind: false,
            trusted_proxies: Vec::new(),
            trusted_proxies_file: Vec::new(),
            client_ip_headers: Vec::new(),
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
            return tokio::task::spawn_blocking(move || {
                let mut config = crate::caddyfile::parse_file(&source)?;
                config.record_ip_set_source_files();
                Ok::<_, anyhow::Error>(config)
            })
            .await?
            .with_context(|| format!("invalid Caddyfile configuration in {}", path.display()));
        }
        let text = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read configuration {}", path.display()))?;
        let mut value: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("invalid JSON configuration in {}", path.display()))?;
        let has_explicit_data_dir = value
            .as_object()
            .is_some_and(|obj| obj.contains_key("data_dir"));
        expand_json_env(&mut value, &mut 0)?;
        let mut config: Self = serde_json::from_value(value)
            .with_context(|| format!("invalid JSON configuration in {}", path.display()))?;
        config.data_dir_explicit = has_explicit_data_dir;
        config
            .source_files
            .push(tokio::fs::canonicalize(path).await?);
        let base_dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || {
            if let Some(base_dir) = &base_dir {
                config.resolve_ip_set_paths(base_dir);
            }
            config.validate()?;
            config.record_ip_set_source_files();
            Ok(config)
        })
        .await?
    }

    fn resolve_ip_set_paths(&mut self, base_dir: &Path) {
        fn resolve_one(path: &mut PathBuf, base_dir: &Path) {
            if !path.as_os_str().is_empty() && !path.is_absolute() {
                *path = base_dir.join(&*path);
            }
        }
        fn resolve_root_one(path: &mut PathBuf, base_dir: &Path) {
            if !path.as_os_str().is_empty()
                && !path.is_absolute()
                && path.as_path() != Path::new(".")
            {
                let joined = base_dir.join(&*path);
                if joined.exists() || !path.exists() {
                    *path = joined;
                }
            }
        }
        fn resolve_list(paths: &mut [PathBuf], base_dir: &Path) {
            for path in paths {
                resolve_one(path, base_dir);
            }
        }
        fn resolve_http_routes(routes: &mut [crate::routes::HttpRoute], base_dir: &Path) {
            for route in routes {
                resolve_list(&mut route.matcher.remote_ip_file, base_dir);
                resolve_list(&mut route.matcher.client_ip_file, base_dir);
                match &mut route.action {
                    crate::routes::HttpAction::Handle { routes, .. }
                    | crate::routes::HttpAction::Route { routes } => {
                        resolve_http_routes(routes, base_dir);
                    }
                    crate::routes::HttpAction::RateLimit(cfg) => {
                        for zone in &mut cfg.zones {
                            if let Some(matcher) = &mut zone.matcher {
                                resolve_list(&mut matcher.remote_ip_file, base_dir);
                                resolve_list(&mut matcher.client_ip_file, base_dir);
                            }
                        }
                    }
                    crate::routes::HttpAction::Waf(cfg) => {
                        cfg.resolve_relative_paths(base_dir);
                    }
                    crate::routes::HttpAction::ReverseProxy { proxy, .. } => {
                        if let Some(ca) = &mut proxy.tls_trusted_ca_certs {
                            resolve_one(ca, base_dir);
                        }
                    }
                    crate::routes::HttpAction::FileServer { root, .. }
                    | crate::routes::HttpAction::TryFiles { root, .. } => {
                        resolve_root_one(root, base_dir);
                    }
                    _ => {}
                }
            }
        }
        resolve_list(&mut self.trusted_proxies_file, base_dir);
        for site in &mut self.sites {
            if let Some(unix_listen) = &mut site.unix_listen {
                resolve_one(unix_listen, base_dir);
            }
            if let Some(root) = &mut site.root {
                resolve_root_one(root, base_dir);
            }
            if let Some(cert) = &mut site.certificate_file {
                resolve_one(cert, base_dir);
            }
            if let Some(key) = &mut site.private_key_file {
                resolve_one(key, base_dir);
            }
            for pair in &mut site.certificates {
                resolve_one(&mut pair.certificate_file, base_dir);
                resolve_one(&mut pair.private_key_file, base_dir);
            }
            if let Some(ca) = &mut site.proxy.tls_trusted_ca_certs {
                resolve_one(ca, base_dir);
            }
            resolve_http_routes(&mut site.routes, base_dir);
            for err_route in &mut site.error_routes {
                resolve_http_routes(&mut err_route.routes, base_dir);
            }
        }
        if let Some(asn_db) = &mut self.blocking_telemetry.asn_db {
            resolve_one(asn_db, base_dir);
        }
        if let Some(upgrade_binary) = &mut self.upgrade_binary {
            resolve_one(upgrade_binary, base_dir);
        }
        #[cfg(unix)]
        if let Some(MetricsAddr::Unix(path)) = &mut self.metrics_addr {
            resolve_one(path, base_dir);
        }
        for stream in &mut self.streams {
            for pair in &mut stream.certificates {
                resolve_one(&mut pair.certificate_file, base_dir);
                resolve_one(&mut pair.private_key_file, base_dir);
            }
            for route in &mut stream.routes {
                resolve_list(&mut route.remote_ip_file, base_dir);
                if let Some(ferrum_binary) = &mut route.bridge_probe.ferrum_binary {
                    resolve_one(ferrum_binary, base_dir);
                }
            }
        }
    }

    pub fn effective_tls_alpn_mode(&self) -> TlsAlpnMode {
        self.tls_alpn_mode.unwrap_or(match self.profile {
            ServerProfile::Default => TlsAlpnMode::Strict,
            ServerProfile::Nginx128Openssl3 => TlsAlpnMode::Nginx,
        })
    }

    pub fn effective_tls_cipher_preference(&self) -> TlsCipherPreference {
        self.tls_cipher_preference.unwrap_or(match self.profile {
            ServerProfile::Default => TlsCipherPreference::Auto,
            ServerProfile::Nginx128Openssl3 => TlsCipherPreference::Nginx,
        })
    }

    pub fn effective_tls_prefer_server_ciphers(&self) -> bool {
        self.tls_prefer_server_ciphers.unwrap_or_else(|| {
            !self.tls_ciphers.is_empty()
                || matches!(
                    self.effective_tls_cipher_preference(),
                    TlsCipherPreference::Auto
                        | TlsCipherPreference::Aes128
                        | TlsCipherPreference::Chacha20
                        | TlsCipherPreference::Nginx
                )
        })
    }

    pub fn effective_http1_profile(&self) -> Http1Profile {
        self.http1_profile.unwrap_or(match self.profile {
            ServerProfile::Default => Http1Profile::Default,
            ServerProfile::Nginx128Openssl3 => Http1Profile::Nginx,
        })
    }

    pub fn effective_h2_profile(&self) -> H2Profile {
        self.h2_profile.unwrap_or(match self.profile {
            ServerProfile::Default => H2Profile::Default,
            ServerProfile::Nginx128Openssl3 => H2Profile::Nginx,
        })
    }

    pub fn effective_server_header(&self) -> Option<&str> {
        match self.server_header.as_deref() {
            Some(v) if v.is_empty() || v.eq_ignore_ascii_case("off") => None,
            Some(value) => Some(value),
            None => match self.effective_http1_profile() {
                Http1Profile::Default => None,
                Http1Profile::Nginx => Some("nginx"),
            },
        }
    }

    pub fn effective_server_header_for_apply(&self) -> Option<&str> {
        match self.server_header.as_deref() {
            Some(v) if v.is_empty() || v.eq_ignore_ascii_case("off") => Some(""),
            Some(value) => Some(value),
            None => match self.effective_http1_profile() {
                Http1Profile::Default => None,
                Http1Profile::Nginx => Some("nginx"),
            },
        }
    }

    pub fn effective_max_request_line_size(&self) -> Option<usize> {
        match self.max_request_line_size {
            Some(0) => None,
            Some(limit) => Some(limit),
            None => match self.effective_http1_profile() {
                Http1Profile::Default => None,
                Http1Profile::Nginx => Some(8192),
            },
        }
    }

    pub fn effective_client_header_timeout(&self) -> Duration {
        let secs =
            self.client_header_timeout_secs
                .unwrap_or(match self.effective_http1_profile() {
                    Http1Profile::Default => 15,
                    Http1Profile::Nginx => 60,
                });
        Duration::from_secs(secs)
    }

    pub fn effective_keepalive_timeout(&self) -> Duration {
        let secs = self
            .keepalive_timeout_secs
            .unwrap_or(match self.effective_http1_profile() {
                Http1Profile::Default => 60,
                Http1Profile::Nginx => 75,
            });
        Duration::from_secs(secs)
    }

    pub fn effective_h2_max_frame_size(&self) -> u32 {
        self.h2_max_frame_size
            .unwrap_or(match self.effective_h2_profile() {
                H2Profile::Default => 16_384,
                H2Profile::Nginx => 16_777_215,
            })
    }

    pub fn effective_h2_max_concurrent_streams(&self) -> u32 {
        self.h2_max_concurrent_streams
            .unwrap_or(match self.effective_h2_profile() {
                H2Profile::Default => 512,
                H2Profile::Nginx => 128,
            })
    }

    pub fn effective_h2_stream_window_limit(&self) -> u32 {
        self.h2_stream_window_limit.unwrap_or(4 * 1024 * 1024)
    }

    pub fn effective_h2_initial_stream_window_size(&self) -> u32 {
        self.h2_initial_stream_window_size
            .unwrap_or_else(|| match self.effective_h2_profile() {
                H2Profile::Default => self.effective_h2_stream_window_limit(),
                H2Profile::Nginx => 64 * 1024,
            })
    }

    pub fn effective_h2_initial_connection_window_size(&self) -> u32 {
        self.h2_initial_connection_window_size
            .unwrap_or(match self.effective_h2_profile() {
                H2Profile::Default => 16 * 1024 * 1024,
                H2Profile::Nginx => 2_147_483_647,
            })
    }

    pub fn h2_keepalive_interval(&self) -> Option<Duration> {
        self.h2_keepalive_interval_secs
            .filter(|&secs| secs > 0)
            .map(Duration::from_secs)
    }

    pub fn compile_trusted_proxies(&self) -> Result<Option<crate::ip_set::IpSet>> {
        if self.trusted_proxies.is_empty() && self.trusted_proxies_file.is_empty() {
            return Ok(None);
        }
        let set =
            crate::ip_set::IpSet::from_cidrs(&self.trusted_proxies, &self.trusted_proxies_file)
                .context("invalid trusted_proxies configuration")?;
        if set.contains_all() {
            bail!("trusted_proxies cannot trust all addresses");
        }
        if set.is_empty() {
            Ok(None)
        } else {
            Ok(Some(set))
        }
    }

    pub fn resolved_client_ip_headers(&self) -> Result<Vec<http::HeaderName>> {
        if self.client_ip_headers.is_empty() {
            return Ok(vec![http::HeaderName::from_static("x-forwarded-for")]);
        }
        self.client_ip_headers
            .iter()
            .map(|name| {
                http::HeaderName::from_bytes(name.as_bytes())
                    .with_context(|| format!("invalid client_ip_headers entry {name:?}"))
            })
            .collect()
    }

    pub(crate) fn record_ip_set_source_files(&mut self) {
        fn push_unique(files: &mut Vec<PathBuf>, path: &Path) {
            if path.as_os_str().is_empty() {
                return;
            }
            let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
            if !files.contains(&resolved) {
                files.push(resolved);
            }
        }
        fn collect_http_routes(files: &mut Vec<PathBuf>, routes: &[crate::routes::HttpRoute]) {
            for route in routes {
                for path in route
                    .matcher
                    .remote_ip_file
                    .iter()
                    .chain(&route.matcher.client_ip_file)
                {
                    push_unique(files, path);
                }
                match &route.action {
                    crate::routes::HttpAction::Handle { routes, .. }
                    | crate::routes::HttpAction::Route { routes } => {
                        collect_http_routes(files, routes);
                    }
                    crate::routes::HttpAction::RateLimit(cfg) => {
                        for zone in &cfg.zones {
                            if let Some(matcher) = &zone.matcher {
                                for path in
                                    matcher.remote_ip_file.iter().chain(&matcher.client_ip_file)
                                {
                                    push_unique(files, path);
                                }
                            }
                        }
                    }
                    crate::routes::HttpAction::Waf(cfg) => {
                        for path in cfg.referenced_files() {
                            push_unique(files, &path);
                        }
                    }
                    crate::routes::HttpAction::ReverseProxy { proxy, .. } => {
                        if let Some(ca) = &proxy.tls_trusted_ca_certs {
                            push_unique(files, ca);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut extra = Vec::new();
        for path in &self.trusted_proxies_file {
            push_unique(&mut extra, path);
        }
        for site in &self.sites {
            if let Some(ca) = &site.proxy.tls_trusted_ca_certs {
                push_unique(&mut extra, ca);
            }
            collect_http_routes(&mut extra, &site.routes);
            for err_route in &site.error_routes {
                collect_http_routes(&mut extra, &err_route.routes);
            }
        }
        if let Some(asn_db) = &self.blocking_telemetry.asn_db {
            push_unique(&mut extra, asn_db);
        }
        if let Some(upgrade_binary) = &self.upgrade_binary {
            push_unique(&mut extra, upgrade_binary);
        }
        for stream in &self.streams {
            for pair in &stream.certificates {
                push_unique(&mut extra, &pair.certificate_file);
                push_unique(&mut extra, &pair.private_key_file);
            }
            for route in &stream.routes {
                for path in &route.remote_ip_file {
                    push_unique(&mut extra, path);
                }
                if let Some(ferrum_binary) = &route.bridge_probe.ferrum_binary {
                    push_unique(&mut extra, ferrum_binary);
                }
            }
        }
        for path in extra {
            if !self.source_files.contains(&path) {
                self.source_files.push(path);
            }
        }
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
        if self.h2_keepalive_timeout_secs == 0 {
            bail!("h2_keepalive_timeout_secs must be greater than zero");
        }
        if let Some(frame_size) = self.h2_max_frame_size
            && !(16_384..=16_777_215).contains(&frame_size)
        {
            bail!("h2_max_frame_size must be between 16384 and 16777215 bytes");
        }
        if let Some(value) = &self.server_header
            && !value.is_empty()
            && !value.eq_ignore_ascii_case("off")
        {
            http::HeaderValue::from_str(value)
                .with_context(|| format!("invalid server_header value {value:?}"))?;
        }
        if self.upgrade_timeout_secs == 0 {
            bail!("upgrade_timeout_secs must be greater than zero");
        }
        if self.upgrade_drain_timeout_secs == 0 {
            bail!("upgrade_drain_timeout_secs must be greater than zero");
        }
        if !self.tls_ciphers.is_empty() {
            resolve_tls_cipher_suites(&self.tls_ciphers)?;
        }
        self.blocking_telemetry.validate()?;
        self.xhttp_resumption.validate()?;
        self.client_reports.validate()?;
        self.packet_shaping.validate()?;
        self.mesh.validate()?;
        self.drr.validate()?;
        self.probe_detector.validate()?;
        self.tcp_keepalive.validate()?;
        if let Some(level) = &self.log_level {
            let trimmed = level.trim();
            if trimmed.is_empty() {
                bail!("log_level must not be empty");
            }
            let directive = if trimmed.contains('=') {
                trimmed.to_owned()
            } else {
                let lower = trimmed.to_ascii_lowercase();
                if !matches!(
                    lower.as_str(),
                    "error" | "warn" | "info" | "debug" | "trace"
                ) {
                    bail!(
                        "log_level must be error, warn, info, debug, trace, or a valid filter directive"
                    );
                }
                format!("raddy={lower}")
            };
            if tracing_subscriber::EnvFilter::try_new(&directive).is_err() {
                bail!("invalid log_level filter {level:?}");
            }
        }
        if let Some(limit) = self.h2_stream_window_limit
            && !(65_536..=134_217_728).contains(&limit)
        {
            bail!("h2_stream_window_limit must be between 65536 and 134217728 bytes");
        }
        if let Some(path) = &self.upgrade_binary
            && path.as_os_str().is_empty()
        {
            bail!("upgrade_binary must not be empty");
        }
        if let Some(max) = self.h2_max_concurrent_streams
            && !(1..=65_535).contains(&max)
        {
            bail!("h2_max_concurrent_streams must be between 1 and 65535");
        }
        for (name, val) in [
            (
                "h2_initial_stream_window_size",
                self.h2_initial_stream_window_size,
            ),
            (
                "h2_initial_connection_window_size",
                self.h2_initial_connection_window_size,
            ),
            (
                "h2c_initial_stream_window_size",
                Some(self.h2c_initial_stream_window_size),
            ),
            (
                "h2c_initial_connection_window_size",
                Some(self.h2c_initial_connection_window_size),
            ),
        ] {
            if let Some(v) = val
                && !(65_535..=2_147_483_647).contains(&v)
            {
                bail!("{name} must be between 65535 and 2147483647 bytes");
            }
        }
        if !self.client_ip_headers.is_empty()
            && self.trusted_proxies.is_empty()
            && self.trusted_proxies_file.is_empty()
        {
            bail!("client_ip_headers requires trusted_proxies or trusted_proxies_file");
        }
        self.compile_trusted_proxies()?;
        self.resolved_client_ip_headers()?;
        if self
            .https_listeners()
            .iter()
            .any(|address| address.port() == 0)
        {
            bail!("https_addr must use a fixed port when TLS is enabled");
        }
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum SiteNameScope {
            TcpHttp,
            TcpHttps(SocketAddr),
            Unix(PathBuf),
        }

        let mut site_names = std::collections::BTreeSet::new();
        for (index, site) in self.sites.iter().enumerate() {
            if let Some(unix_path) = &site.unix_listen {
                if site.listen.is_some() {
                    bail!("sites[{index}] cannot set both listen and unix_listen");
                }
                let raw = unix_path.to_string_lossy();
                validate_unix_socket_path_for(&raw, &raw, "site unix_listen")?;
                if let Some(mode) = site.unix_mode
                    && (mode == 0 || mode > 0o777)
                {
                    bail!(
                        "sites[{index}].unix_mode must be a valid non-zero octal permission mask in 0001..=0777 (got {mode:#o})"
                    );
                }
            } else {
                if site.unix_mode.is_some() {
                    bail!("sites[{index}].unix_mode requires unix_listen");
                }
                if site.proxy_protocol {
                    bail!(
                        "sites[{index}].proxy_protocol is only supported with unix_listen; use global proxy_protocol_accept for TCP listeners"
                    );
                }
                if !site.tls && site.listen.is_some() {
                    bail!("sites[{index}].listen is only supported for HTTPS");
                }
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
            site.s3_decoy
                .validate()
                .with_context(|| format!("invalid sites[{index}].s3_decoy"))?;
            if let Some(xhttp) = &site.xhttp_resumption {
                xhttp
                    .validate()
                    .with_context(|| format!("invalid sites[{index}].xhttp_resumption"))?;
            }
            for (route, response) in site.responses.iter().enumerate() {
                response
                    .validate()
                    .with_context(|| format!("invalid sites[{index}].responses[{route}]"))?;
            }
            if site.certificate_file.is_some() != site.private_key_file.is_some() {
                bail!("sites[{index}] must set both certificate_file and private_key_file");
            }
            if site
                .certificate_file
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
                || site
                    .private_key_file
                    .as_ref()
                    .is_some_and(|p| p.as_os_str().is_empty())
            {
                bail!("sites[{index}] certificate_file and private_key_file must not be empty");
            }
            for (cert_index, pair) in site.certificates.iter().enumerate() {
                if pair.certificate_file.as_os_str().is_empty()
                    || pair.private_key_file.as_os_str().is_empty()
                {
                    bail!(
                        "sites[{index}].certificates[{cert_index}] must set both certificate_file and private_key_file"
                    );
                }
            }
            if !site.tls && site.has_configured_certificates() {
                bail!(
                    "sites[{index}] cannot configure certificate_file/private_key_file/certificates when tls is false"
                );
            }
            if !site.tls && (site.tls_internal || site.tls_on_demand) {
                bail!(
                    "sites[{index}] cannot configure tls_internal or tls_on_demand when tls is false"
                );
            }
            if site.tls_on_demand && !site.tls_internal {
                bail!("sites[{index}] tls_on_demand requires tls_internal");
            }
            if site.tls_internal && site.has_configured_certificates() {
                bail!(
                    "sites[{index}] cannot combine tls_internal with certificate_file/private_key_file/certificates"
                );
            }
            if site.tls_internal && site.dns_provider.is_some() {
                bail!("sites[{index}] cannot combine tls_internal with ACME dns_provider");
            }
            crate::routes::validate_index_files(&site.index)
                .with_context(|| format!("invalid sites[{index}].index"))?;
            if site.tls_internal {
                crate::local_pki::validate_internal_hosts(&site.hosts)
                    .with_context(|| format!("invalid sites[{index}].hosts for tls_internal"))?;
            }
            if site.uses_acme() {
                let dns_provider = self.effective_dns_provider(site);
                match dns_provider {
                    Some(DnsChallengeProvider::Cloudflare) => {
                        self.cloudflare_config()?.validate()?;
                    }
                    Some(DnsChallengeProvider::Hostup) => {
                        self.hostup.validate()?;
                        self.hostup_config()?.validate()?;
                    }
                    None => {}
                }
                for host in &site.hosts {
                    if dns_provider.is_none() && host.contains('*') {
                        bail!(
                            "automatic wildcard certificate for {host} requires DNS-01: configure a DNS provider (Cloudflare or HostUp) or provide a PEM certificate"
                        );
                    }
                    if parse_host_ip_literal(host)
                        .with_context(|| format!("invalid host name {host:?} in sites[{index}]"))?
                        .is_some()
                    {
                        let challenge = if dns_provider.is_some() {
                            "DNS-01"
                        } else {
                            "HTTP-01"
                        };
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
                let parsed_ip = parse_host_ip_literal(host)
                    .with_context(|| format!("invalid host name {host:?} in sites[{index}]"))?;
                if parsed_ip.is_none() {
                    validate_sni_pattern(host)?;
                }
                let normalized = match parsed_ip {
                    Some(std::net::IpAddr::V4(v4)) => v4.to_string(),
                    Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
                    None => host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase(),
                };
                let name_scope = if let Some(unix_path) = &site.unix_listen {
                    SiteNameScope::Unix(canonicalize_unix_socket_path(unix_path))
                } else if site.tls {
                    SiteNameScope::TcpHttps(site.listen.unwrap_or(self.https_addr))
                } else {
                    SiteNameScope::TcpHttp
                };
                if normalized.is_empty() || !site_names.insert((name_scope, normalized.clone())) {
                    bail!("empty or duplicate site name {host:?} in sites[{index}]");
                }
                if normalized == "*" && site.uses_acme() {
                    bail!(
                        "a wildcard-only host cannot receive an ACME certificate; list concrete names"
                    );
                }
            }
            for (name, value) in site
                .response_headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .chain(
                    site.response_headers_ordered
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str())),
                )
            {
                http::HeaderName::from_bytes(name.as_bytes())?;
                ProxyHeader {
                    name: name.to_owned(),
                    value: Some(value.to_owned()),
                }
                .validate_literal(false)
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
                || stream.handshake_timeout_secs == 0
                || !(5..=65536).contains(&stream.max_handshake_bytes)
            {
                bail!(
                    "streams[{index}] connect_timeout and handshake_timeout must be positive and max_handshake_bytes must be 5..=65536"
                );
            }
            if stream.routes.is_empty() {
                bail!("streams[{index}].routes must not be empty");
            }
            if !(1..=MAX_UDP_MAX_SESSIONS).contains(&stream.max_sessions) {
                bail!("streams[{index}].max_sessions must be between 1 and {MAX_UDP_MAX_SESSIONS}");
            }
            match stream.mode {
                StreamMode::TlsTerminate => {
                    if stream.tls_on_demand && !stream.uses_tls_internal() {
                        bail!("streams[{index}] tls_on_demand requires tls_internal");
                    }
                    if stream.tls_internal && (stream.tls_acme || stream.dns_provider.is_some()) {
                        bail!(
                            "streams[{index}] cannot combine tls_internal with tls_acme or dns_provider"
                        );
                    }
                    if !stream.certificates.is_empty()
                        && (stream.tls_acme || stream.dns_provider.is_some())
                    {
                        bail!(
                            "streams[{index}] cannot combine certificates with stream-level tls_acme or dns_provider; set tls_acme on individual routes when mixing static certificates and ACME"
                        );
                    }
                    if stream.certificates.is_empty()
                        && !stream.uses_tls_internal()
                        && !stream.uses_acme()
                    {
                        bail!(
                            "streams[{index}] with type \"tls_terminate\" requires at least one certificate/key pair, tls_internal, or tls_acme"
                        );
                    }
                    if stream.certificates.is_empty() {
                        for (route_index, route) in stream.routes.iter().enumerate() {
                            if !stream.route_uses_acme(route)
                                && !stream.route_uses_tls_internal(route)
                            {
                                bail!(
                                    "streams[{index}].routes[{route_index}] with type \"tls_terminate\" has neither tls_acme nor tls_internal while stream has neither static certificates nor tls_internal"
                                );
                            }
                        }
                    }
                    for (cert_index, pair) in stream.certificates.iter().enumerate() {
                        if pair.certificate_file.as_os_str().is_empty()
                            || pair.private_key_file.as_os_str().is_empty()
                        {
                            bail!(
                                "streams[{index}].certificates[{cert_index}] must set both certificate_file and private_key_file"
                            );
                        }
                    }
                    validate_tls_alpn(&stream.tls_alpn, &format!("streams[{index}].tls_alpn"))?;
                    if stream.uses_tls_internal() {
                        let stream_hosts: Vec<String> = stream
                            .routes
                            .iter()
                            .filter(|r| stream.route_uses_tls_internal(r))
                            .filter_map(|r| r.sni.clone())
                            .collect();
                        if !stream_hosts.is_empty() {
                            crate::local_pki::validate_internal_hosts(&stream_hosts).with_context(
                                || format!("invalid streams[{index}] route sni for tls_internal"),
                            )?;
                        }
                    }
                }
                StreamMode::Tcp | StreamMode::TlsPassthrough => {
                    if !stream.certificates.is_empty()
                        || !stream.tls_alpn.is_empty()
                        || stream.tls_internal
                        || stream.tls_on_demand
                        || stream.tls_acme
                        || stream.dns_provider.is_some()
                    {
                        bail!(
                            "streams[{index}] certificates, tls_internal, tls_acme, dns_provider, and tls_alpn are only valid for tls_terminate streams"
                        );
                    }
                }
                StreamMode::Udp | StreamMode::QuicPassthrough => {
                    if stream.idle_timeout_secs == 0 {
                        bail!(
                            "streams[{index}] idle_timeout cannot be off or 0s on UDP and QUIC streams"
                        );
                    }
                    if !stream.certificates.is_empty()
                        || !stream.tls_alpn.is_empty()
                        || stream.tls_internal
                        || stream.tls_on_demand
                        || stream.tls_acme
                        || stream.dns_provider.is_some()
                    {
                        bail!(
                            "streams[{index}] TLS termination options (certificates, tls_internal, tls_acme, dns_provider, tls_alpn) are not supported on UDP or QUIC streams"
                        );
                    }
                }
            }
            let mut tcp_unconditional = false;
            let mut unconditional_sni = std::collections::BTreeSet::new();
            for (route_index, route) in stream.routes.iter().enumerate() {
                if route.upstreams.is_empty() {
                    bail!("streams[{index}] route requires at least one upstream");
                }
                if route.tls_internal && stream.mode != StreamMode::TlsTerminate {
                    bail!(
                        "streams[{index}].routes[{route_index}] tls_internal is only valid for tls_terminate streams"
                    );
                }
                if (route.tls_acme || route.dns_provider.is_some())
                    && stream.mode != StreamMode::TlsTerminate
                {
                    bail!(
                        "streams[{index}].routes[{route_index}] tls_acme and dns_provider are only valid for tls_terminate streams"
                    );
                }
                if route.tls_internal
                    && (route.tls_acme
                        || route.dns_provider.is_some()
                        || stream.tls_acme
                        || stream.dns_provider.is_some())
                {
                    bail!(
                        "streams[{index}].routes[{route_index}] cannot combine tls_internal with tls_acme or dns_provider"
                    );
                }
                if stream.route_uses_acme(route) {
                    let Some(raw_sni) = route.sni.as_deref() else {
                        bail!(
                            "streams[{index}].routes[{route_index}] automatic ACME issuance requires an explicit domain SNI, not a catchall route"
                        );
                    };
                    let trimmed_sni = raw_sni.trim().trim_end_matches('.');
                    if trimmed_sni.is_empty() || trimmed_sni == "*" {
                        bail!(
                            "streams[{index}].routes[{route_index}] automatic ACME issuance requires an explicit domain SNI, not \"*\""
                        );
                    }
                    let dns_provider = self.effective_stream_dns_provider(stream, route);
                    match dns_provider {
                        Some(DnsChallengeProvider::Cloudflare) => {
                            self.cloudflare_config()?.validate()?;
                        }
                        Some(DnsChallengeProvider::Hostup) => {
                            self.hostup.validate()?;
                            self.hostup_config()?.validate()?;
                        }
                        None => {}
                    }
                    if parse_host_ip_literal(trimmed_sni)
                        .with_context(|| {
                            format!(
                                "invalid route SNI {raw_sni:?} in streams[{index}].routes[{route_index}]"
                            )
                        })?
                        .is_some()
                    {
                        let challenge = if dns_provider.is_some() {
                            "DNS-01"
                        } else {
                            "HTTP-01"
                        };
                        bail!(
                            "streams[{index}].routes[{route_index}] automatic {challenge} issuance requires a DNS name, not {raw_sni}"
                        );
                    }
                    if dns_provider.is_none() && trimmed_sni.contains('*') {
                        bail!(
                            "automatic wildcard certificate for {raw_sni} in streams[{index}].routes[{route_index}] requires DNS-01: configure a DNS provider (Cloudflare or HostUp) or provide a PEM certificate"
                        );
                    }
                }
                if !route.tls_alpn.is_empty() {
                    if stream.mode != StreamMode::TlsTerminate {
                        bail!(
                            "streams[{index}].routes[{route_index}].tls_alpn is only valid for tls_terminate streams"
                        );
                    }
                    validate_tls_alpn(
                        &route.tls_alpn,
                        &format!("streams[{index}].routes[{route_index}].tls_alpn"),
                    )?;
                }
                if route.max_fails == 0 {
                    bail!("streams[{index}] route max_fails must be at least 1");
                }
                if route.health_interval_secs == Some(0) || route.health_timeout_secs == Some(0) {
                    bail!(
                        "streams[{index}] route health_interval and health_timeout must be positive"
                    );
                }
                if route.health_rise == 0 || route.health_fall == 0 {
                    bail!("streams[{index}] route health_rise and health_fall must be at least 1");
                }
                if let Some(path) = &route.health_http_path
                    && (!path.starts_with('/')
                        || http::uri::PathAndQuery::try_from(path.as_str()).is_err())
                {
                    bail!(
                        "streams[{index}] route health_http_path {path:?} must be a valid path starting with '/'"
                    );
                }
                if let Some(sni) = &route.health_tls_sni
                    && rustls::pki_types::ServerName::try_from(sni.as_str()).is_err()
                {
                    bail!(
                        "streams[{index}] route health_tls_sni {sni:?} must be a valid TLS server name"
                    );
                }
                if route
                    .health_expected_statuses
                    .iter()
                    .any(|&code| !(100..=599).contains(&code))
                {
                    bail!(
                        "streams[{index}] route health_expected_statuses values must be between 100 and 599"
                    );
                }
                if route.health_timeout_secs.is_some() && route.health_interval_secs.is_none() {
                    bail!("streams[{index}] route health_timeout requires health_interval");
                }
                if stream.mode.is_udp() {
                    if route.proxy_protocol.is_some() {
                        bail!(
                            "streams[{index}].routes[{route_index}] proxy_protocol is not supported on UDP or QUIC streams"
                        );
                    }
                    if route.health_interval_secs.is_some()
                        || route.health_timeout_secs.is_some()
                        || route.health_tls_sni.is_some()
                        || route.health_http_path.is_some()
                        || !route.health_expected_statuses.is_empty()
                        || route.bridge_probe.enabled
                    {
                        bail!(
                            "streams[{index}].routes[{route_index}] active health checks and bridge_probe are not supported on UDP or QUIC streams"
                        );
                    }
                }
                route
                    .compile_remote_ip()
                    .with_context(|| format!("invalid streams[{index}] route"))?;
                match (&stream.mode, route.sni.as_deref()) {
                    (StreamMode::Tcp, None | Some("*")) => {
                        if !route.has_ip_filter() && std::mem::replace(&mut tcp_unconditional, true)
                        {
                            bail!(
                                "TCP streams[{index}] can have at most one unconditional default route"
                            );
                        }
                    }
                    (StreamMode::Tcp, Some(_)) => bail!("TCP route cannot use SNI"),
                    (StreamMode::Udp, None | Some("*")) => {
                        if !route.has_ip_filter() && std::mem::replace(&mut tcp_unconditional, true)
                        {
                            bail!(
                                "UDP streams[{index}] can have at most one unconditional default route"
                            );
                        }
                    }
                    (StreamMode::Udp, Some(_)) => {
                        bail!("UDP route cannot use SNI; use quic:// or type \"quic_passthrough\"")
                    }
                    (StreamMode::TlsPassthrough, None) => {
                        bail!("TLS passthrough route requires sni; use \"*\" for fallback")
                    }
                    (StreamMode::QuicPassthrough, None) => {
                        bail!("QUIC passthrough route requires sni; use \"*\" for fallback")
                    }
                    (StreamMode::TlsPassthrough | StreamMode::QuicPassthrough, Some(name)) => {
                        validate_sni_pattern(name)?;
                        let normalized = name.trim_end_matches('.').to_ascii_lowercase();
                        if !route.has_ip_filter() && !unconditional_sni.insert(normalized.clone()) {
                            bail!("duplicate SNI route {normalized}");
                        }
                    }
                    (StreamMode::TlsTerminate, None) => {
                        if !route.has_ip_filter() && !unconditional_sni.insert("*".to_owned()) {
                            bail!("duplicate SNI route *");
                        }
                    }
                    (StreamMode::TlsTerminate, Some(name)) => {
                        validate_sni_pattern(name)?;
                        let normalized = name.trim_end_matches('.').to_ascii_lowercase();
                        if !route.has_ip_filter() && !unconditional_sni.insert(normalized.clone()) {
                            bail!("duplicate SNI route {normalized}");
                        }
                    }
                }
                for upstream in &route.upstreams {
                    if stream.mode.is_udp() {
                        validate_udp_upstream(upstream)?;
                    } else {
                        validate_tcp_upstream(upstream)?;
                    }
                }
                if route.bridge_probe.enabled
                    && route.upstreams.iter().any(|upstream| {
                        let trimmed = upstream.trim();
                        parse_unix_socket_path(trimmed).is_some()
                            || trimmed.starts_with("unix:")
                            || trimmed.starts_with("unix/")
                    })
                {
                    bail!(
                        "streams[{index}].routes[{route_index}] bridge_probe cannot be used with Unix domain socket upstreams"
                    );
                }
                route
                    .bridge_probe
                    .validate()
                    .with_context(|| format!("invalid streams[{index}] bridge_probe"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn https_listeners(&self) -> std::collections::BTreeSet<SocketAddr> {
        self.sites
            .iter()
            .filter(|s| s.tls && s.unix_listen.is_none())
            .map(|s| s.listen.unwrap_or(self.https_addr))
            .collect()
    }

    pub fn has_unix_sites(&self) -> bool {
        self.sites.iter().any(|s| s.unix_listen.is_some())
    }

    pub fn has_unix_https(&self) -> bool {
        self.sites.iter().any(|s| s.tls && s.unix_listen.is_some())
    }

    pub fn unix_site_listeners(&self) -> Vec<UnixSiteListenerSpec> {
        let mut by_path: BTreeMap<PathBuf, UnixSiteListenerSpec> = BTreeMap::new();
        for site in &self.sites {
            let Some(unix_path) = &site.unix_listen else {
                continue;
            };
            let canonical_path = canonicalize_unix_socket_path(unix_path);
            by_path
                .entry(canonical_path.clone())
                .or_insert_with(|| UnixSiteListenerSpec {
                    canonical_path,
                    bind_path: unix_path.clone(),
                    mode: site.unix_mode.unwrap_or(DEFAULT_UNIX_SITE_MODE),
                    tls: site.tls,
                    proxy_protocol: site.proxy_protocol,
                });
        }
        by_path.into_values().collect()
    }

    pub fn has_tls_internal(&self) -> bool {
        self.sites.iter().any(|s| s.tls && s.tls_internal)
            || self.streams.iter().any(StreamConfig::uses_tls_internal)
    }

    pub fn has_stream_acme(&self) -> bool {
        self.streams.iter().any(StreamConfig::uses_acme)
    }

    pub fn has_any_acme(&self) -> bool {
        self.sites.iter().any(SiteConfig::uses_acme) || self.has_stream_acme()
    }

    pub fn needs_stream_http01(&self) -> bool {
        self.streams
            .iter()
            .filter(|s| s.mode == StreamMode::TlsTerminate)
            .any(|stream| {
                stream.routes.iter().any(|route| {
                    stream.route_uses_acme(route)
                        && self.effective_stream_dns_provider(stream, route).is_none()
                })
            })
    }

    pub fn needs_site_http01(&self) -> bool {
        self.sites
            .iter()
            .filter(|s| s.unix_listen.is_some())
            .any(|s| s.uses_acme() && self.effective_dns_provider(s).is_none())
    }

    pub fn needs_http_listener(&self) -> bool {
        self.sites.iter().any(|s| s.unix_listen.is_none())
            || self.needs_site_http01()
            || self.needs_stream_http01()
    }

    fn validate_listener_ports(&self) -> Result<()> {
        fn ips_overlap(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
            if a == b {
                return true;
            }
            if !a.is_unspecified() && !b.is_unspecified() {
                return false;
            }
            a == std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                || b == std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                || (a.is_ipv4() == b.is_ipv4())
        }

        let mut by_port: BTreeMap<u16, Vec<SocketAddr>> = BTreeMap::new();
        let mut https_names = std::collections::BTreeSet::new();
        for site in self
            .sites
            .iter()
            .filter(|s| s.tls && s.unix_listen.is_none())
        {
            let addr = site.listen.unwrap_or(self.https_addr);
            if addr.port() == self.http_addr.port() && ips_overlap(addr.ip(), self.http_addr.ip()) {
                bail!(
                    "HTTP and HTTPS listeners cannot share TCP port {}",
                    addr.port()
                );
            }
            let addrs = by_port.entry(addr.port()).or_default();
            if let Some(&prev) = addrs
                .iter()
                .find(|&&prev| prev != addr && ips_overlap(prev.ip(), addr.ip()))
            {
                bail!(
                    "HTTPS sites on port {} must use the same bind address when overlapping: {} and {}",
                    addr.port(),
                    prev,
                    addr
                );
            }
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
            for host in &site.hosts {
                https_names.insert((addr, host.trim_end_matches('.').to_ascii_lowercase()));
            }
        }
        let mut streams: BTreeMap<u16, Vec<(SocketAddr, bool, bool, bool)>> = BTreeMap::new();
        let mut udp_streams: BTreeMap<u16, Vec<(SocketAddr, bool, bool)>> = BTreeMap::new();
        let mut tls_stream_snis: BTreeMap<(SocketAddr, String), StreamMode> = BTreeMap::new();
        let needs_http = self.needs_http_listener();
        for (index, stream) in self.streams.iter().enumerate() {
            let port = stream.listen.port();
            if stream.mode.is_udp() {
                let port_udp = udp_streams.entry(port).or_default();
                for &(prev_addr, prev_udp, prev_quic) in port_udp.iter() {
                    if !ips_overlap(stream.listen.ip(), prev_addr.ip()) {
                        continue;
                    }
                    if stream.listen != prev_addr {
                        bail!(
                            "UDP/QUIC stream blocks must use the same bind address to share UDP port {port}: {} != {}",
                            stream.listen.ip(),
                            prev_addr.ip()
                        );
                    }
                    let same_mode = match stream.mode {
                        StreamMode::Udp => prev_udp,
                        StreamMode::QuicPassthrough => prev_quic,
                        _ => false,
                    };
                    if same_mode {
                        bail!(
                            "streams[{index}] conflicts with another stream listener of the same mode on UDP port {port}"
                        );
                    }
                }
                port_udp.push((
                    stream.listen,
                    stream.mode == StreamMode::Udp,
                    stream.mode == StreamMode::QuicPassthrough,
                ));
                continue;
            }
            if needs_http
                && port == self.http_addr.port()
                && ips_overlap(stream.listen.ip(), self.http_addr.ip())
            {
                bail!(
                    "streams[{index}] conflicts with the HTTP listener on TCP port {port}; use a separate stream port"
                );
            }
            let is_tls_stream = matches!(
                stream.mode,
                StreamMode::TlsPassthrough | StreamMode::TlsTerminate
            );
            if let Some(https_addrs) = by_port.get(&port) {
                for &addr in https_addrs {
                    if stream.listen != addr && ips_overlap(stream.listen.ip(), addr.ip()) {
                        bail!(
                            "streams[{index}] and HTTPS must use the same bind address to share TCP port {port}: {} != {}",
                            stream.listen.ip(),
                            addr.ip()
                        );
                    }
                    if is_tls_stream && ips_overlap(stream.listen.ip(), addr.ip()) {
                        for route in &stream.routes {
                            if !route.has_ip_filter() {
                                let name = route.sni.as_deref().unwrap_or("*");
                                if https_names.contains(&(
                                    addr,
                                    name.trim_end_matches('.').to_ascii_lowercase(),
                                )) {
                                    bail!(
                                        "duplicate SNI pattern {name:?} between TLS stream and HTTPS on TCP port {port}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if is_tls_stream {
                for route in &stream.routes {
                    if !route.has_ip_filter() {
                        let normalized = route
                            .sni
                            .as_deref()
                            .unwrap_or("*")
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if let Some(prev_mode) = tls_stream_snis
                            .insert((stream.listen, normalized.clone()), stream.mode.clone())
                            && prev_mode != stream.mode
                        {
                            bail!(
                                "duplicate SNI pattern {normalized:?} between TLS passthrough and TLS termination on TCP port {port}"
                            );
                        }
                    }
                }
            }
            let port_streams = streams.entry(port).or_default();
            for &(prev_addr, prev_tcp, prev_passthrough, prev_terminate) in port_streams.iter() {
                if !ips_overlap(stream.listen.ip(), prev_addr.ip()) {
                    continue;
                }
                if stream.listen != prev_addr {
                    bail!(
                        "stream blocks must use the same bind address to share TCP port {port}: {} != {}",
                        stream.listen.ip(),
                        prev_addr.ip()
                    );
                }
                let same_mode = match stream.mode {
                    StreamMode::Tcp => prev_tcp,
                    StreamMode::TlsPassthrough => prev_passthrough,
                    StreamMode::TlsTerminate => prev_terminate,
                    StreamMode::Udp | StreamMode::QuicPassthrough => unreachable!("handled above"),
                };
                if same_mode {
                    bail!(
                        "streams[{index}] conflicts with another stream listener of the same mode on TCP port {port}"
                    );
                }
            }
            port_streams.push((
                stream.listen,
                stream.mode == StreamMode::Tcp,
                stream.mode == StreamMode::TlsPassthrough,
                stream.mode == StreamMode::TlsTerminate,
            ));
        }
        let mut unix_sites: BTreeMap<PathBuf, (usize, bool, u32, bool)> = BTreeMap::new();
        for (index, site) in self.sites.iter().enumerate() {
            let Some(unix_path) = &site.unix_listen else {
                continue;
            };
            let raw = unix_path.to_string_lossy();
            validate_unix_socket_path_for(&raw, &raw, "site unix_listen")?;
            let canon = canonicalize_unix_socket_path(unix_path);
            let mode = site.unix_mode.unwrap_or(DEFAULT_UNIX_SITE_MODE);
            if let Some(&(prev_idx, prev_tls, prev_mode, prev_pp)) = unix_sites.get(&canon) {
                if prev_tls != site.tls {
                    bail!(
                        "sites[{index}] and sites[{prev_idx}] cannot mix HTTP and HTTPS on Unix socket {}",
                        unix_path.display()
                    );
                }
                if prev_mode != mode {
                    bail!(
                        "sites[{index}] and sites[{prev_idx}] configure conflicting socket permissions ({prev_mode:04o} vs {mode:04o}) on Unix socket {}",
                        unix_path.display()
                    );
                }
                if prev_pp != site.proxy_protocol {
                    bail!(
                        "sites[{index}] and sites[{prev_idx}] configure conflicting proxy_protocol settings on Unix socket {}",
                        unix_path.display()
                    );
                }
            } else {
                unix_sites.insert(canon, (index, site.tls, mode, site.proxy_protocol));
            }
        }
        if let Some(metrics_addr) = &self.metrics_addr {
            match metrics_addr {
                MetricsAddr::Tcp(metrics_addr) => {
                    let port = metrics_addr.port();
                    if port == 0 {
                        bail!("metrics_addr port must be in 1..65535");
                    }
                    if (needs_http
                        && port == self.http_addr.port()
                        && ips_overlap(metrics_addr.ip(), self.http_addr.ip()))
                        || by_port.get(&port).is_some_and(|addrs| {
                            addrs.iter().any(|a| ips_overlap(metrics_addr.ip(), a.ip()))
                        })
                        || streams.get(&port).is_some_and(|entries| {
                            entries
                                .iter()
                                .any(|(a, _, _, _)| ips_overlap(metrics_addr.ip(), a.ip()))
                        })
                    {
                        bail!("metrics_addr conflicts with another listener on TCP port {port}");
                    }
                }
                #[cfg(unix)]
                MetricsAddr::Unix(path) => {
                    let raw = path.to_string_lossy();
                    validate_unix_socket_path_for(&raw, &metrics_addr.to_string(), "metrics_addr")?;
                    let metrics_canon = canonicalize_unix_socket_path(path);
                    if unix_sites.contains_key(&metrics_canon) {
                        bail!(
                            "metrics_addr conflicts with a Unix site listener at {}",
                            path.display()
                        );
                    }
                }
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
                if direct_tls
                    && !self.sites.iter().any(|site| {
                        site.tls
                            && site.unix_listen.is_none()
                            && site.listen.unwrap_or(self.https_addr).port() == port
                    })
                    && !self.streams.iter().any(|stream| {
                        stream.listen.port() == port
                            && matches!(
                                stream.mode,
                                StreamMode::TlsPassthrough | StreamMode::TlsTerminate
                            )
                    })
                {
                    bail!(
                        "proxy_protocol_accept from_trusted requires an HTTPS or TLS stream listener on port {port}"
                    );
                }
                if port == 0 || sources.is_empty() {
                    bail!(
                        "proxy_protocol_accept requires a fixed port and trusted source addresses"
                    );
                }
                let has_listener = self.needs_http_listener() && self.http_addr.port() == port
                    || self.sites.iter().any(|site| {
                        site.tls
                            && site.unix_listen.is_none()
                            && site.listen.unwrap_or(self.https_addr).port() == port
                    })
                    || self
                        .streams
                        .iter()
                        .any(|stream| !stream.mode.is_udp() && stream.listen.port() == port);
                if !has_listener {
                    bail!("proxy_protocol_accept port {port} has no listener");
                }
                const PROXY_CLOUDFLARE_CIDRS: &[&str] = &[
                    "173.245.48.0/20",
                    "103.21.244.0/22",
                    "103.22.200.0/22",
                    "103.31.4.0/22",
                    "141.101.64.0/18",
                    "108.162.192.0/18",
                    "190.93.240.0/20",
                    "188.114.96.0/20",
                    "197.234.240.0/22",
                    "198.41.128.0/17",
                    "162.158.0.0/15",
                    "104.16.0.0/13",
                    "104.24.0.0/14",
                    "172.64.0.0/13",
                    "131.0.72.0/22",
                    "2400:cb00::/32",
                    "2606:4700::/32",
                    "2803:f800::/32",
                    "2405:b500::/32",
                    "2405:8100::/32",
                    "2a06:98c0::/29",
                    "2c0f:f248::/32",
                ];
                const PROXY_PRIVATE_RANGE_CIDRS: &[&str] = &[
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "100.64.0.0/10",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                ];
                let mut networks = Vec::with_capacity(sources.len());
                for source in sources {
                    let trimmed = source.trim();
                    let single = [trimmed];
                    let expanded: &[&str] = if trimmed.eq_ignore_ascii_case("cloudflare") {
                        PROXY_CLOUDFLARE_CIDRS
                    } else if trimmed.eq_ignore_ascii_case("private_ranges") {
                        PROXY_PRIVATE_RANGE_CIDRS
                    } else {
                        &single
                    };
                    for entry in expanded {
                        let network = entry
                            .parse::<ipnet::IpNet>()
                            .or_else(|_| entry.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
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
                        networks.push(network);
                    }
                }
                let ip_set = crate::ip_set::IpSet::from_cidrs(sources, &[])
                    .context("invalid proxy_protocol_accept trusted sources")?;
                if ip_set.contains_all() {
                    bail!("proxy_protocol_accept cannot trust all addresses");
                }
                Ok((port, ProxyTrust { networks, direct_tls }))
            })
            .collect()
    }

    pub fn effective_dns_provider(&self, site: &SiteConfig) -> Option<DnsChallengeProvider> {
        if !site.uses_acme() {
            return None;
        }
        if let Some(provider) = site.dns_provider.or(self.default_dns_provider) {
            return Some(provider);
        }
        if !self.cloudflare.api_token.is_empty() || self.cloudflare.zone_token.is_some() {
            return Some(DnsChallengeProvider::Cloudflare);
        }
        if !self.hostup.api_token.is_empty() {
            return Some(DnsChallengeProvider::Hostup);
        }
        None
    }

    pub fn effective_stream_dns_provider(
        &self,
        stream: &StreamConfig,
        route: &StreamRouteConfig,
    ) -> Option<DnsChallengeProvider> {
        if !stream.route_uses_acme(route) {
            return None;
        }
        if let Some(provider) = route
            .dns_provider
            .or(stream.dns_provider)
            .or(self.default_dns_provider)
        {
            return Some(provider);
        }
        if !self.cloudflare.api_token.is_empty() || self.cloudflare.zone_token.is_some() {
            return Some(DnsChallengeProvider::Cloudflare);
        }
        if !self.hostup.api_token.is_empty() {
            return Some(DnsChallengeProvider::Hostup);
        }
        None
    }

    pub fn cloudflare_config(&self) -> Result<CloudflareConfig> {
        if self.cloudflare.timeout_secs == 0 {
            bail!("cloudflare.timeout_secs must be greater than zero");
        }
        let mut config = CloudflareConfig::new(self.cloudflare.api_token.clone());
        config.zone_token = self.cloudflare.zone_token.clone();
        if let Some(base) = &self.cloudflare.api_base {
            let url = url::Url::parse(base)
                .with_context(|| format!("invalid cloudflare.api_base URL {base:?}"))?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                bail!(
                    "cloudflare.api_base must be an http:// or https:// URL without credentials, query, or fragment: {base:?}"
                );
            }
            config.api_base = base.clone();
        }
        config.timeout = Duration::from_secs(self.cloudflare.timeout_secs);
        config.retries = self.cloudflare.retries;
        Ok(config)
    }

    pub fn hostup_config(&self) -> Result<crate::hostup::HostupConfig> {
        let token = self.hostup.resolve_api_token().ok_or_else(|| {
            anyhow!(
                "HostUp DNS-01 requires an API token (configure hostup.api_token or set {})",
                if self.hostup.api_token_env.is_empty() {
                    "HOSTUP_API_KEY"
                } else {
                    self.hostup.api_token_env.as_str()
                }
            )
        })?;
        if self.hostup.timeout_secs == 0 {
            bail!("hostup.timeout_secs must be greater than zero");
        }
        let mut config = crate::hostup::HostupConfig::new(token);
        if let Some(base) = &self.hostup.api_base {
            config.api_base = base.clone();
        }
        config.timeout = Duration::from_secs(self.hostup.timeout_secs.max(1));
        config.retries = self.hostup.retries;
        Ok(config)
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// Applies the default Unix metrics socket (`$RUNTIME_DIRECTORY/metrics.sock` under systemd,
    /// `/run/raddy/metrics.sock` when `<config_dir>` is read-only and `/run/raddy` is writable,
    /// or `<config_dir>/metrics.sock`) or CLI/env override (`--metrics-addr` / `RADDY_METRICS_ADDR`)
    /// when the config file did not explicitly set `metrics_addr` or `metrics_addr off`.
    pub fn apply_default_metrics_addr(
        &mut self,
        config_path: &Path,
        cli_override: Option<&str>,
    ) -> Result<()> {
        let runtime_dir = first_systemd_runtime_dir();
        self.apply_default_metrics_addr_with_runtime_dir(
            config_path,
            cli_override,
            runtime_dir.as_deref(),
        )
    }

    pub fn apply_default_metrics_addr_with_runtime_dir(
        &mut self,
        config_path: &Path,
        cli_override: Option<&str>,
        runtime_dir: Option<&Path>,
    ) -> Result<()> {
        if self.metrics_addr.is_some() || self.metrics_addr_off {
            self.metrics_addr_implicit = false;
            return Ok(());
        }
        if let Some(raw) = cli_override.map(str::trim).filter(|s| !s.is_empty()) {
            if matches!(raw, "off" | "none") {
                self.metrics_addr = None;
                self.metrics_addr_off = true;
                self.metrics_addr_implicit = false;
                return Ok(());
            }
            let mut parsed: MetricsAddr = raw.parse()?;
            if let MetricsAddr::Tcp(addr) = parsed
                && addr.port() == 0
            {
                bail!("metrics_addr port must be in 1..65535");
            }
            #[cfg(unix)]
            if let MetricsAddr::Unix(path) = &mut parsed
                && !path.is_absolute()
                && let Some(parent) = config_path.parent()
                && !parent.as_os_str().is_empty()
            {
                *path = parent.join(&*path);
            }
            self.metrics_addr = Some(parsed);
            self.metrics_addr_implicit = false;
            self.validate_listener_ports()?;
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let parent = if let Some(rt_dir) = runtime_dir.filter(|p| !p.as_os_str().is_empty()) {
                rt_dir
            } else {
                let cfg_parent = config_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let run_raddy = Path::new("/run/raddy");
                if cfg_parent.exists()
                    && !unix_dir_is_writable(cfg_parent)
                    && unix_dir_is_writable(run_raddy)
                {
                    run_raddy
                } else {
                    cfg_parent
                }
            };
            let sock = parent.join("metrics.sock");
            let sock_canon = canonicalize_unix_socket_path(&sock);
            let collides_with_site = self
                .sites
                .iter()
                .filter_map(|s| s.unix_listen.as_deref())
                .any(|p| canonicalize_unix_socket_path(p) == sock_canon);
            if !collides_with_site && sock.as_os_str().as_bytes().len() <= unix_sun_path_max_len() {
                self.metrics_addr = Some(MetricsAddr::Unix(sock));
                self.metrics_addr_implicit = true;
            }
        }
        #[cfg(not(unix))]
        let _ = (config_path, runtime_dir);
        Ok(())
    }
}

fn first_systemd_runtime_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("RUNTIME_DIRECTORY")?;
    std::env::split_paths(&raw).find(|p| !p.as_os_str().is_empty())
}

#[cfg(unix)]
pub(crate) fn unix_dir_is_writable(dir: &Path) -> bool {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let Ok(meta) = std::fs::metadata(dir) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path passed to POSIX `access(2)`.
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// Parses a Unix domain socket address into its filesystem path:
/// - `unix//abs/path.sock` -> `Some("/abs/path.sock")`
/// - `unix:///abs/path.sock` -> `Some("/abs/path.sock")`
/// - `unix:/abs/path.sock` -> `Some("/abs/path.sock")`
/// - `unix/rel/path.sock` -> `Some("rel/path.sock")`
pub fn parse_unix_socket_path(s: &str) -> Option<&str> {
    if let Some(rest) = s.strip_prefix("unix://") {
        return rest.starts_with('/').then_some(rest);
    }
    if let Some(rest) = s.strip_prefix("unix:") {
        return (rest.starts_with('/') || rest.starts_with("./") || rest.starts_with("../"))
            .then_some(rest);
    }
    if let Some(rest) = s.strip_prefix("unix/") {
        return Some(rest);
    }
    None
}

/// Parses an octal Unix socket file permission mask (e.g. `"0660"`, `"666"`, `"0o600"`).
pub fn parse_unix_socket_mode(raw: &str) -> Result<u32> {
    let digits = raw
        .strip_prefix("0o")
        .or_else(|| raw.strip_prefix("0O"))
        .unwrap_or(raw);
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        bail!(
            "invalid Unix socket permission mode {raw:?}; expected octal permissions such as 0660 or 0666"
        );
    }
    let mode = u32::from_str_radix(digits, 8)
        .with_context(|| format!("invalid Unix socket permission mode {raw:?}"))?;
    if mode == 0 || mode > 0o777 {
        bail!("Unix socket permission mode {raw:?} must be in 0001..=0777");
    }
    Ok(mode)
}

/// Parses a Unix domain socket listener bind specification with optional `|<octal_mode>` suffix:
/// - `unix//abs/path.sock` -> `Some(Ok(("/abs/path.sock", None)))`
/// - `unix//abs/path.sock|0666` -> `Some(Ok(("/abs/path.sock", Some(0o666))))`
/// - `unix:///abs/path.sock|0600` -> `Some(Ok(("/abs/path.sock", Some(0o600))))`
/// - `unix:/abs/path.sock` -> `Some(Ok(("/abs/path.sock", None)))`
/// - `unix/rel/path.sock|0660` -> `Some(Ok(("rel/path.sock", Some(0o660))))`
///
/// Returns `None` when `raw` does not begin with a `unix/` or `unix:` prefix.
pub fn parse_unix_bind_spec(raw: &str) -> Option<Result<(PathBuf, Option<u32>)>> {
    if !raw.starts_with("unix/") && !raw.starts_with("unix:") {
        return None;
    }
    Some((|| {
        let (addr_part, mode_part) = match raw.rsplit_once('|') {
            Some((addr, mode)) => (addr, Some(mode)),
            None => (raw, None),
        };
        let Some(path_str) = parse_unix_socket_path(addr_part) else {
            bail!(
                "invalid Unix domain socket address {raw:?}; expected unix//abs/path.sock, unix:///abs/path.sock, unix:/abs/path.sock, or unix/rel/path.sock"
            );
        };
        validate_unix_socket_path_for(path_str, raw, "site bind")?;
        let mode = mode_part.map(parse_unix_socket_mode).transpose()?;
        Ok((PathBuf::from(path_str), mode))
    })())
}

pub(crate) fn parse_host_ip_literal(host: &str) -> Result<Option<std::net::IpAddr>> {
    if host.contains('[') || host.contains(']') {
        if !host.starts_with('[') || !host.ends_with(']') || host.len() < 2 {
            bail!("invalid bracketed IPv6 host literal {host:?}");
        }
        let inner = &host[1..host.len() - 1];
        if inner.contains('[') || inner.contains(']') {
            bail!("invalid bracketed IPv6 host literal {host:?}");
        }
        let ipv6 = inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| anyhow!("invalid bracketed IPv6 host literal {host:?}"))?;
        Ok(Some(std::net::IpAddr::V6(ipv6)))
    } else {
        Ok(host.parse::<std::net::IpAddr>().ok())
    }
}

/// Canonicalizes a Unix domain socket path by resolving symlinks in the deepest existing
/// ancestor directory (e.g. `/var/run/...` -> `/run/...`) and lexically normalizing any
/// remaining non-existent directory components.
pub fn canonicalize_unix_socket_path(path: &Path) -> PathBuf {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty()
        || raw_bytes.ends_with(b"/")
        || raw_bytes == b"."
        || raw_bytes == b".."
        || raw_bytes.ends_with(b"/.")
        || raw_bytes.ends_with(b"/..")
    {
        return path.to_path_buf();
    }
    let Some(file_name) = path.file_name() else {
        return path.to_path_buf();
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(canon_parent) = std::fs::canonicalize(parent)
        && canon_parent.is_dir()
    {
        return canon_parent.join(file_name);
    }
    let comps: Vec<std::path::Component<'_>> = parent.components().collect();
    let mut resolved_base = None;
    let mut split_idx = 0;
    for len in (1..comps.len()).rev() {
        let mut candidate = PathBuf::new();
        for comp in &comps[..len] {
            candidate.push(comp.as_os_str());
        }
        if !candidate.as_os_str().is_empty()
            && let Ok(canon) = std::fs::canonicalize(&candidate)
            && canon.is_dir()
        {
            resolved_base = Some(canon);
            split_idx = len;
            break;
        }
    }
    if resolved_base.is_none() && !parent.is_absolute() {
        resolved_base = std::fs::canonicalize(".").ok().filter(|p| p.is_dir());
    }
    let mut out = resolved_base.unwrap_or_else(|| {
        if parent.is_absolute() {
            PathBuf::from("/")
        } else {
            PathBuf::new()
        }
    });
    for comp in &comps[split_idx..] {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let can_pop = out
                    .components()
                    .next_back()
                    .is_some_and(|c| matches!(c, std::path::Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            std::path::Component::Normal(name) => out.push(name),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                if out.as_os_str().is_empty() {
                    out.push(comp.as_os_str());
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(file_name)
    } else {
        out.join(file_name)
    }
}

/// Parses an HTTP or h2c Unix domain socket upstream into `(is_h2c, socket_path)`.
///
/// Supports:
/// - HTTP/1.1: `unix//...`, `unix:///...`, `unix:/...`, `unix/...`
/// - h2c: `h2c+unix//...`, `h2c+unix:///...`, `h2c+unix:/...`, `h2c+unix/...`,
///   `h2c://unix//...`, `h2c://unix:///...`, `h2c://unix:/...`, `h2c://unix/...`
pub fn parse_http_unix_upstream(s: &str) -> Option<(bool, &str)> {
    if s.starts_with("h2c+unix") {
        return parse_unix_socket_path(&s["h2c+".len()..]).map(|path| (true, path));
    }
    if let Some(rest) = s.strip_prefix("h2c://") {
        return parse_unix_socket_path(rest).map(|path| (true, path));
    }
    parse_unix_socket_path(s).map(|path| (false, path))
}

#[cfg(unix)]
pub(crate) fn unix_sun_path_max_len() -> usize {
    // SAFETY: zeroed `sockaddr_un` is used strictly to query the platform `sun_path` buffer size.
    let sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    std::mem::size_of_val(&sun.sun_path).saturating_sub(1)
}

fn validate_unix_socket_path(path: &str, raw: &str) -> Result<()> {
    validate_unix_socket_path_for(path, raw, "upstream")
}

fn validate_unix_socket_path_for(path: &str, raw: &str, kind: &str) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = path;
        bail!("Unix domain socket {kind} is only supported on Unix platforms: {raw:?}");
    }
    #[cfg(unix)]
    {
        if path.is_empty()
            || path.ends_with('/')
            || matches!(path.rsplit('/').next(), None | Some("" | "." | ".."))
        {
            bail!("Unix domain socket {kind} requires a non-empty socket file path: {raw:?}");
        }
        if path.contains('\0') {
            bail!("Unix domain socket {kind} path must not contain NUL bytes: {raw:?}");
        }
        let max_len = unix_sun_path_max_len();
        if path.len() > max_len {
            bail!(
                "Unix domain socket {kind} path exceeds {max_len} bytes ({} bytes): {raw:?}",
                path.len()
            );
        }
        Ok(())
    }
}

pub const MAX_PORT_RANGE_LEN: u16 = 1024;

pub(crate) fn split_authority_host_port(authority: &str) -> Option<(&str, &str)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &authority[..=close + 1];
        let after = &rest[close + 1..];
        let port_spec = after.strip_prefix(':')?;
        Some((host, port_spec))
    } else {
        let (host, port_spec) = authority.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host, port_spec))
    }
}

pub(crate) fn parse_port_or_range(port_spec: &str, context: &str) -> Result<(u16, u16)> {
    if let Some((start_str, end_str)) = port_spec.split_once('-') {
        if start_str.is_empty()
            || end_str.is_empty()
            || !start_str.bytes().all(|b| b.is_ascii_digit())
            || !end_str.bytes().all(|b| b.is_ascii_digit())
        {
            bail!(
                "invalid port range {port_spec:?} in {context}; expected start-end with ports in 1..=65535"
            );
        }
        let start: u16 = start_str.parse().with_context(|| {
            format!("invalid start port in port range {port_spec:?} ({context})")
        })?;
        let end: u16 = end_str
            .parse()
            .with_context(|| format!("invalid end port in port range {port_spec:?} ({context})"))?;
        if start == 0 || end == 0 {
            bail!("port range {port_spec:?} in {context} must use ports in 1..=65535");
        }
        if start > end {
            bail!(
                "invalid port range {port_spec:?} in {context}; start port {start} must be <= end port {end}"
            );
        }
        let count = u32::from(end) - u32::from(start) + 1;
        if count > u32::from(MAX_PORT_RANGE_LEN) {
            bail!(
                "port range {port_spec:?} in {context} spans {count} ports, exceeding maximum of {MAX_PORT_RANGE_LEN}"
            );
        }
        Ok((start, end))
    } else {
        if port_spec.is_empty() || !port_spec.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid port {port_spec:?} in {context}; expected port in 1..=65535");
        }
        let port: u16 = port_spec
            .parse()
            .with_context(|| format!("invalid port {port_spec:?} in {context}"))?;
        if port == 0 {
            bail!("port must be in 1..=65535 in {context}");
        }
        Ok((port, port))
    }
}

pub(crate) fn parse_socket_addr_or_range(raw: &str) -> Result<(std::net::IpAddr, u16, u16)> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok((addr.ip(), addr.port(), addr.port()));
    }
    let (host, port_spec) = split_authority_host_port(raw)
        .ok_or_else(|| anyhow!("invalid socket address or port range {raw:?}"))?;
    let ip_str = if host.starts_with('[') && host.ends_with(']') {
        &host[1..host.len() - 1]
    } else {
        if host.contains(':') {
            bail!("IPv6 address must be enclosed in brackets in {raw:?}");
        }
        host
    };
    let ip: std::net::IpAddr = ip_str
        .parse()
        .with_context(|| format!("invalid IP address in {raw:?}"))?;
    let (start, end) = parse_port_or_range(port_spec, &format!("listener {raw:?}"))?;
    Ok((ip, start, end))
}

pub(crate) fn expand_http_upstream_spec(
    raw: &str,
    default_http_scheme: bool,
) -> Result<Vec<String>> {
    if parse_http_unix_upstream(raw).is_some() {
        return Ok(vec![raw.to_owned()]);
    }
    if raw.starts_with("unix/")
        || raw.starts_with("unix://")
        || raw.starts_with("unix:")
        || raw.starts_with("h2c+unix")
    {
        if default_http_scheme {
            bail!("invalid Unix socket upstream {raw:?}");
        }
        return Ok(vec![raw.to_owned()]);
    }
    let (scheme, rest, had_scheme) = if let Some((s, r)) = raw.split_once("://") {
        if !matches!(s, "http" | "https" | "h2c") {
            return Ok(vec![raw.to_owned()]);
        }
        (s, r, true)
    } else {
        ("http", raw, false)
    };
    let (authority, suffix) = if let Some(stripped) = rest.strip_suffix('/')
        && !stripped.contains(['/', '?', '#', '@'])
    {
        (stripped, "/")
    } else if !rest.contains(['/', '?', '#', '@']) {
        (rest, "")
    } else {
        return Ok(vec![if had_scheme || !default_http_scheme {
            raw.to_owned()
        } else {
            format!("http://{raw}")
        }]);
    };
    if let Some((host, port_spec)) = split_authority_host_port(authority)
        && !host.is_empty()
    {
        if port_spec == "{port}" {
            bail!(
                "{{port}} upstream placeholder is only supported on Layer 4 stream routes, not HTTP reverse_proxy: {raw}"
            );
        }
        if port_spec.contains('-') {
            let (start, end) = parse_port_or_range(port_spec, &format!("HTTP upstream {raw:?}"))?;
            let sample = format!("{scheme}://{host}:{start}{suffix}");
            validate_http_upstreams(std::slice::from_ref(&sample))?;
            let mut expanded = Vec::with_capacity(usize::from(end - start) + 1);
            for port in start..=end {
                expanded.push(format!("{scheme}://{host}:{port}{suffix}"));
            }
            return Ok(expanded);
        }
    } else if authority.contains("{port}") {
        bail!(
            "{{port}} upstream placeholder is only supported on Layer 4 stream routes, not HTTP reverse_proxy: {raw}"
        );
    }
    if had_scheme || !default_http_scheme {
        Ok(vec![raw.to_owned()])
    } else {
        Ok(vec![format!("http://{raw}")])
    }
}

fn expand_http_upstreams_list(upstreams: &mut Vec<String>) -> Result<()> {
    let needs_expansion = upstreams.iter().any(|u| {
        parse_http_unix_upstream(u).is_none()
            && !u.starts_with("unix")
            && !u.starts_with("h2c+unix")
            && (u.contains("{port}") || u.contains('-'))
    });
    if !needs_expansion {
        return Ok(());
    }
    let old = std::mem::take(upstreams);
    for entry in old {
        upstreams.extend(expand_http_upstream_spec(&entry, false)?);
    }
    Ok(())
}

fn expand_http_routes_upstreams(routes: &mut [crate::routes::HttpRoute]) -> Result<()> {
    for route in routes {
        match &mut route.action {
            crate::routes::HttpAction::ReverseProxy { upstreams, .. } => {
                expand_http_upstreams_list(upstreams)?;
            }
            crate::routes::HttpAction::Handle { routes, .. }
            | crate::routes::HttpAction::Route { routes } => {
                expand_http_routes_upstreams(routes)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
enum TcpUpstreamPattern {
    Fixed(String),
    ListenPortPlaceholder { host: String },
    Range { host: String, start: u16, end: u16 },
}

fn parse_tcp_upstream_pattern(raw: &str) -> Result<TcpUpstreamPattern> {
    if parse_unix_socket_path(raw).is_some() || raw.starts_with("unix/") || raw.starts_with("unix:")
    {
        return Ok(TcpUpstreamPattern::Fixed(raw.to_owned()));
    }
    if let Some((host, port_spec)) = split_authority_host_port(raw)
        && !host.is_empty()
    {
        if port_spec == "{port}" {
            validate_tcp_upstream(&format!("{host}:1"))
                .with_context(|| format!("invalid TCP upstream {raw:?}"))?;
            return Ok(TcpUpstreamPattern::ListenPortPlaceholder {
                host: host.to_owned(),
            });
        }
        if port_spec.contains('-') {
            let (start, end) = parse_port_or_range(port_spec, &format!("TCP upstream {raw:?}"))?;
            validate_tcp_upstream(&format!("{host}:{start}"))
                .with_context(|| format!("invalid TCP upstream {raw:?}"))?;
            if start == end {
                return Ok(TcpUpstreamPattern::Fixed(format!("{host}:{start}")));
            }
            return Ok(TcpUpstreamPattern::Range {
                host: host.to_owned(),
                start,
                end,
            });
        }
        return Ok(TcpUpstreamPattern::Fixed(raw.to_owned()));
    }
    if raw.contains("{port}") {
        bail!("invalid {{port}} TCP upstream {raw:?}; expected host:{{port}}");
    }
    Ok(TcpUpstreamPattern::Fixed(raw.to_owned()))
}

pub(crate) fn expand_stream_with_port_range(
    mut base: StreamConfig,
    listen_ip: std::net::IpAddr,
    listen_start: u16,
    listen_end: u16,
) -> Result<Vec<StreamConfig>> {
    let listen_len = usize::from(listen_end.saturating_sub(listen_start)) + 1;
    let mut route_patterns: Vec<Vec<(String, TcpUpstreamPattern)>> =
        Vec::with_capacity(base.routes.len());
    for route in &base.routes {
        let mut pats = Vec::with_capacity(route.upstreams.len());
        for raw in &route.upstreams {
            let pat = parse_tcp_upstream_pattern(raw)?;
            if listen_len > 1
                && let TcpUpstreamPattern::Range { start, end, .. } = &pat
            {
                let up_len = usize::from(end - start) + 1;
                if up_len != listen_len {
                    bail!(
                        "upstream port range {raw:?} ({up_len} ports) does not match listener port range {listen_start}-{listen_end} ({listen_len} ports); ranges must have equal length for 1-to-1 forwarding"
                    );
                }
            }
            pats.push((raw.clone(), pat));
        }
        route_patterns.push(pats);
    }

    if listen_len == 1 {
        let listen_port = listen_start;
        base.listen = SocketAddr::new(listen_ip, listen_port);
        for (route, pats) in base.routes.iter_mut().zip(route_patterns) {
            let mut expanded = Vec::new();
            for (_raw, pat) in pats {
                match pat {
                    TcpUpstreamPattern::Fixed(u) => expanded.push(u),
                    TcpUpstreamPattern::ListenPortPlaceholder { host } => {
                        expanded.push(format!("{host}:{listen_port}"));
                    }
                    TcpUpstreamPattern::Range { host, start, end } => {
                        expanded.reserve(usize::from(end - start) + 1);
                        for p in start..=end {
                            expanded.push(format!("{host}:{p}"));
                        }
                    }
                }
            }
            route.upstreams = expanded;
        }
        return Ok(vec![base]);
    }

    let mut out = Vec::with_capacity(listen_len);
    for offset in 0..listen_len {
        let listen_port = listen_start + offset as u16;
        let mut stream = base.clone();
        stream.listen = SocketAddr::new(listen_ip, listen_port);
        for (route, pats) in stream.routes.iter_mut().zip(&route_patterns) {
            let mut expanded = Vec::with_capacity(pats.len());
            for (_raw, pat) in pats {
                match pat {
                    TcpUpstreamPattern::Fixed(u) => expanded.push(u.clone()),
                    TcpUpstreamPattern::ListenPortPlaceholder { host } => {
                        expanded.push(format!("{host}:{listen_port}"));
                    }
                    TcpUpstreamPattern::Range { host, start, .. } => {
                        expanded.push(format!("{host}:{}", start + offset as u16));
                    }
                }
            }
            route.upstreams = expanded;
        }
        out.push(stream);
    }
    Ok(out)
}

fn deserialize_sites<'de, D>(deserializer: D) -> std::result::Result<Vec<SiteConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut sites = Vec::<SiteConfig>::deserialize(deserializer)?;
    for site in &mut sites {
        expand_http_upstreams_list(&mut site.upstreams).map_err(serde::de::Error::custom)?;
        expand_http_routes_upstreams(&mut site.routes).map_err(serde::de::Error::custom)?;
        for err_route in &mut site.error_routes {
            expand_http_routes_upstreams(&mut err_route.routes)
                .map_err(serde::de::Error::custom)?;
        }
    }
    Ok(sites)
}

fn deserialize_streams<'de, D>(deserializer: D) -> std::result::Result<Vec<StreamConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawStreamConfig {
        listen: String,
        #[serde(rename = "type", default)]
        mode: StreamMode,
        routes: Vec<StreamRouteConfig>,
        #[serde(default)]
        certificates: Vec<CertificateFilePair>,
        #[serde(default, alias = "internal")]
        tls_internal: bool,
        #[serde(default, alias = "on_demand")]
        tls_on_demand: bool,
        #[serde(default, alias = "acme")]
        tls_acme: bool,
        #[serde(default)]
        dns_provider: Option<DnsChallengeProvider>,
        #[serde(default)]
        tls_alpn: Vec<String>,
        #[serde(default = "default_stream_connect_timeout")]
        connect_timeout_secs: u64,
        #[serde(default)]
        idle_timeout_secs: Option<u64>,
        #[serde(default = "default_stream_handshake_timeout")]
        handshake_timeout_secs: u64,
        #[serde(default = "default_stream_handshake_limit")]
        max_handshake_bytes: usize,
        #[serde(default = "default_stream_max_sessions")]
        max_sessions: usize,
    }

    let raw_streams = Vec::<RawStreamConfig>::deserialize(deserializer)?;
    let mut streams = Vec::with_capacity(raw_streams.len());
    for raw in raw_streams {
        let (ip, port_start, port_end) =
            parse_socket_addr_or_range(&raw.listen).map_err(serde::de::Error::custom)?;
        let idle_timeout_secs = raw.idle_timeout_secs.unwrap_or_else(|| {
            if raw.mode.is_udp() {
                DEFAULT_UDP_IDLE_TIMEOUT_SECS
            } else {
                default_stream_idle_timeout()
            }
        });
        let base = StreamConfig {
            listen: SocketAddr::new(ip, port_start),
            mode: raw.mode,
            routes: raw.routes,
            certificates: raw.certificates,
            tls_internal: raw.tls_internal,
            tls_on_demand: raw.tls_on_demand,
            tls_acme: raw.tls_acme,
            dns_provider: raw.dns_provider,
            tls_alpn: raw.tls_alpn,
            connect_timeout_secs: raw.connect_timeout_secs,
            idle_timeout_secs,
            handshake_timeout_secs: raw.handshake_timeout_secs,
            max_handshake_bytes: raw.max_handshake_bytes,
            max_sessions: raw.max_sessions,
        };
        let expanded = expand_stream_with_port_range(base, ip, port_start, port_end)
            .map_err(serde::de::Error::custom)?;
        streams.extend(expanded);
    }
    Ok(streams)
}

pub(crate) fn validate_http_upstreams(upstreams: &[String]) -> Result<()> {
    for upstream in upstreams {
        if upstream.ends_with(":{port}") || upstream.contains(":{port}/") {
            bail!(
                "{{port}} upstream placeholder is only supported on Layer 4 stream routes, not HTTP reverse_proxy: {upstream}"
            );
        }
        if let Some((_, path)) = parse_http_unix_upstream(upstream) {
            validate_unix_socket_path(path, upstream)?;
            continue;
        }
        let url =
            url::Url::parse(upstream).with_context(|| format!("invalid upstream {upstream:?}"))?;
        if !matches!(url.scheme(), "http" | "https" | "h2c") || url.host_str().is_none() {
            bail!(
                "upstream must be an absolute http://, https://, h2c:// URL or Unix socket path: {upstream}"
            );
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

fn validate_tls_alpn(alpn: &[String], context: &str) -> Result<()> {
    for proto in alpn {
        if proto.is_empty() {
            bail!("{context} must not contain empty protocol names");
        }
        if proto.len() > 255 {
            bail!("{context} protocol name exceeds RFC 7301 limit of 255 bytes");
        }
    }
    Ok(())
}

fn validate_sni_pattern(pattern: &str) -> Result<()> {
    let name = pattern
        .strip_suffix('.')
        .unwrap_or(pattern)
        .to_ascii_lowercase();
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

fn validate_udp_upstream(upstream: &str) -> Result<()> {
    if parse_unix_socket_path(upstream).is_some()
        || upstream.starts_with("unix/")
        || upstream.starts_with("unix:")
    {
        bail!(
            "Unix domain socket upstreams are not supported on UDP or QUIC streams: {upstream:?}"
        );
    }
    validate_tcp_upstream(upstream)
        .with_context(|| format!("invalid UDP/QUIC upstream {upstream:?}"))
}

fn validate_tcp_upstream(upstream: &str) -> Result<()> {
    if let Some(path) = parse_unix_socket_path(upstream) {
        return validate_unix_socket_path(path, upstream);
    }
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
fn default_h2_keepalive_timeout() -> u64 {
    10
}
fn default_h2c_initial_stream_window_size() -> u32 {
    4 * 1024 * 1024
}
fn default_h2c_initial_connection_window_size() -> u32 {
    512 * 1024 * 1024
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
fn default_stream_max_sessions() -> usize {
    DEFAULT_UDP_MAX_SESSIONS
}
fn is_default_stream_max_sessions(value: &usize) -> bool {
    *value == DEFAULT_UDP_MAX_SESSIONS
}
fn default_stream_max_fails() -> u32 {
    1
}
fn default_stream_health_threshold() -> u32 {
    1
}
fn default_upgrade_timeout_secs() -> u64 {
    15
}
fn default_upgrade_drain_timeout_secs() -> u64 {
    3600
}
fn is_default_stream_max_fails(value: &u32) -> bool {
    *value == default_stream_max_fails()
}
fn default_cloudflare_timeout() -> u64 {
    30
}
fn default_cloudflare_retries() -> usize {
    3
}
fn default_hostup_api_token_env() -> String {
    "HOSTUP_API_KEY".to_owned()
}
fn default_hostup_timeout() -> u64 {
    30
}
fn default_hostup_retries() -> usize {
    3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(port: u16) -> StreamConfig {
        StreamConfig {
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            tls_alpn: Vec::new(),
            routes: vec![StreamRouteConfig {
                sni: None,
                upstreams: vec!["127.0.0.1:9000".to_owned()],
                proxy_protocol: None,
                ..StreamRouteConfig::default()
            }],
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            handshake_timeout_secs: 10,
            max_handshake_bytes: 16384,
            max_sessions: DEFAULT_UDP_MAX_SESSIONS,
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

        // Distinct non-unspecified IPs on the same port are allowed (B8 multi-IP entries).
        let multi_ip = Config {
            https_addr: "127.0.0.1:8443".parse().unwrap(),
            sites: vec![
                SiteConfig {
                    listen: Some("127.0.0.1:8443".parse().unwrap()),
                    certificate_file: Some("cert.pem".into()),
                    private_key_file: Some("key.pem".into()),
                    ..site(8443, true)
                },
                SiteConfig {
                    listen: Some("127.0.0.2:8443".parse().unwrap()),
                    certificate_file: Some("cert.pem".into()),
                    private_key_file: Some("key.pem".into()),
                    ..site(8443, true)
                },
            ],
            ..Config::default()
        };
        multi_ip.validate().unwrap();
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
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![StreamRouteConfig {
                    sni: Some("example.com".to_owned()),
                    upstreams: vec!["127.0.0.1:9000".to_owned()],
                    proxy_protocol: None,
                    ..StreamRouteConfig::default()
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

    #[test]
    fn unix_socket_parsers_and_validators_handle_all_supported_forms() {
        assert_eq!(
            parse_unix_socket_path("unix//abs/path.sock"),
            Some("/abs/path.sock")
        );
        assert_eq!(
            parse_unix_socket_path("unix:///abs/path.sock"),
            Some("/abs/path.sock")
        );
        assert_eq!(
            parse_unix_socket_path("unix:/abs/path.sock"),
            Some("/abs/path.sock")
        );
        assert_eq!(
            parse_unix_socket_path("unix/rel/path.sock"),
            Some("rel/path.sock")
        );
        assert_eq!(parse_unix_socket_path("unix:8080"), None);
        assert_eq!(parse_unix_socket_path("unix://host/path.sock"), None);
        assert_eq!(parse_unix_socket_path("127.0.0.1:8080"), None);

        assert_eq!(
            parse_http_unix_upstream("unix//var/run/app.sock"),
            Some((false, "/var/run/app.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("unix:///var/run/app.sock"),
            Some((false, "/var/run/app.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("unix:/var/run/app.sock"),
            Some((false, "/var/run/app.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("unix/rel/app.sock"),
            Some((false, "rel/app.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("h2c+unix//var/run/xray.sock"),
            Some((true, "/var/run/xray.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("h2c+unix:///var/run/xray.sock"),
            Some((true, "/var/run/xray.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("h2c+unix:/var/run/xray.sock"),
            Some((true, "/var/run/xray.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("h2c://unix//var/run/xray.sock"),
            Some((true, "/var/run/xray.sock"))
        );
        assert_eq!(
            parse_http_unix_upstream("h2c://unix:/var/run/xray.sock"),
            Some((true, "/var/run/xray.sock"))
        );
        assert_eq!(parse_http_unix_upstream("h2c://127.0.0.1:8080"), None);

        #[cfg(unix)]
        {
            for ok in [
                "unix//var/run/app.sock",
                "unix:///var/run/app.sock",
                "unix:/var/run/app.sock",
                "unix/rel/app.sock",
            ] {
                validate_tcp_upstream(ok).unwrap();
                validate_http_upstreams(&[ok.to_owned()]).unwrap();
            }
            for ok in [
                "h2c+unix//var/run/xray.sock",
                "h2c+unix:///var/run/xray.sock",
                "h2c+unix:/var/run/xray.sock",
                "h2c://unix//var/run/xray.sock",
                "h2c://unix:/var/run/xray.sock",
            ] {
                validate_http_upstreams(&[ok.to_owned()]).unwrap();
            }
            for bad in [
                "unix/",
                "unix///",
                "unix:///tmp/",
                "unix//bad\0path.sock",
                "unix://host/path.sock",
                "h2c+unix//bad\0path.sock",
                "h2c://unix/",
            ] {
                assert!(validate_http_upstreams(&[bad.to_owned()]).is_err(), "{bad}");
            }
            assert!(validate_tcp_upstream("unix/").is_err());
            assert!(validate_tcp_upstream("unix//bad\0.sock").is_err());
        }
    }

    #[test]
    fn h2_and_trusted_proxies_defaults_validate_and_compile() {
        let mut config = Config {
            sites: vec![site(8080, false)],
            ..Config::default()
        };
        assert_eq!(config.h2_keepalive_interval_secs, None);
        assert_eq!(config.h2_keepalive_timeout_secs, 10);
        assert_eq!(config.effective_h2_max_frame_size(), 16384);
        assert!(config.compile_trusted_proxies().unwrap().is_none());
        assert_eq!(
            config.resolved_client_ip_headers().unwrap(),
            vec![http::HeaderName::from_static("x-forwarded-for")]
        );
        config.validate().unwrap();

        config.h2_keepalive_interval_secs = Some(0);
        config.validate().unwrap();
        assert_eq!(config.h2_keepalive_interval(), None);
        config.h2_keepalive_interval_secs = Some(30);
        assert_eq!(
            config.h2_keepalive_interval(),
            Some(Duration::from_secs(30))
        );

        config.h2_keepalive_timeout_secs = 0;
        assert!(config.validate().is_err());
        config.h2_keepalive_timeout_secs = 15;

        config.h2_max_frame_size = Some(16383);
        assert!(config.validate().is_err());
        config.h2_max_frame_size = Some(16_777_216);
        assert!(config.validate().is_err());
        config.h2_max_frame_size = Some(32768);

        config.trusted_proxies = vec!["cloudflare".to_owned(), "private_ranges".to_owned()];
        config.client_ip_headers =
            vec!["CF-Connecting-IP".to_owned(), "X-Forwarded-For".to_owned()];
        config.validate().unwrap();
        let trusted = config.compile_trusted_proxies().unwrap().unwrap();
        assert!(trusted.contains("104.16.1.1".parse().unwrap()));
        assert!(trusted.contains("10.0.0.1".parse().unwrap()));
        assert!(!trusted.contains("8.8.8.8".parse().unwrap()));
        assert_eq!(
            config.resolved_client_ip_headers().unwrap(),
            vec![
                http::HeaderName::from_static("cf-connecting-ip"),
                http::HeaderName::from_static("x-forwarded-for"),
            ]
        );

        config.client_ip_headers = vec!["bad header".to_owned()];
        assert!(config.validate().is_err());

        // client_ip_headers without trusted_proxies / trusted_proxies_file is rejected.
        let orphan_headers = Config {
            sites: vec![site(8080, false)],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned()],
            ..Config::default()
        };
        assert!(orphan_headers.validate().is_err());

        // Wildcard /0 and split /1 CIDRs are rejected in trusted_proxies (inline and file).
        for bad in [
            vec!["0.0.0.0/0"],
            vec!["::/0"],
            vec!["::ffff:0:0/96"],
            vec!["0.0.0.0/1", "128.0.0.0/1"],
            vec!["::/1", "8000::/1"],
        ] {
            let wildcard = Config {
                sites: vec![site(8080, false)],
                trusted_proxies: bad.iter().map(|s| (*s).to_owned()).collect(),
                ..Config::default()
            };
            assert!(wildcard.validate().is_err(), "{bad:?}");
        }

        let dir = std::env::temp_dir().join(format!(
            "raddy-split-trusted-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let split_file = dir.join("split.txt");
        std::fs::write(&split_file, "0.0.0.0/1\n128.0.0.0/1\n").unwrap();
        let from_file = Config {
            sites: vec![site(8080, false)],
            trusted_proxies_file: vec![split_file],
            ..Config::default()
        };
        assert!(from_file.validate().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_helpers_and_proxy_header_placeholders_validate_cleanly() {
        let req_timeout = Duration::from_secs(60);
        let default_proxy = ProxySettings::default();
        assert_eq!(
            default_proxy.effective_response_header_timeout(req_timeout),
            Some(req_timeout)
        );
        assert_eq!(default_proxy.effective_stream_idle_timeout(), None);

        let disabled = ProxySettings {
            response_header_timeout_secs: Some(0),
            stream_idle_timeout_secs: Some(0),
            ..ProxySettings::default()
        };
        disabled.validate().unwrap();
        assert_eq!(
            disabled.effective_response_header_timeout(req_timeout),
            None
        );
        assert_eq!(disabled.effective_stream_idle_timeout(), None);

        let explicit = ProxySettings {
            connect_timeout_secs: Some(5),
            response_header_timeout_secs: Some(15),
            stream_idle_timeout_secs: Some(90),
            ..ProxySettings::default()
        };
        explicit.validate().unwrap();
        assert_eq!(
            explicit.effective_response_header_timeout(req_timeout),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            explicit.effective_stream_idle_timeout(),
            Some(Duration::from_secs(90))
        );

        let zero_connect = ProxySettings {
            connect_timeout_secs: Some(0),
            ..ProxySettings::default()
        };
        assert!(zero_connect.validate().is_err());

        // StreamConfig allows idle_timeout_secs == 0 (disabled).
        let mut s = stream(9000);
        s.idle_timeout_secs = 0;
        assert_eq!(s.effective_idle_timeout(), None);
        Config {
            streams: vec![s],
            ..Config::default()
        }
        .validate()
        .unwrap();

        // ProxyHeader placeholder validation.
        for valid in [
            "literal",
            "{client_ip}",
            "{http.vars.client_ip}",
            "{remote_host}",
            "{http.request.remote.host}",
            "{host}",
            "{http.request.host}",
            "{scheme}",
            "{http.request.scheme}",
            "{method}",
            "{http.request.method}",
            "{path}",
            "{http.request.uri.path}",
            "{query}",
            "{http.request.uri.query}",
            "{uri}",
            "{http.request.uri}",
            "{upstream_hostport}",
            "{http.reverse_proxy.upstream.hostport}",
            "{http.request.header.CF-Connecting-IP}",
            "for={client_ip};proto={scheme}",
        ] {
            ProxyHeader {
                name: "X-Test".to_owned(),
                value: Some(valid.to_owned()),
            }
            .validate(true)
            .unwrap_or_else(|e| panic!("expected valid placeholder {valid:?}: {e}"));
        }
        for invalid in [
            "{unknown}",
            "{client_ip",
            "{{client_ip}",
            "{http.request.header.}",
            "{http.request.header.bad header}",
        ] {
            assert!(
                ProxyHeader {
                    name: "X-Test".to_owned(),
                    value: Some(invalid.to_owned()),
                }
                .validate(true)
                .is_err(),
                "expected invalid placeholder {invalid:?}"
            );
        }
    }

    #[test]
    fn stream_ip_filters_allow_disambiguated_sni_and_shared_443_https_fallback() {
        let mut config = Config {
            https_addr: "127.0.0.1:8443".parse().unwrap(),
            sites: vec![SiteConfig {
                certificate_file: Some("cert.pem".into()),
                private_key_file: Some("key.pem".into()),
                ..site(8443, true)
            }],
            streams: vec![StreamConfig {
                listen: "127.0.0.1:8443".parse().unwrap(),
                mode: StreamMode::TlsPassthrough,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![
                    StreamRouteConfig {
                        sni: Some("example.com".to_owned()),
                        upstreams: vec!["127.0.0.1:9001".to_owned()],
                        remote_ip: vec!["185.0.0.0/16".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                    StreamRouteConfig {
                        sni: Some("example.com".to_owned()),
                        upstreams: vec!["127.0.0.1:9002".to_owned()],
                        remote_ip: vec!["198.51.100.0/24".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                ],
                ..stream(8443)
            }],
            ..Config::default()
        };
        // IP-filtered passthrough routes for example.com coexist with HTTPS example.com on port 8443.
        config.validate().unwrap();

        // Adding an unconditional passthrough route for example.com conflicts with HTTPS example.com.
        config.streams[0].routes.push(StreamRouteConfig {
            sni: Some("example.com".to_owned()),
            upstreams: vec!["127.0.0.1:9003".to_owned()],
            ..StreamRouteConfig::default()
        });
        assert!(config.validate().is_err());

        // Without the HTTPS site, one unconditional fallback alongside IP-filtered routes is valid.
        config.sites.clear();
        config.validate().unwrap();

        // A second unconditional route for the same SNI is rejected.
        config.streams[0].routes.push(StreamRouteConfig {
            sni: Some("example.com".to_owned()),
            upstreams: vec!["127.0.0.1:9004".to_owned()],
            ..StreamRouteConfig::default()
        });
        assert!(config.validate().is_err());

        // TCP stream allows multiple IP-filtered routes + at most one unconditional default.
        let mut tcp = Config {
            streams: vec![StreamConfig {
                routes: vec![
                    StreamRouteConfig {
                        upstreams: vec!["127.0.0.1:9001".to_owned()],
                        remote_ip: vec!["10.0.0.0/8".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                    StreamRouteConfig {
                        upstreams: vec!["127.0.0.1:9002".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                ],
                ..stream(9000)
            }],
            ..Config::default()
        };
        tcp.validate().unwrap();
        tcp.streams[0].routes.push(StreamRouteConfig {
            upstreams: vec!["127.0.0.1:9003".to_owned()],
            ..StreamRouteConfig::default()
        });
        assert!(tcp.validate().is_err());
    }

    #[tokio::test]
    async fn json_config_load_resolves_relative_cidr_files_and_records_source_files() {
        let dir = std::env::temp_dir().join(format!(
            "raddy-json-cidr-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        let cf_file = dir.join("lists/cf.txt");
        let http_remote = dir.join("lists/http-remote.txt");
        let http_client = dir.join("lists/http-client.txt");
        let l4_file = dir.join("lists/l4.txt");
        std::fs::write(&cf_file, "cloudflare\n").unwrap();
        std::fs::write(&http_remote, "185.0.0.0/16\n").unwrap();
        std::fs::write(&http_client, "198.51.100.0/24\n").unwrap();
        std::fs::write(&l4_file, "10.0.0.0/8\n").unwrap();

        let json_path = dir.join("raddy.json");
        std::fs::write(
            &json_path,
            serde_json::json!({
                "http_addr": "127.0.0.1:8080",
                "trusted_proxies_file": ["./lists/cf.txt"],
                "sites": [{
                    "hosts": ["app.example.test"],
                    "tls": false,
                    "routes": [{
                        "matcher": { "remote_ip_file": ["./lists/http-remote.txt"] },
                        "type": "handle",
                        "strip_prefix": null,
                        "routes": [{
                            "matcher": { "client_ip_file": ["./lists/http-client.txt"] },
                            "type": "respond",
                            "response": { "status": 200, "body": "ok" }
                        }]
                    }]
                }],
                "streams": [{
                    "listen": "127.0.0.1:9443",
                    "type": "tls_passthrough",
                    "routes": [{
                        "sni": "vpn.example.test",
                        "remote_ip_file": ["./lists/l4.txt"],
                        "upstreams": ["127.0.0.1:8443"]
                    }]
                }]
            })
            .to_string(),
        )
        .unwrap();

        let config = Config::load(&json_path).await.unwrap();
        assert_eq!(
            config.trusted_proxies_file,
            vec![dir.join("./lists/cf.txt")]
        );
        assert!(config.compile_trusted_proxies().unwrap().is_some());
        for expected in [&cf_file, &http_remote, &http_client, &l4_file] {
            let canonical = std::fs::canonicalize(expected).unwrap();
            assert!(
                config.source_files.contains(&canonical),
                "missing {} in {:?}",
                canonical.display(),
                config.source_files
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metrics_addr_access_log_per_ip_and_failover_validate_and_round_trip() {
        let mut config = Config {
            http_addr: "127.0.0.1:8080".parse().unwrap(),
            metrics_addr: Some("127.0.0.1:9100".parse().unwrap()),
            max_connections_per_ip: 64,
            access_log: AccessLogMode::Stdout,
            sites: vec![SiteConfig {
                upstreams: vec![
                    "http://127.0.0.1:9001".to_owned(),
                    "http://127.0.0.1:9002".to_owned(),
                ],
                proxy: ProxySettings {
                    fail_duration_secs: Some(15),
                    ..ProxySettings::default()
                },
                ..site(8080, false)
            }],
            streams: vec![StreamConfig {
                routes: vec![StreamRouteConfig {
                    upstreams: vec!["127.0.0.1:9001".to_owned(), "127.0.0.1:9002".to_owned()],
                    fail_duration_secs: Some(12),
                    max_fails: 3,
                    health_interval_secs: Some(5),
                    health_timeout_secs: Some(2),
                    ..StreamRouteConfig::default()
                }],
                ..stream(9443)
            }],
            ..Config::default()
        };
        config.validate().unwrap();
        assert_eq!(
            config.sites[0].proxy.effective_fail_duration(2),
            Some(Duration::from_secs(15))
        );
        assert_eq!(config.sites[0].proxy.effective_fail_duration(1), None);
        assert_eq!(
            ProxySettings::default().effective_fail_duration(2),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            ProxySettings {
                fail_duration_secs: Some(0),
                ..ProxySettings::default()
            }
            .effective_fail_duration(2),
            None
        );
        assert_eq!(
            config.streams[0].routes[0].effective_fail_duration(),
            Some(Duration::from_secs(12))
        );

        let decoded: Config =
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        assert_eq!(
            decoded.metrics_addr,
            Some("127.0.0.1:9100".parse().unwrap())
        );
        #[cfg(unix)]
        {
            for (raw, expected) in [
                ("unix:///etc/raddy/metrics.sock", "/etc/raddy/metrics.sock"),
                ("unix//etc/raddy/metrics.sock", "/etc/raddy/metrics.sock"),
                ("unix:/etc/raddy/metrics.sock", "/etc/raddy/metrics.sock"),
                ("unix/metrics.sock", "metrics.sock"),
            ] {
                let parsed: MetricsAddr = raw.parse().unwrap();
                assert_eq!(parsed, MetricsAddr::Unix(PathBuf::from(expected)));
                let json = serde_json::to_string(&parsed).unwrap();
                let round_tripped: MetricsAddr = serde_json::from_str(&json).unwrap();
                assert_eq!(round_tripped, parsed);
            }
            for bad in [
                "unix://host/metrics.sock",
                "unix/",
                "unix///",
                "unix:///tmp/",
                "unix:///tmp/.",
                "unix:///tmp/..",
                "unix//bad\0.sock",
            ] {
                let err = bad.parse::<MetricsAddr>().unwrap_err();
                assert!(
                    format!("{err:#}").contains("metrics_addr"),
                    "error for {bad:?} should mention metrics_addr, got {err:#}"
                );
            }
            let too_long = format!("unix:///tmp/{}.sock", "a".repeat(120));
            assert!(
                too_long.parse::<MetricsAddr>().is_err(),
                "must reject overlong sun_path"
            );
            let mut rel_cfg = Config {
                metrics_addr: Some(MetricsAddr::Unix(PathBuf::from("metrics.sock"))),
                ..Config::default()
            };
            rel_cfg.resolve_ip_set_paths(Path::new("/etc/raddy"));
            assert_eq!(
                rel_cfg.metrics_addr,
                Some(MetricsAddr::Unix(PathBuf::from("/etc/raddy/metrics.sock")))
            );
            let bad_unix_cfg = Config {
                metrics_addr: Some(MetricsAddr::Unix(PathBuf::from("/tmp/"))),
                sites: vec![site(8080, false)],
                ..Config::default()
            };
            assert!(bad_unix_cfg.validate().is_err());

            // Default metrics socket derives `<config_dir>/metrics.sock` as implicit,
            // prefers `$RUNTIME_DIRECTORY/metrics.sock` under systemd, and respects
            // `metrics_addr_off`, explicit config, and CLI/env overrides.
            let mut default_cfg = Config::default();
            default_cfg
                .apply_default_metrics_addr_with_runtime_dir(
                    Path::new("/etc/raddy/Raddyfile"),
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(
                default_cfg.metrics_addr,
                Some(MetricsAddr::Unix(PathBuf::from("/etc/raddy/metrics.sock")))
            );
            assert!(default_cfg.metrics_addr_implicit);

            let mut systemd_cfg = Config::default();
            systemd_cfg
                .apply_default_metrics_addr_with_runtime_dir(
                    Path::new("/etc/raddy/Raddyfile"),
                    None,
                    Some(Path::new("/run/raddy")),
                )
                .unwrap();
            assert_eq!(
                systemd_cfg.metrics_addr,
                Some(MetricsAddr::Unix(PathBuf::from("/run/raddy/metrics.sock")))
            );
            assert!(systemd_cfg.metrics_addr_implicit);

            let mut off_cfg = Config {
                metrics_addr_off: true,
                ..Config::default()
            };
            off_cfg
                .apply_default_metrics_addr(
                    Path::new("/etc/raddy/Raddyfile"),
                    Some("127.0.0.1:9100"),
                )
                .unwrap();
            assert_eq!(off_cfg.metrics_addr, None);

            let mut env_off = Config::default();
            env_off
                .apply_default_metrics_addr(Path::new("/etc/raddy/Raddyfile"), Some("off"))
                .unwrap();
            assert_eq!(env_off.metrics_addr, None);
            assert!(env_off.metrics_addr_off);

            let mut env_custom = Config::default();
            env_custom
                .apply_default_metrics_addr(
                    Path::new("/etc/raddy/Raddyfile"),
                    Some("unix:///run/raddy.sock"),
                )
                .unwrap();
            assert_eq!(
                env_custom.metrics_addr,
                Some(MetricsAddr::Unix(PathBuf::from("/run/raddy.sock")))
            );
            assert!(!env_custom.metrics_addr_implicit);
        }
        assert_eq!(decoded.max_connections_per_ip, 64);
        assert_eq!(decoded.access_log, AccessLogMode::Stdout);
        assert_eq!(decoded.sites[0].proxy.fail_duration_secs, Some(15));
        assert_eq!(decoded.streams[0].routes[0].max_fails, 3);
        assert_eq!(decoded.streams[0].routes[0].health_interval_secs, Some(5));
        assert_eq!(decoded.streams[0].routes[0].health_timeout_secs, Some(2));

        // JSON default for omitted max_fails is 1.
        let minimal_route: StreamRouteConfig =
            serde_json::from_str(r#"{"upstreams":["127.0.0.1:9000"]}"#).unwrap();
        assert_eq!(minimal_route.max_fails, 1);

        // metrics_addr conflicts with HTTP and stream ports.
        config.metrics_addr = Some("127.0.0.1:8080".parse().unwrap());
        assert!(config.validate().is_err());
        config.metrics_addr = Some("127.0.0.1:9443".parse().unwrap());
        assert!(config.validate().is_err());
        config.metrics_addr = Some("127.0.0.1:9100".parse().unwrap());

        // Stream route validation catches invalid max_fails and health timings.
        config.streams[0].routes[0].max_fails = 0;
        assert!(config.validate().is_err());
        config.streams[0].routes[0].max_fails = 1;
        config.streams[0].routes[0].health_interval_secs = None;
        assert!(config.validate().is_err()); // health_timeout without health_interval
        config.streams[0].routes[0].health_interval_secs = Some(0);
        assert!(config.validate().is_err());
        config.streams[0].routes[0].health_interval_secs = Some(5);
        config.streams[0].routes[0].health_timeout_secs = Some(0);
        assert!(config.validate().is_err());
    }

    #[test]
    fn ip_set_matches_naive_ipnet_reference_across_random_and_boundary_cidrs() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn next_u32(&mut self) -> u32 {
                self.next_u64() as u32
            }
            fn next_u128(&mut self) -> u128 {
                ((self.next_u64() as u128) << 64) | (self.next_u64() as u128)
            }
        }

        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut specs = Vec::with_capacity(1300);
        let mut reference: Vec<ipnet::IpNet> = Vec::with_capacity(1300);
        let mut probes: Vec<IpAddr> = Vec::with_capacity(8000);

        // 500 random IPv4 CIDRs + bare IPs
        for i in 0..500 {
            let addr = Ipv4Addr::from(rng.next_u32());
            let prefix = if i % 10 == 0 {
                32
            } else {
                (rng.next_u32() % 28 + 5) as u8
            };
            let net = ipnet::Ipv4Net::new(addr, prefix).unwrap();
            if prefix == 32 && i % 20 == 0 {
                specs.push(addr.to_string());
            } else {
                specs.push(net.to_string());
            }
            reference.push(ipnet::IpNet::V4(net));
            let start = u32::from(net.network());
            let end = u32::from(net.broadcast());
            probes.push(IpAddr::V4(Ipv4Addr::from(start.saturating_sub(1))));
            probes.push(IpAddr::V4(Ipv4Addr::from(start)));
            probes.push(IpAddr::V4(Ipv4Addr::from(end)));
            probes.push(IpAddr::V4(Ipv4Addr::from(end.saturating_add(1))));
            probes.push(IpAddr::V6(Ipv4Addr::from(start).to_ipv6_mapped()));
        }

        // 250 random IPv4-mapped IPv6 CIDRs (::ffff:a.b.c.d/96..=128)
        for _ in 0..250 {
            let v4 = Ipv4Addr::from(rng.next_u32());
            let v4_prefix = (rng.next_u32() % 24 + 9) as u8;
            let mapped_v6 = v4.to_ipv6_mapped();
            let v6_net = ipnet::Ipv6Net::new(mapped_v6, 96 + v4_prefix).unwrap();
            specs.push(v6_net.to_string());
            let canonical_v4 = ipnet::Ipv4Net::new(v4, v4_prefix).unwrap();
            reference.push(ipnet::IpNet::V4(canonical_v4));
            let start = u32::from(canonical_v4.network());
            let end = u32::from(canonical_v4.broadcast());
            probes.push(IpAddr::V4(Ipv4Addr::from(start)));
            probes.push(IpAddr::V6(Ipv4Addr::from(end).to_ipv6_mapped()));
            probes.push(IpAddr::V4(Ipv4Addr::from(end.saturating_add(1))));
        }

        // 500 random IPv6 CIDRs + bare IPs (avoiding ::ffff:0:0/96 overlap)
        for i in 0..500 {
            let raw = rng.next_u128() | (1u128 << 126); // 4000::/2
            let addr = Ipv6Addr::from(raw);
            let prefix = if i % 10 == 0 {
                128
            } else {
                (rng.next_u32() % 112 + 17) as u8
            };
            let net = ipnet::Ipv6Net::new(addr, prefix).unwrap();
            if prefix == 128 && i % 20 == 0 {
                specs.push(addr.to_string());
            } else {
                specs.push(net.to_string());
            }
            reference.push(ipnet::IpNet::V6(net));
            let start = u128::from(net.network());
            let end = u128::from(net.broadcast());
            probes.push(IpAddr::V6(Ipv6Addr::from(start.saturating_sub(1))));
            probes.push(IpAddr::V6(Ipv6Addr::from(start)));
            probes.push(IpAddr::V6(Ipv6Addr::from(end)));
            probes.push(IpAddr::V6(Ipv6Addr::from(end.saturating_add(1))));
        }

        // Extra random probes + extreme boundaries
        probes.extend([
            IpAddr::V4(Ipv4Addr::from(0u32)),
            IpAddr::V4(Ipv4Addr::from(u32::MAX)),
            IpAddr::V6(Ipv6Addr::from(0u128)),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ]);
        for _ in 0..2000 {
            probes.push(IpAddr::V4(Ipv4Addr::from(rng.next_u32())));
            probes.push(IpAddr::V6(Ipv6Addr::from(rng.next_u128())));
        }

        let set = crate::ip_set::IpSet::from_specs(&specs).unwrap();
        for ip in probes {
            let canonical = ip.to_canonical();
            let expected = reference.iter().any(|net| net.contains(&canonical));
            let actual = set.contains(ip);
            assert_eq!(
                actual, expected,
                "mismatch for probe {ip} (canonical {canonical})"
            );
        }
    }

    #[test]
    fn hostup_dns_provider_validates_without_cloudflare_and_allows_wildcard() {
        let mut config = Config {
            email: Some("ops@example.com".to_owned()),
            hostup: HostupSettings {
                api_token: "hu-secret-token".to_owned(),
                ..HostupSettings::default()
            },
            default_dns_provider: Some(DnsChallengeProvider::Hostup),
            sites: vec![SiteConfig {
                hosts: vec!["*.example.com".to_owned()],
                tls: true,
                upstreams: vec!["http://127.0.0.1:8080".to_owned()],
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        assert_eq!(
            config.effective_dns_provider(&config.sites[0]),
            Some(DnsChallengeProvider::Hostup)
        );
        config.validate().unwrap();
        let hostup_cfg = config.hostup_config().unwrap();
        assert_eq!(hostup_cfg.api_token, "hu-secret-token");
        hostup_cfg.validate().unwrap();
        config.hostup.validate().unwrap();

        // Malformed api_base is rejected during Config::validate().
        config.hostup.api_base = Some("https://bad host/v2".to_owned());
        assert!(config.validate().is_err());
        config.hostup.api_base = Some("https://".to_owned());
        assert!(config.validate().is_err());
        config.hostup.api_base = None;
        config.validate().unwrap();

        // Missing HostUp token fails when a site explicitly selects HostUp.
        config.hostup.api_token.clear();
        config.hostup.api_token_env = "RADDY_TEST_MISSING_HOSTUP_TOKEN_12345".to_owned();
        assert!(config.validate().is_err());
        assert!(config.hostup.validate().is_err());

        // Switching site to Cloudflare requires Cloudflare token, not HostUp.
        config.sites[0].dns_provider = Some(DnsChallengeProvider::Cloudflare);
        assert_eq!(
            config.effective_dns_provider(&config.sites[0]),
            Some(DnsChallengeProvider::Cloudflare)
        );
        assert!(config.validate().is_err());
        config.cloudflare.api_token = "cf-scoped-token-0123456789abcdef01234567".to_owned();
        config.validate().unwrap();
    }

    #[test]
    fn waf_referenced_files_are_recorded_in_source_files() {
        let dir = std::env::temp_dir().join(format!("raddy-waf-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rules_path = dir.join("custom.conf");
        let included_path = dir.join("extra.conf");
        std::fs::write(&included_path, "SecRuleEngine On\n").unwrap();
        std::fs::write(
            &rules_path,
            "Include extra.conf\nSecRule REQUEST_URI \"@rx /bad\" \"id:9001,deny,status:403\"\n",
        )
        .unwrap();

        let mut waf = crate::waf::WafConfig::default();
        waf.rules_files.push(PathBuf::from("custom.conf"));
        let mut config = Config {
            sites: vec![SiteConfig {
                hosts: vec!["example.com".to_owned()],
                tls: false,
                routes: vec![crate::routes::HttpRoute {
                    matcher: crate::routes::RequestMatcher::default(),
                    action: crate::routes::HttpAction::Waf(waf),
                }],
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        config.resolve_ip_set_paths(&dir);
        config.validate().unwrap();
        config.record_ip_set_source_files();

        let canonical_rules = std::fs::canonicalize(&rules_path).unwrap();
        assert!(
            config.source_files.contains(&canonical_rules),
            "expected {} in {:?}",
            canonical_rules.display(),
            config.source_files
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_validates_certs_hosts_index_metrics_port_cloudflare_and_remote_ip_placeholders() {
        // remote_ip and http.request.remote.ip are valid proxy header placeholders.
        validate_proxy_header_placeholders("{remote_ip}").unwrap();
        validate_proxy_header_placeholders("{http.request.remote.ip}").unwrap();

        // Relative cert/key paths resolve against base_dir.
        let mut cert_cfg = Config {
            sites: vec![SiteConfig {
                hosts: vec!["*".to_owned()],
                tls: true,
                certificate_file: Some(PathBuf::from("certs/site.pem")),
                private_key_file: Some(PathBuf::from("certs/site.key")),
                upstreams: vec!["http://127.0.0.1:8080".to_owned()],
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        cert_cfg.resolve_ip_set_paths(Path::new("/etc/raddy"));
        assert_eq!(
            cert_cfg.sites[0].certificate_file.as_deref(),
            Some(Path::new("/etc/raddy/certs/site.pem"))
        );
        assert_eq!(
            cert_cfg.sites[0].private_key_file.as_deref(),
            Some(Path::new("/etc/raddy/certs/site.key"))
        );
        // Wildcard `*` is allowed on manual PEM TLS sites.
        cert_cfg.validate().unwrap();

        // Reject tls: false with certificate_file set.
        cert_cfg.sites[0].tls = false;
        assert!(cert_cfg.validate().is_err());

        // Reject invalid hostnames on HTTP-only sites (including multi-trailing dots).
        for bad_host in [
            "foo.*.com",
            "example.com:8080",
            "-bad.com",
            "example.com...",
        ] {
            let cfg = Config {
                sites: vec![SiteConfig {
                    hosts: vec![bad_host.to_owned()],
                    tls: false,
                    ..SiteConfig::default()
                }],
                ..Config::default()
            };
            assert!(cfg.validate().is_err(), "expected {bad_host:?} to fail");
        }

        // Reject traversal in SiteConfig.index.
        let bad_index = Config {
            sites: vec![SiteConfig {
                hosts: vec!["example.com".to_owned()],
                tls: false,
                index: vec!["../secret".to_owned()],
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        assert!(bad_index.validate().is_err());

        // Reject JSON metrics_addr port 0.
        let bad_metrics = Config {
            metrics_addr: Some("127.0.0.1:0".parse().unwrap()),
            sites: vec![SiteConfig {
                hosts: vec!["example.com".to_owned()],
                tls: false,
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        assert!(bad_metrics.validate().is_err());

        // Reject cloudflare.timeout_secs == 0 and malformed cloudflare.api_base.
        let mut cf_cfg = Config {
            email: Some("ops@example.com".to_owned()),
            cloudflare: CloudflareSettings {
                api_token: "cf-scoped-token-0123456789abcdef01234567".to_owned(),
                timeout_secs: 0,
                ..CloudflareSettings::default()
            },
            sites: vec![SiteConfig {
                hosts: vec!["example.com".to_owned()],
                tls: true,
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        assert!(cf_cfg.validate().is_err());
        cf_cfg.cloudflare.timeout_secs = 30;
        for bad_base in [
            "ftp://api.cloudflare.com/client/v4",
            "https://bad host/v4",
            "https://user:pass@api.cloudflare.com/v4",
            "https://api.cloudflare.com/v4?x=1",
            "https://api.cloudflare.com/v4#frag",
        ] {
            cf_cfg.cloudflare.api_base = Some(bad_base.to_owned());
            assert!(cf_cfg.validate().is_err(), "expected {bad_base:?} to fail");
        }
        cf_cfg.cloudflare.api_base = Some("https://api.cloudflare.com/client/v4".to_owned());
        cf_cfg.validate().unwrap();
    }

    #[test]
    fn openssl_tls_cipher_lists_resolve_and_reject_unsupported_suites_clearly() {
        let high = resolve_tls_cipher_suites(&["HIGH:!aNULL:!MD5".to_owned()]).unwrap();
        assert!(high.contains(&rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
        assert!(high.contains(&rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
        assert!(high.contains(&rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256));

        let no_chacha = resolve_tls_cipher_suites(&["HIGH:!aNULL:!CHACHA20".to_owned()]).unwrap();
        assert!(!no_chacha.contains(&rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
        assert!(
            !no_chacha.contains(&rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
        );
        assert!(no_chacha.contains(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256));

        let intersection = resolve_tls_cipher_suites(&["ECDHE+AESGCM".to_owned()]).unwrap();
        assert!(
            intersection.contains(&rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        );
        assert!(!intersection.contains(&rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));

        let err = resolve_tls_cipher_suites(&["RC4-SHA".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("supported TLS 1.2/1.3 AEAD suites"), "{err}");

        let empty_err = resolve_tls_cipher_suites(&["HIGH:!HIGH".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(empty_err.contains("empty cipher suite list"), "{empty_err}");
    }

    #[test]
    fn high16_server_header_validation_and_case_insensitive_off() {
        let mut cfg = Config {
            sites: vec![SiteConfig {
                hosts: vec!["example.test".to_owned()],
                tls: false,
                responses: vec![RespondConfig::default()],
                ..Default::default()
            }],
            profile: ServerProfile::Nginx128Openssl3,
            ..Default::default()
        };

        // CRLF injection in JSON server_header must be rejected by Config::validate().
        cfg.server_header = Some("nginx\r\nX-Injected: 1".to_owned());
        assert!(cfg.validate().is_err());

        // Case-insensitive "OFF" disables Server header in both effective helpers.
        cfg.server_header = Some("OFF".to_owned());
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_server_header(), None);
        assert_eq!(cfg.effective_server_header_for_apply(), Some(""));

        cfg.server_header = Some("custom-edge".to_owned());
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_server_header(), Some("custom-edge"));
        assert_eq!(cfg.effective_server_header_for_apply(), Some("custom-edge"));
    }

    #[test]
    fn high01_med04_med07_med25_config_validation_and_helpers() {
        // HIGH-01 & MED-25: keepalive_timeout_secs = Some(0) and client_header_timeout_secs = Some(0)
        // are allowed (representing `off`), while upgrade_drain_timeout_secs = 0 is rejected.
        let mut cfg = Config {
            sites: vec![SiteConfig {
                hosts: vec!["example.test".to_owned()],
                tls: false,
                responses: vec![RespondConfig::default()],
                ..Default::default()
            }],
            keepalive_timeout_secs: Some(0),
            client_header_timeout_secs: Some(0),
            ..Default::default()
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_keepalive_timeout(), Duration::ZERO);
        assert_eq!(cfg.effective_client_header_timeout(), Duration::ZERO);

        cfg.upgrade_drain_timeout_secs = 0;
        assert!(cfg.validate().is_err());
        cfg.upgrade_drain_timeout_secs = 30;

        // MED-25: split /1 wildcard bypass in proxy_protocol_accept is rejected.
        cfg.proxy_protocol_accept.insert(
            cfg.http_addr.port(),
            ProxyAccept::Required(vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()]),
        );
        assert!(cfg.validate().is_err());
        cfg.proxy_protocol_accept.clear();

        // MED-25: empty path strings are not rewritten to base_dir and fail validation.
        cfg.sites[0].tls = true;
        cfg.sites[0].certificate_file = Some(PathBuf::new());
        cfg.sites[0].private_key_file = Some(PathBuf::new());
        cfg.resolve_ip_set_paths(Path::new("/tmp"));
        assert!(
            cfg.sites[0]
                .certificate_file
                .as_ref()
                .unwrap()
                .as_os_str()
                .is_empty()
        );
        assert!(cfg.validate().is_err());
        cfg.sites[0].tls = false;
        cfg.sites[0].certificate_file = None;
        cfg.sites[0].private_key_file = None;

        // MED-25: asn_db, upgrade_binary, and ferrum_binary are recorded in source_files.
        cfg.blocking_telemetry.asn_db = Some(PathBuf::from("/etc/raddy/asn.mmdb"));
        cfg.upgrade_binary = Some(PathBuf::from("/usr/local/bin/raddy-next"));
        cfg.record_ip_set_source_files();
        assert!(cfg.source_files.iter().any(|p| p.ends_with("asn.mmdb")));
        assert!(cfg.source_files.iter().any(|p| p.ends_with("raddy-next")));

        // HIGH-15 & MED-07: disabled S3Decoy route does not mark site B6-B15 active,
        // while blocking_telemetry.enabled does.
        let s3_off = crate::s3_decoy::S3DecoyConfig {
            enabled: false,
            ..Default::default()
        };
        cfg.sites[0].routes.push(crate::routes::HttpRoute {
            matcher: crate::routes::RequestMatcher::default(),
            action: crate::routes::HttpAction::S3Decoy(s3_off),
        });
        assert!(!cfg.sites[0].has_b6_to_b15_active(&cfg));
        cfg.blocking_telemetry.enabled = true;
        assert!(cfg.sites[0].has_b6_to_b15_active(&cfg));

        // MED-04: CoreHealthConfig::matches_secret_path normalizes encoded/dot/case/slash variants.
        let ch = CoreHealthConfig {
            enabled: true,
            secret_paths: vec!["/xhttp/".to_owned()],
            ..Default::default()
        };
        assert!(ch.matches_secret_path("/xhttp"));
        assert!(ch.matches_secret_path("//xhttp"));
        assert!(ch.matches_secret_path("/./xhttp/sub"));
        assert!(ch.matches_secret_path("/%78http/abc"));
        assert!(ch.matches_secret_path("/XHTTP/abc"));
        assert!(!ch.matches_secret_path("/xhttp-other"));
        assert!(!ch.matches_secret_path("/public"));
    }

    #[test]
    fn tls_terminate_route_alpn_rfc7301_and_omitted_sni_validation() {
        let base_stream = |routes: Vec<StreamRouteConfig>, tls_alpn: Vec<String>| StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsTerminate,
            routes,
            certificates: vec![CertificateFilePair {
                certificate_file: PathBuf::from("/etc/certs/a.crt"),
                private_key_file: PathBuf::from("/etc/certs/a.key"),
            }],
            tls_alpn,
            connect_timeout_secs: default_stream_connect_timeout(),
            idle_timeout_secs: default_stream_idle_timeout(),
            handshake_timeout_secs: default_stream_handshake_timeout(),
            max_handshake_bytes: default_stream_handshake_limit(),
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: DEFAULT_UDP_MAX_SESSIONS,
        };

        // H-01 & M-01: JSON tls_terminate with omitted sni (None) and per-route tls_alpn validates
        // and round-trips; effective_route_alpn prefers route-level over listener-level default.
        let stream = base_stream(
            vec![
                StreamRouteConfig {
                    sni: Some("a.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:8081".to_owned()],
                    tls_alpn: vec!["custom/1".to_owned()],
                    ..StreamRouteConfig::default()
                },
                StreamRouteConfig {
                    sni: None,
                    upstreams: vec!["127.0.0.1:8082".to_owned()],
                    ..StreamRouteConfig::default()
                },
            ],
            vec!["http/1.1".to_owned()],
        );
        assert_eq!(
            stream.effective_route_alpn(&stream.routes[0]),
            &["custom/1".to_owned()]
        );
        assert_eq!(
            stream.effective_route_alpn(&stream.routes[1]),
            &["http/1.1".to_owned()]
        );
        let cfg = Config {
            streams: vec![stream],
            ..Default::default()
        };
        cfg.validate().unwrap();
        let json = serde_json::to_string(&cfg).unwrap();
        let round_trip: Config = serde_json::from_str(&json).unwrap();
        round_trip.validate().unwrap();
        assert_eq!(round_trip.streams[0].routes[0].tls_alpn, vec!["custom/1"]);
        assert!(round_trip.streams[0].routes[1].tls_alpn.is_empty());
        assert_eq!(round_trip.streams[0].routes[1].sni, None);

        // H-01 consistency: duplicate unconditional None and Some("*") catch-all routes are rejected.
        let dup_catchall = Config {
            streams: vec![base_stream(
                vec![
                    StreamRouteConfig {
                        sni: None,
                        upstreams: vec!["127.0.0.1:8081".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                    StreamRouteConfig {
                        sni: Some("*".to_owned()),
                        upstreams: vec!["127.0.0.1:8082".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                ],
                Vec::new(),
            )],
            ..Default::default()
        };
        assert!(dup_catchall.validate().is_err());

        // L-02: RFC 7301 max 255-byte ALPN protocol name limit (listener-level and route-level).
        let ok_255 = "a".repeat(255);
        let too_long_256 = "a".repeat(256);

        let cfg_255 = Config {
            streams: vec![base_stream(
                vec![StreamRouteConfig {
                    sni: Some("ok.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:8081".to_owned()],
                    tls_alpn: vec![ok_255.clone()],
                    ..StreamRouteConfig::default()
                }],
                vec![ok_255],
            )],
            ..Default::default()
        };
        cfg_255.validate().unwrap();

        let cfg_listener_too_long = Config {
            streams: vec![base_stream(
                vec![StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    upstreams: vec!["127.0.0.1:8081".to_owned()],
                    ..StreamRouteConfig::default()
                }],
                vec![too_long_256.clone()],
            )],
            ..Default::default()
        };
        assert!(cfg_listener_too_long.validate().is_err());

        let cfg_route_too_long = Config {
            streams: vec![base_stream(
                vec![StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    upstreams: vec!["127.0.0.1:8081".to_owned()],
                    tls_alpn: vec![too_long_256],
                    ..StreamRouteConfig::default()
                }],
                Vec::new(),
            )],
            ..Default::default()
        };
        assert!(cfg_route_too_long.validate().is_err());

        let cfg_route_empty = Config {
            streams: vec![base_stream(
                vec![StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    upstreams: vec!["127.0.0.1:8081".to_owned()],
                    tls_alpn: vec![String::new()],
                    ..StreamRouteConfig::default()
                }],
                Vec::new(),
            )],
            ..Default::default()
        };
        assert!(cfg_route_empty.validate().is_err());

        // M-01: route-level tls_alpn rejected on TlsPassthrough and Tcp streams.
        for mode in [StreamMode::Tcp, StreamMode::TlsPassthrough] {
            let cfg_bad_mode = Config {
                streams: vec![StreamConfig {
                    listen: "127.0.0.1:9444".parse().unwrap(),
                    mode: mode.clone(),
                    routes: vec![StreamRouteConfig {
                        sni: (mode == StreamMode::TlsPassthrough)
                            .then(|| "p.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:8081".to_owned()],
                        tls_alpn: vec!["http/1.1".to_owned()],
                        ..StreamRouteConfig::default()
                    }],
                    certificates: Vec::new(),
                    tls_alpn: Vec::new(),
                    connect_timeout_secs: default_stream_connect_timeout(),
                    idle_timeout_secs: default_stream_idle_timeout(),
                    handshake_timeout_secs: default_stream_handshake_timeout(),
                    max_handshake_bytes: default_stream_handshake_limit(),
                    tls_internal: false,
                    tls_on_demand: false,
                    tls_acme: false,
                    dns_provider: None,
                    max_sessions: DEFAULT_UDP_MAX_SESSIONS,
                }],
                ..Default::default()
            };
            assert!(cfg_bad_mode.validate().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_site_config_validation_and_json_roundtrip() {
        assert_eq!(parse_unix_socket_mode("0660").unwrap(), 0o660);
        assert_eq!(parse_unix_socket_mode("666").unwrap(), 0o666);
        assert_eq!(parse_unix_socket_mode("0o600").unwrap(), 0o600);
        assert!(parse_unix_socket_mode("0").is_err());
        assert!(parse_unix_socket_mode("0999").is_err());
        assert!(parse_unix_socket_mode("1777").is_err());

        assert!(parse_unix_bind_spec("127.0.0.1").is_none());
        let (p, m) = parse_unix_bind_spec("unix//run/raddy/site.sock|0666")
            .unwrap()
            .unwrap();
        assert_eq!(p, PathBuf::from("/run/raddy/site.sock"));
        assert_eq!(m, Some(0o666));
        let (p2, m2) = parse_unix_bind_spec("unix:///run/raddy/site.sock")
            .unwrap()
            .unwrap();
        assert_eq!(p2, PathBuf::from("/run/raddy/site.sock"));
        assert_eq!(m2, None);
        assert!(
            parse_unix_bind_spec("unix//run/raddy/|0660")
                .unwrap()
                .is_err()
        );

        let json = r#"{
            "sites": [
                {
                    "unix_listen": "unix//tmp/raddy-json-site.sock",
                    "unix_mode": "0666",
                    "proxy_protocol": true,
                    "hosts": ["*"],
                    "tls": false,
                    "responses": [{"status": 200, "body": "ok"}]
                }
            ]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.needs_http_listener());
        assert!(cfg.https_listeners().is_empty());
        assert!(cfg.has_unix_sites());
        assert!(!cfg.has_unix_https());
        let specs = cfg.unix_site_listeners();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].mode, 0o666);
        assert!(specs[0].proxy_protocol);

        let dumped = serde_json::to_string(&cfg).unwrap();
        assert!(dumped.contains("\"unix_mode\":\"0666\""), "{dumped}");
        let reparsed: Config = serde_json::from_str(&dumped).unwrap();
        reparsed.validate().unwrap();

        // RC1-01: canonicalize_unix_socket_path preserves distinct prefixes across missing/../ segments
        // and resolves existing_symlink/.. on disk before folding remaining missing components.
        let canon_a =
            canonicalize_unix_socket_path(Path::new("/srv_rc1_a/nonexistent_xyz/../app.sock"));
        let canon_b =
            canonicalize_unix_socket_path(Path::new("/srv_rc1_b/nonexistent_xyz/../app.sock"));
        assert_eq!(canon_a, PathBuf::from("/srv_rc1_a/app.sock"));
        assert_eq!(canon_b, PathBuf::from("/srv_rc1_b/app.sock"));
        assert_ne!(canon_a, canon_b);
        assert_eq!(
            canonicalize_unix_socket_path(Path::new("/srv_rc1_a/..")),
            PathBuf::from("/srv_rc1_a/..")
        );
        assert_eq!(
            canonicalize_unix_socket_path(Path::new("/srv_rc1_a/.")),
            PathBuf::from("/srv_rc1_a/.")
        );

        let tmp_sym_root = std::env::temp_dir().join(format!(
            "raddy-rc1-01-sym-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_parent = tmp_sym_root.join("real_parent");
        let real_nested = real_parent.join("nested");
        let link_dir = tmp_sym_root.join("links");
        std::fs::create_dir_all(&real_nested).unwrap();
        std::fs::create_dir_all(&link_dir).unwrap();
        let sym = link_dir.join("sym_nested");
        std::os::unix::fs::symlink(&real_nested, &sym).unwrap();
        let canon_real_parent = std::fs::canonicalize(&real_parent).unwrap();
        assert_eq!(
            canonicalize_unix_socket_path(&sym.join("../missing_sub/app.sock")),
            canon_real_parent.join("missing_sub/app.sock")
        );
        let _ = std::fs::remove_dir_all(&tmp_sym_root);

        // RC1-09: relative unix_listen values starting with "unix/" or "unix:" round-trip idempotently.
        for raw_unix in ["unix/unix/site.sock", "unix/unix:1.sock"] {
            let rel_json = serde_json::json!({
                "sites": [{
                    "unix_listen": raw_unix,
                    "hosts": ["*"],
                    "tls": false,
                    "responses": [{"status": 200, "body": "ok"}]
                }]
            });
            let c1: Config = serde_json::from_value(rel_json).unwrap();
            c1.validate().unwrap();
            let s1 = serde_json::to_string(&c1).unwrap();
            let c2: Config = serde_json::from_str(&s1).unwrap();
            c2.validate().unwrap();
            let s2 = serde_json::to_string(&c2).unwrap();
            assert_eq!(s1, s2, "idempotent JSON round-trip for {raw_unix}");
            assert_eq!(
                canonicalize_unix_socket_path(c1.sites[0].unix_listen.as_deref().unwrap()),
                canonicalize_unix_socket_path(c2.sites[0].unix_listen.as_deref().unwrap()),
            );
        }

        // Decimal 666 in JSON must be rejected (> 0o777 = 511) instead of silently misapplied.
        let bad_decimal_mode = r#"{"sites":[{"unix_listen":"/tmp/a.sock","unix_mode":666,"hosts":["*"],"tls":false,"responses":[{"status":200,"body":"ok"}]}]}"#;
        assert!(serde_json::from_str::<Config>(bad_decimal_mode).is_err());

        // Reject invalid combinations: listen+unix_listen, unix_mode without unix_listen,
        // proxy_protocol without unix_listen, metrics_addr collision, mixed HTTP/HTTPS on one socket.
        for bad in [
            r#"{"sites":[{"listen":"127.0.0.1:8443","unix_listen":"/tmp/a.sock","hosts":["a.test"],"tls":true,"tls_internal":true,"responses":[{"status":200,"body":"ok"}]}]}"#,
            r#"{"sites":[{"unix_mode":"0660","hosts":["*"],"tls":false,"responses":[{"status":200,"body":"ok"}]}]}"#,
            r#"{"sites":[{"proxy_protocol":true,"hosts":["*"],"tls":false,"responses":[{"status":200,"body":"ok"}]}]}"#,
            r#"{"metrics_addr":"unix//tmp/collide.sock","sites":[{"unix_listen":"/tmp/collide.sock","hosts":["*"],"tls":false,"responses":[{"status":200,"body":"ok"}]}]}"#,
            r#"{"sites":[{"unix_listen":"/tmp/mix.sock","hosts":["a.test"],"tls":false,"responses":[{"status":200,"body":"a"}]},{"unix_listen":"/tmp/mix.sock","hosts":["b.test"],"tls":true,"tls_internal":true,"responses":[{"status":200,"body":"b"}]}]}"#,
            r#"{"sites":[{"unix_listen":"/tmp/perm.sock","unix_mode":"0666","hosts":["a.test"],"tls":false,"responses":[{"status":200,"body":"a"}]},{"unix_listen":"/tmp/perm.sock","unix_mode":"0600","hosts":["b.test"],"tls":false,"responses":[{"status":200,"body":"b"}]}]}"#,
        ] {
            let parsed: Config = serde_json::from_str(bad).unwrap();
            assert!(
                parsed.validate().is_err(),
                "expected validation failure for {bad}"
            );
        }
    }

    #[test]
    fn config_audit_regressions_m19_l03_l04_l05() {
        // M-19: resolve_ip_set_paths resolves relative TryFiles root against JSON config base_dir.
        let mut cfg_try_files = Config {
            sites: vec![SiteConfig {
                hosts: vec!["example.test".to_owned()],
                tls: false,
                routes: vec![crate::routes::HttpRoute {
                    matcher: crate::routes::RequestMatcher::default(),
                    action: crate::routes::HttpAction::TryFiles {
                        root: PathBuf::from("nonexistent_rel_public_m19"),
                        paths: vec!["index.html".to_owned()],
                        status: Some(404),
                        policy: crate::routes::TryFilesPolicy::FirstExist,
                    },
                }],
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        cfg_try_files.resolve_ip_set_paths(Path::new("/etc/raddy"));
        match &cfg_try_files.sites[0].routes[0].action {
            crate::routes::HttpAction::TryFiles { root, .. } => {
                assert_eq!(
                    root,
                    &PathBuf::from("/etc/raddy/nonexistent_rel_public_m19")
                );
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // L-03: proxy_protocol_networks expands "private_ranges" and "cloudflare" presets.
        let mut pp_cfg = Config {
            sites: vec![SiteConfig {
                hosts: vec!["example.test".to_owned()],
                tls: true,
                tls_internal: true,
                responses: vec![RespondConfig {
                    status: 200,
                    body: "ok".to_owned(),
                    ..RespondConfig::default()
                }],
                ..SiteConfig::default()
            }],
            ..Config::default()
        };
        pp_cfg.proxy_protocol_accept.insert(
            443,
            ProxyAccept::FromTrusted {
                from_trusted: vec!["private_ranges".to_owned(), "cloudflare".to_owned()],
            },
        );
        pp_cfg.validate().unwrap();
        let trust = pp_cfg.proxy_protocol_networks().unwrap();
        let nets = &trust[&443].networks;
        assert!(nets.contains(&"10.0.0.0/8".parse().unwrap()));
        assert!(nets.contains(&"173.245.48.0/20".parse().unwrap()));
        assert!(nets.contains(&"2606:4700::/32".parse().unwrap()));

        // L-04: parse_host_ip_literal rejects bracketed IPv4 and unbalanced brackets.
        assert_eq!(
            parse_host_ip_literal("[::1]").unwrap(),
            Some("::1".parse().unwrap())
        );
        assert_eq!(
            parse_host_ip_literal("127.0.0.1").unwrap(),
            Some("127.0.0.1".parse().unwrap())
        );
        assert_eq!(parse_host_ip_literal("example.com").unwrap(), None);
        for malformed_host in [
            "[127.0.0.1]",
            "[[::1",
            "[::1]]",
            "[[::1]]",
            "[]",
            "[example.com]",
        ] {
            assert!(
                parse_host_ip_literal(malformed_host).is_err(),
                "{malformed_host}"
            );
            let bad_site_cfg = Config {
                sites: vec![SiteConfig {
                    hosts: vec![malformed_host.to_owned()],
                    tls: false,
                    responses: vec![RespondConfig {
                        status: 200,
                        body: "ok".to_owned(),
                        ..RespondConfig::default()
                    }],
                    ..SiteConfig::default()
                }],
                ..Config::default()
            };
            assert!(bad_site_cfg.validate().is_err(), "{malformed_host}");
        }

        // L-05: RespondConfig::validate rejects control chars like 0x1b (ESC) and 0x7f (DEL).
        for bad_val in ["ok\x1bbad", "ok\x7fbad"] {
            let mut resp = RespondConfig {
                status: 200,
                body: "ok".to_owned(),
                ..RespondConfig::default()
            };
            resp.headers.insert("X-Test".to_owned(), bad_val.to_owned());
            assert!(resp.validate().is_err(), "{bad_val:?}");

            let resp_ord = RespondConfig {
                status: 200,
                body: "ok".to_owned(),
                headers_ordered: vec![("X-Test".to_owned(), bad_val.to_owned())],
                ..RespondConfig::default()
            };
            assert!(resp_ord.validate().is_err(), "{bad_val:?}");
        }

        // M-31: Per-route tls_internal validation and helpers on StreamConfig.
        for non_term_mode in [
            StreamMode::Tcp,
            StreamMode::TlsPassthrough,
            StreamMode::Udp,
            StreamMode::QuicPassthrough,
        ] {
            let sni = match non_term_mode {
                StreamMode::Tcp | StreamMode::Udp => None,
                StreamMode::TlsPassthrough | StreamMode::QuicPassthrough => {
                    Some("svc.example.test".to_owned())
                }
                StreamMode::TlsTerminate => unreachable!(),
            };
            let bad_mode_cfg = Config {
                streams: vec![StreamConfig {
                    listen: "127.0.0.1:19443".parse().unwrap(),
                    mode: non_term_mode.clone(),
                    routes: vec![StreamRouteConfig {
                        sni,
                        upstreams: vec!["127.0.0.1:9000".to_owned()],
                        tls_internal: true,
                        ..StreamRouteConfig::default()
                    }],
                    ..StreamConfig::default()
                }],
                ..Config::default()
            };
            assert!(
                bad_mode_cfg.validate().is_err(),
                "route.tls_internal must be rejected on {non_term_mode:?}"
            );
        }

        // Reject route.tls_internal combined with route.tls_acme or dns_provider.
        let bad_mixed_route = Config {
            streams: vec![StreamConfig {
                listen: "127.0.0.1:19443".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                routes: vec![StreamRouteConfig {
                    sni: Some("svc.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9000".to_owned()],
                    tls_internal: true,
                    tls_acme: true,
                    ..StreamRouteConfig::default()
                }],
                ..StreamConfig::default()
            }],
            ..Config::default()
        };
        assert!(bad_mixed_route.validate().is_err());

        // Reject TlsTerminate route without certificate source when sibling route uses tls_internal.
        let missing_cert_route = Config {
            streams: vec![StreamConfig {
                listen: "127.0.0.1:19443".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                routes: vec![
                    StreamRouteConfig {
                        sni: Some("internal.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:9001".to_owned()],
                        tls_internal: true,
                        ..StreamRouteConfig::default()
                    },
                    StreamRouteConfig {
                        sni: Some("orphan.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:9002".to_owned()],
                        ..StreamRouteConfig::default()
                    },
                ],
                ..StreamConfig::default()
            }],
            ..Config::default()
        };
        assert!(missing_cert_route.validate().is_err());

        // Valid per-route tls_internal + static certificates config.
        let valid_per_route_internal = Config {
            streams: vec![StreamConfig {
                listen: "127.0.0.1:19443".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                tls_on_demand: true,
                certificates: vec![CertificateFilePair {
                    certificate_file: PathBuf::from("/tmp/wild.crt"),
                    private_key_file: PathBuf::from("/tmp/wild.key"),
                }],
                routes: vec![
                    StreamRouteConfig {
                        sni: Some("api.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:9001".to_owned()],
                        tls_internal: false,
                        ..StreamRouteConfig::default()
                    },
                    StreamRouteConfig {
                        sni: Some("sub.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:9002".to_owned()],
                        tls_internal: true,
                        ..StreamRouteConfig::default()
                    },
                ],
                ..StreamConfig::default()
            }],
            ..Config::default()
        };
        valid_per_route_internal.validate().unwrap();
        assert!(valid_per_route_internal.has_tls_internal());
        let st = &valid_per_route_internal.streams[0];
        assert!(st.has_explicit_route_tls_internal());
        assert!(st.uses_tls_internal());
        assert!(!st.route_uses_tls_internal(&st.routes[0]));
        assert!(st.route_uses_tls_internal(&st.routes[1]));
        assert!(st.effective_tls_on_demand());

        // M-39: bridge_probe cannot be used with Unix domain socket upstreams.
        let probe_cfg = crate::bridge_probe::BridgeProbeConfig {
            enabled: true,
            sni: "bridge.example.test".to_owned(),
            ..Default::default()
        };
        for unix_upstream in [
            "unix//tmp/raddy-bridge.sock",
            "unix:///tmp/raddy-bridge.sock",
            "unix:/tmp/raddy-bridge.sock",
            "unix/rel-bridge.sock",
        ] {
            let bad_probe_cfg = Config {
                streams: vec![StreamConfig {
                    listen: "127.0.0.1:19443".parse().unwrap(),
                    mode: StreamMode::TlsPassthrough,
                    routes: vec![StreamRouteConfig {
                        sni: Some("bridge.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:9443".to_owned(), unix_upstream.to_owned()],
                        bridge_probe: probe_cfg.clone(),
                        ..StreamRouteConfig::default()
                    }],
                    ..StreamConfig::default()
                }],
                ..Config::default()
            };
            let err = bad_probe_cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("bridge_probe cannot be used with Unix domain socket upstreams"),
                "unexpected error for {unix_upstream}: {err}"
            );
        }
        let ok_probe_cfg = Config {
            streams: vec![StreamConfig {
                listen: "127.0.0.1:19443".parse().unwrap(),
                mode: StreamMode::TlsPassthrough,
                routes: vec![StreamRouteConfig {
                    sni: Some("bridge.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:9443".to_owned()],
                    bridge_probe: probe_cfg,
                    ..StreamRouteConfig::default()
                }],
                ..StreamConfig::default()
            }],
            ..Config::default()
        };
        ok_probe_cfg.validate().unwrap();
    }
}
