use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    io::Write as _,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{Request, header::HOST};
use http_body_util::{BodyExt, Empty};
use hyper_rustls::ConfigBuilderExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    process::Command as TokioCommand,
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

pub const DEFAULT_BRIDGE_PROBE_INTERVAL_SECS: u64 = 60;
pub const DEFAULT_BRIDGE_PROBE_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_BRIDGE_PROBE_XHTTP_PATH: &str = "/xhttp/probe";
pub const DEFAULT_BRIDGE_PROBE_TRANSFER_BYTES: usize = 163_840;
pub const DEFAULT_BRIDGE_PROBE_FALL: u32 = 2;
pub const DEFAULT_BRIDGE_PROBE_RISE: u32 = 1;

const MAX_TRACKED_BRIDGE_PROBES: usize = 4096;

fn default_interval_secs() -> u64 {
    DEFAULT_BRIDGE_PROBE_INTERVAL_SECS
}

fn default_timeout_secs() -> u64 {
    DEFAULT_BRIDGE_PROBE_TIMEOUT_SECS
}

fn default_xhttp_path() -> String {
    DEFAULT_BRIDGE_PROBE_XHTTP_PATH.to_owned()
}

fn default_transfer_bytes() -> usize {
    DEFAULT_BRIDGE_PROBE_TRANSFER_BYTES
}

fn default_fall() -> u32 {
    DEFAULT_BRIDGE_PROBE_FALL
}

fn default_rise() -> u32 {
    DEFAULT_BRIDGE_PROBE_RISE
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FerrumTlsFingerprint {
    #[default]
    RustlsFerrumAligned,
    ExternalFerrum,
}

/// Active end-to-end RU bridge XHTTP probe configuration (`B14`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BridgeProbeConfig {
    pub enabled: bool,
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    pub sni: String,
    #[serde(default = "default_xhttp_path")]
    pub xhttp_path: String,
    #[serde(default = "default_transfer_bytes")]
    pub transfer_bytes: usize,
    pub tls_fingerprint: FerrumTlsFingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ferrum_binary: Option<PathBuf>,
    #[serde(default = "default_fall")]
    pub fall: u32,
    #[serde(default = "default_rise")]
    pub rise: u32,
    pub insecure_skip_verify: bool,
}

impl Default for BridgeProbeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_interval_secs(),
            timeout_secs: default_timeout_secs(),
            sni: String::new(),
            xhttp_path: default_xhttp_path(),
            transfer_bytes: default_transfer_bytes(),
            tls_fingerprint: FerrumTlsFingerprint::RustlsFerrumAligned,
            ferrum_binary: None,
            fall: default_fall(),
            rise: default_rise(),
            insecure_skip_verify: false,
        }
    }
}

impl BridgeProbeConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.interval_secs == 0 {
            bail!("bridge_probe.interval_secs must be at least 1");
        }
        if self.timeout_secs == 0 {
            bail!("bridge_probe.timeout_secs must be at least 1");
        }
        validate_bridge_probe_sni(&self.sni)?;
        validate_bridge_probe_xhttp_path(&self.xhttp_path)?;
        if self.transfer_bytes == 0 {
            bail!("bridge_probe.transfer_bytes must be greater than 0");
        }
        if self.fall == 0 {
            bail!("bridge_probe.fall must be at least 1");
        }
        if self.rise == 0 {
            bail!("bridge_probe.rise must be at least 1");
        }
        if self.tls_fingerprint == FerrumTlsFingerprint::ExternalFerrum {
            let Some(bin) = &self.ferrum_binary else {
                bail!(
                    "bridge_probe.ferrum_binary is required when tls_fingerprint = external_ferrum"
                );
            };
            if bin.as_os_str().is_empty() {
                bail!("bridge_probe.ferrum_binary must not be empty");
            }
            if !bin.is_absolute() {
                bail!(
                    "bridge_probe.ferrum_binary {:?} must be an absolute path",
                    bin.display()
                );
            }
        }
        Ok(())
    }
}

fn validate_bridge_probe_sni(sni: &str) -> Result<()> {
    if sni.trim().is_empty() {
        bail!("bridge_probe.sni must not be empty when bridge_probe is enabled");
    }
    if sni.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!(
            "invalid bridge_probe.sni {sni:?}: must not contain whitespace or control characters"
        );
    }
    if sni.contains([':', '[', ']']) {
        bail!(
            "invalid bridge_probe.sni {sni:?}: must be a DNS hostname or IPv4 literal without ':'"
        );
    }
    if sni.starts_with('.') || sni.contains("..") {
        bail!("invalid bridge_probe.sni {sni:?}: empty DNS label");
    }
    let parsed = ServerName::try_from(sni)
        .map_err(|_| anyhow::anyhow!("invalid bridge_probe.sni {sni:?}"))?;
    if matches!(
        parsed,
        ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_))
    ) {
        bail!("invalid bridge_probe.sni {sni:?}: IPv6 literals are not valid TLS SNI");
    }
    Ok(())
}

fn validate_bridge_probe_xhttp_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        bail!("bridge_probe.xhttp_path {path:?} must start with '/'");
    }
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("bridge_probe.xhttp_path {path:?} must not contain whitespace or control characters");
    }
    if path.contains(['#', '[', ']']) {
        bail!(
            "invalid bridge_probe.xhttp_path {path:?}: fragments and unencoded brackets are not valid in HTTP origin-form paths"
        );
    }
    let pq = path
        .parse::<http::uri::PathAndQuery>()
        .map_err(|e| anyhow::anyhow!("invalid bridge_probe.xhttp_path {path:?}: {e}"))?;
    http::Uri::builder()
        .scheme("https")
        .authority("example.com")
        .path_and_query(pq)
        .build()
        .map_err(|e| anyhow::anyhow!("invalid bridge_probe.xhttp_path {path:?}: {e}"))?;
    Ok(())
}

/// Stage at which an active RU bridge probe failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeFailureStage {
    Tcp,
    Tls,
    Xhttp,
    Stall,
}

impl ProbeFailureStage {
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Xhttp => "xhttp",
            Self::Stall => "stall",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("bridge probe failed at stage {stage:?}: {message}")]
pub struct ProbeError {
    pub stage: ProbeFailureStage,
    pub message: String,
}

impl ProbeError {
    fn new(stage: ProbeFailureStage, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
        }
    }
}

#[derive(Debug)]
struct BridgeSkipVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for BridgeSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct PinCaptureSkipVerify {
    provider: Arc<CryptoProvider>,
    leaf_sha256_hex: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for PinCaptureSkipVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let digest_bytes = digest(&SHA256, end_entity.as_ref());
        let mut hex = String::with_capacity(64);
        for b in digest_bytes.as_ref() {
            let _ = write!(hex, "{b:02x}");
        }
        if let Ok(mut slot) = self.leaf_sha256_hex.lock() {
            *slot = Some(hex);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn ferrum_ordered_crypto_provider() -> Arc<CryptoProvider> {
    let base = rustls::crypto::ring::default_provider();
    const PREFERRED_SUITES: &[rustls::CipherSuite] = &[
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ];
    let mut ordered_suites = Vec::with_capacity(PREFERRED_SUITES.len());
    for wanted in PREFERRED_SUITES {
        if let Some(found) = base.cipher_suites.iter().find(|s| s.suite() == *wanted) {
            ordered_suites.push(*found);
        }
    }
    let mut provider = base;
    provider.cipher_suites = ordered_suites;
    Arc::new(provider)
}

/// Builds a `rustls::ClientConfig` aligned with `ferrum` (ALPN `["h2", "http/1.1"]`,
/// TLS 1.3 + TLS 1.2 cipher suite ordering, and in-memory TLS session resumption).
pub fn build_ferrum_aligned_tls_config(insecure_skip_verify: bool) -> Result<ClientConfig> {
    let provider = ferrum_ordered_crypto_provider();

    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("failed to configure TLS 1.3 + TLS 1.2 protocol versions")?;

    let mut cfg = if insecure_skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(BridgeSkipVerify(provider)))
            .with_no_client_auth()
    } else if let Some(roots) = load_env_ssl_cert_file_roots() {
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder.with_webpki_roots().with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

fn load_env_ssl_cert_file_roots() -> Option<RootCertStore> {
    let cert_file = std::env::var_os("SSL_CERT_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file())?;
    let pem = std::fs::read(&cert_file).ok()?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    if certs.is_empty() {
        return None;
    }
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    (added > 0).then_some(roots)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ProbeMetricKey {
    listener: String,
    upstream: String,
    sni: String,
}

#[derive(Clone, Debug)]
struct ProbeMetricRow {
    up: bool,
    duration_secs: f64,
    failures_tcp: u64,
    failures_tls: u64,
    failures_xhttp: u64,
    failures_stall: u64,
}

impl Default for ProbeMetricRow {
    fn default() -> Self {
        Self {
            up: true,
            duration_secs: 0.0,
            failures_tcp: 0,
            failures_tls: 0,
            failures_xhttp: 0,
            failures_stall: 0,
        }
    }
}

/// Cardinality-bounded Prometheus metrics for `B14` RU bridge active probes.
#[derive(Default)]
pub struct BridgeProbeMetrics {
    rows: Mutex<HashMap<ProbeMetricKey, ProbeMetricRow>>,
}

static GLOBAL_BRIDGE_PROBE_METRICS: OnceLock<Arc<BridgeProbeMetrics>> = OnceLock::new();

impl BridgeProbeMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn global() -> &'static Arc<BridgeProbeMetrics> {
        GLOBAL_BRIDGE_PROBE_METRICS.get_or_init(|| Arc::new(BridgeProbeMetrics::new()))
    }

    fn key_or_overflow(
        map: &HashMap<ProbeMetricKey, ProbeMetricRow>,
        listener: &str,
        upstream: &str,
        sni: &str,
    ) -> ProbeMetricKey {
        let key = ProbeMetricKey {
            listener: listener.to_owned(),
            upstream: upstream.to_owned(),
            sni: sni.to_owned(),
        };
        if map.contains_key(&key) || map.len() < MAX_TRACKED_BRIDGE_PROBES {
            key
        } else {
            ProbeMetricKey {
                listener: "other".to_owned(),
                upstream: "other".to_owned(),
                sni: "other".to_owned(),
            }
        }
    }

    pub fn record_probe(
        &self,
        listener: &str,
        upstream: &str,
        sni: &str,
        healthy: bool,
        duration: Duration,
        failure_stage: Option<ProbeFailureStage>,
    ) {
        let mut guard = self.rows.lock().unwrap_or_else(|p| p.into_inner());
        let key = Self::key_or_overflow(&guard, listener, upstream, sni);
        let row = guard.entry(key).or_default();
        row.up = healthy;
        row.duration_secs = duration.as_secs_f64();
        if let Some(stage) = failure_stage {
            match stage {
                ProbeFailureStage::Tcp => row.failures_tcp += 1,
                ProbeFailureStage::Tls => row.failures_tls += 1,
                ProbeFailureStage::Xhttp => row.failures_xhttp += 1,
                ProbeFailureStage::Stall => row.failures_stall += 1,
            }
        }
    }

    /// Removes metric rows for `(listener, upstream, sni)` targets no longer present in
    /// `active_keys` (called on `SIGUSR1` reload so removed entries do not keep stale
    /// `raddy_bridge_probe_up == 0` gauges firing alerts).
    pub fn prune_inactive(&self, active_keys: &HashSet<(String, String, String)>) {
        let mut guard = self.rows.lock().unwrap_or_else(|p| p.into_inner());
        guard.retain(|k, _| {
            active_keys.contains(&(k.listener.clone(), k.upstream.clone(), k.sni.clone()))
        });
    }

    pub fn render_prometheus(&self, out: &mut String) {
        let mut rows: Vec<(ProbeMetricKey, ProbeMetricRow)> = {
            let guard = self.rows.lock().unwrap_or_else(|p| p.into_inner());
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        rows.sort_by(|a, b| a.0.cmp(&b.0));

        let _ = writeln!(
            out,
            "# HELP raddy_bridge_probe_up Whether the RU bridge active probe considers the upstream entry healthy (1=up, 0=down)."
        );
        let _ = writeln!(out, "# TYPE raddy_bridge_probe_up gauge");
        for (k, r) in &rows {
            let _ = writeln!(
                out,
                "raddy_bridge_probe_up{{listener=\"{}\",upstream=\"{}\",sni=\"{}\"}} {}",
                escape_prom_label(&k.listener),
                escape_prom_label(&k.upstream),
                escape_prom_label(&k.sni),
                u8::from(r.up)
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_bridge_probe_failures_total Total RU bridge active probe failures by stage."
        );
        let _ = writeln!(out, "# TYPE raddy_bridge_probe_failures_total counter");
        for (k, r) in &rows {
            let l = escape_prom_label(&k.listener);
            let u = escape_prom_label(&k.upstream);
            let s = escape_prom_label(&k.sni);
            for (stage, val) in [
                ("tcp", r.failures_tcp),
                ("tls", r.failures_tls),
                ("xhttp", r.failures_xhttp),
                ("stall", r.failures_stall),
            ] {
                if val > 0 {
                    let _ = writeln!(
                        out,
                        "raddy_bridge_probe_failures_total{{listener=\"{l}\",upstream=\"{u}\",sni=\"{s}\",stage=\"{stage}\"}} {val}"
                    );
                }
            }
        }

        let _ = writeln!(
            out,
            "# HELP raddy_bridge_probe_duration_seconds Last RU bridge active probe round-trip duration in seconds."
        );
        let _ = writeln!(out, "# TYPE raddy_bridge_probe_duration_seconds gauge");
        for (k, r) in &rows {
            let _ = writeln!(
                out,
                "raddy_bridge_probe_duration_seconds{{listener=\"{}\",upstream=\"{}\",sni=\"{}\"}} {:.6}",
                escape_prom_label(&k.listener),
                escape_prom_label(&k.upstream),
                escape_prom_label(&k.sni),
                r.duration_secs
            );
        }
    }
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

pub type HealthChangeCallback = Arc<dyn Fn(bool) + Send + Sync>;

/// Target upstream entry monitored by [`BridgeProbeRunner`].
#[derive(Clone)]
pub struct BridgeProbeTarget {
    pub listener: String,
    pub upstream: String,
    pub sni: Option<String>,
    pub xhttp_path: Option<String>,
    pub active_healthy: Arc<AtomicBool>,
    pub on_health_change: Option<HealthChangeCallback>,
}

impl BridgeProbeTarget {
    pub fn new(listener: impl Into<String>, upstream: impl Into<String>) -> Self {
        Self {
            listener: listener.into(),
            upstream: upstream.into(),
            sni: None,
            xhttp_path: None,
            active_healthy: Arc::new(AtomicBool::new(true)),
            on_health_change: None,
        }
    }

    pub fn with_active_healthy(mut self, flag: Arc<AtomicBool>) -> Self {
        self.active_healthy = flag;
        self
    }

    pub fn with_health_callback(mut self, cb: HealthChangeCallback) -> Self {
        self.on_health_change = Some(cb);
        self
    }

    /// Sets the `StreamProxy` upstream `active_healthy` flag and notifies any callback.
    pub fn set_active_healthy(&self, healthy: bool) -> bool {
        let prev = self.active_healthy.swap(healthy, Ordering::Release);
        if let Some(cb) = &self.on_health_change {
            cb(healthy);
        }
        prev
    }

    #[inline]
    pub fn is_active_healthy(&self) -> bool {
        self.active_healthy.load(Ordering::Acquire)
    }
}

struct TargetEntry {
    target: BridgeProbeTarget,
    consecutive_passes: AtomicU32,
    consecutive_fails: AtomicU32,
}

impl TargetEntry {
    fn new(target: BridgeProbeTarget) -> Self {
        Self {
            target,
            consecutive_passes: AtomicU32::new(0),
            consecutive_fails: AtomicU32::new(0),
        }
    }

    fn record_outcome(&self, ok: bool, fall: u32, rise: u32) -> (bool, Option<bool>) {
        if ok {
            self.consecutive_fails.store(0, Ordering::Relaxed);
            let passes = self.consecutive_passes.fetch_add(1, Ordering::Relaxed) + 1;
            if passes >= rise.max(1) {
                let prev = self.target.set_active_healthy(true);
                return (true, (!prev).then_some(true));
            }
            (self.target.is_active_healthy(), None)
        } else {
            self.consecutive_passes.store(0, Ordering::Relaxed);
            let fails = self.consecutive_fails.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= fall.max(1) {
                let prev = self.target.set_active_healthy(false);
                return (false, prev.then_some(false));
            }
            (self.target.is_active_healthy(), None)
        }
    }
}

/// Active end-to-end probe runner for RU bridge -> foreign entry health & stall detection (`B14`).
pub struct BridgeProbeRunner {
    config: BridgeProbeConfig,
    targets: Vec<TargetEntry>,
    tls_config: Arc<ClientConfig>,
    metrics: Arc<BridgeProbeMetrics>,
}

impl BridgeProbeRunner {
    pub fn new(config: BridgeProbeConfig, targets: Vec<BridgeProbeTarget>) -> Result<Self> {
        Self::with_metrics(config, targets, Arc::new(BridgeProbeMetrics::new()))
    }

    pub fn with_global_metrics(
        config: BridgeProbeConfig,
        targets: Vec<BridgeProbeTarget>,
    ) -> Result<Self> {
        Self::with_metrics(config, targets, BridgeProbeMetrics::global().clone())
    }

    pub fn with_metrics(
        config: BridgeProbeConfig,
        targets: Vec<BridgeProbeTarget>,
        metrics: Arc<BridgeProbeMetrics>,
    ) -> Result<Self> {
        config.validate()?;
        for target in &targets {
            if crate::config::parse_unix_socket_path(&target.upstream).is_some() {
                bail!(
                    "bridge_probe cannot be used with Unix domain socket upstreams: {}",
                    target.upstream
                );
            }
            if config.enabled {
                if let Some(sni) = &target.sni {
                    validate_bridge_probe_sni(sni)?;
                }
                if let Some(path) = &target.xhttp_path {
                    validate_bridge_probe_xhttp_path(path)?;
                }
            }
        }
        let tls_config = Arc::new(build_ferrum_aligned_tls_config(
            config.insecure_skip_verify,
        )?);
        let entries = targets.into_iter().map(TargetEntry::new).collect();
        Ok(Self {
            config,
            targets: entries,
            tls_config,
            metrics,
        })
    }

    #[inline]
    pub fn config(&self) -> &BridgeProbeConfig {
        &self.config
    }

    #[inline]
    pub fn metrics(&self) -> &Arc<BridgeProbeMetrics> {
        &self.metrics
    }

    #[inline]
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    pub fn target_healthy(&self, idx: usize) -> Option<bool> {
        self.targets
            .get(idx)
            .map(|entry| entry.target.is_active_healthy())
    }

    /// Probes a single target entry once, updates its `fall`/`rise` health flag and metrics.
    pub async fn probe_target(&self, idx: usize) -> Result<Duration, ProbeError> {
        let entry = self
            .targets
            .get(idx)
            .ok_or_else(|| ProbeError::new(ProbeFailureStage::Tcp, "invalid target index"))?;
        let sni = entry
            .target
            .sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.config.sni);
        let path = entry
            .target
            .xhttp_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or(&self.config.xhttp_path);

        let started = Instant::now();
        let outcome = execute_probe(
            &entry.target.upstream,
            sni,
            path,
            self.config.transfer_bytes,
            Duration::from_secs(self.config.timeout_secs.max(1)),
            self.config.tls_fingerprint,
            self.config.ferrum_binary.as_deref(),
            self.config.insecure_skip_verify,
            &self.tls_config,
        )
        .await;
        let elapsed = started.elapsed();

        let (healthy_now, transition, stage) = match &outcome {
            Ok(()) => {
                let (h, tr) = entry.record_outcome(true, self.config.fall, self.config.rise);
                (h, tr, None)
            }
            Err(err) => {
                let (h, tr) = entry.record_outcome(false, self.config.fall, self.config.rise);
                (h, tr, Some(err.stage))
            }
        };

        self.metrics.record_probe(
            &entry.target.listener,
            &entry.target.upstream,
            sni,
            healthy_now,
            elapsed,
            stage,
        );

        if let Some(new_state) = transition {
            tracing::info!(
                listener = %entry.target.listener,
                upstream = %entry.target.upstream,
                sni = %sni,
                healthy = new_state,
                "bridge probe health state transitioned"
            );
        }

        outcome.map(|()| elapsed)
    }

    /// Probes all configured targets with bounded concurrency once.
    pub async fn run_once(self: &Arc<Self>) {
        if !self.config.enabled || self.targets.is_empty() {
            return;
        }
        const MAX_CONCURRENT_PROBES: usize = 16;
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let mut set = JoinSet::new();
        for idx in 0..self.targets.len() {
            let runner = self.clone();
            let sem_clone = Arc::clone(&sem);
            set.spawn(async move {
                let Ok(_permit) = sem_clone.acquire_owned().await else {
                    return;
                };
                let _ = runner.probe_target(idx).await;
            });
        }
        while set.join_next().await.is_some() {}
    }

    /// Spawns the periodic active probe loop until `cancel` is triggered.
    pub fn spawn(self: Arc<Self>, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let interval = Duration::from_secs(self.config.interval_secs.max(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    () = self.run_once() => {}
                }
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_probe(
    upstream: &str,
    sni: &str,
    xhttp_path: &str,
    transfer_bytes: usize,
    budget: Duration,
    fingerprint: FerrumTlsFingerprint,
    ferrum_binary: Option<&Path>,
    insecure_skip_verify: bool,
    tls_config: &Arc<ClientConfig>,
) -> Result<(), ProbeError> {
    if fingerprint == FerrumTlsFingerprint::ExternalFerrum {
        let bin = ferrum_binary.ok_or_else(|| {
            ProbeError::new(
                ProbeFailureStage::Tls,
                "ferrum_binary missing for external_ferrum mode",
            )
        })?;
        return execute_external_ferrum_probe(
            bin,
            upstream,
            sni,
            xhttp_path,
            transfer_bytes,
            budget,
            insecure_skip_verify,
        )
        .await;
    }

    let deadline = tokio::time::Instant::now() + budget;

    // 1) TCP connect
    let tcp = connect_tcp_with_deadline(upstream, deadline).await?;
    let _ = tcp.set_nodelay(true);

    // 2) TLS + XHTTP transfer
    run_tls_xhttp_over_stream(tcp, sni, xhttp_path, transfer_bytes, tls_config, deadline).await
}

async fn run_tls_xhttp_over_stream<S>(
    stream: S,
    sni: &str,
    xhttp_path: &str,
    transfer_bytes: usize,
    tls_config: &Arc<ClientConfig>,
    deadline: tokio::time::Instant,
) -> Result<(), ProbeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // TLS handshake with production SNI and ferrum-aligned cipher/ALPN profile
    let server_name = ServerName::try_from(sni.to_owned())
        .map_err(|_| ProbeError::new(ProbeFailureStage::Tls, format!("invalid SNI {sni:?}")))?;
    let connector = TlsConnector::from(tls_config.clone());
    let rem = remaining_budget(deadline, ProbeFailureStage::Tls)?;
    let tls_stream = timeout(rem, connector.connect(server_name, stream))
        .await
        .map_err(|_| ProbeError::new(ProbeFailureStage::Tls, "TLS handshake timed out"))?
        .map_err(|e| {
            ProbeError::new(ProbeFailureStage::Tls, format!("TLS handshake failed: {e}"))
        })?;

    let negotiated_h2 = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|alpn| alpn == b"h2");

    run_xhttp_over_negotiated_stream(
        tls_stream,
        sni,
        xhttp_path,
        transfer_bytes,
        negotiated_h2,
        deadline,
    )
    .await
    .map_err(|e| e.into_probe_error())
}

enum CleartextProbeFailure {
    PreResponse(ProbeError),
    PostResponse(ProbeError),
}

impl CleartextProbeFailure {
    fn into_probe_error(self) -> ProbeError {
        match self {
            Self::PreResponse(e) | Self::PostResponse(e) => e,
        }
    }
}

async fn run_xhttp_over_negotiated_stream<S>(
    stream: S,
    sni: &str,
    xhttp_path: &str,
    transfer_bytes: usize,
    negotiated_h2: bool,
    deadline: tokio::time::Instant,
) -> std::result::Result<(), CleartextProbeFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // HTTP/2 or HTTP/1.1 XHTTP request + full `transfer_bytes` body transfer
    let target_path = if xhttp_path.contains('?') {
        format!("{xhttp_path}&bytes={transfer_bytes}")
    } else {
        format!("{xhttp_path}?bytes={transfer_bytes}")
    };

    if negotiated_h2 {
        let rem = remaining_budget(deadline, ProbeFailureStage::Xhttp)
            .map_err(CleartextProbeFailure::PreResponse)?;
        let (mut tx, conn) = timeout(
            rem,
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .adaptive_window(true)
                .handshake::<_, Empty<Bytes>>(TokioIo::new(stream)),
        )
        .await
        .map_err(|_| {
            CleartextProbeFailure::PreResponse(ProbeError::new(
                ProbeFailureStage::Xhttp,
                "H2 handshake timed out",
            ))
        })?
        .map_err(|e| {
            CleartextProbeFailure::PreResponse(ProbeError::new(
                ProbeFailureStage::Xhttp,
                format!("H2 handshake failed: {e}"),
            ))
        })?;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let req = Request::get(format!("https://{sni}{target_path}"))
            .version(http::Version::HTTP_2)
            .header("user-agent", "Ferrum/0.29.0")
            .header("x-raddy-probe-bytes", transfer_bytes.to_string())
            .body(Empty::<Bytes>::new())
            .map_err(|e| {
                CleartextProbeFailure::PreResponse(ProbeError::new(
                    ProbeFailureStage::Xhttp,
                    e.to_string(),
                ))
            })?;

        let rem = remaining_budget(deadline, ProbeFailureStage::Xhttp)
            .map_err(CleartextProbeFailure::PreResponse)?;
        let resp = timeout(rem, tx.send_request(req))
            .await
            .map_err(|_| {
                CleartextProbeFailure::PreResponse(ProbeError::new(
                    ProbeFailureStage::Xhttp,
                    "XHTTP H2 response timed out",
                ))
            })?
            .map_err(|e| {
                CleartextProbeFailure::PreResponse(ProbeError::new(
                    ProbeFailureStage::Xhttp,
                    format!("XHTTP H2 request failed: {e}"),
                ))
            })?;

        read_probe_response(resp, transfer_bytes, deadline)
            .await
            .map_err(CleartextProbeFailure::PostResponse)
    } else {
        let rem = remaining_budget(deadline, ProbeFailureStage::Xhttp)
            .map_err(CleartextProbeFailure::PreResponse)?;
        let (mut tx, conn) = timeout(
            rem,
            hyper::client::conn::http1::Builder::new()
                .handshake::<_, Empty<Bytes>>(TokioIo::new(stream)),
        )
        .await
        .map_err(|_| {
            CleartextProbeFailure::PreResponse(ProbeError::new(
                ProbeFailureStage::Xhttp,
                "HTTP/1.1 handshake timed out",
            ))
        })?
        .map_err(|e| {
            CleartextProbeFailure::PreResponse(ProbeError::new(
                ProbeFailureStage::Xhttp,
                format!("HTTP/1.1 handshake failed: {e}"),
            ))
        })?;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let req = Request::get(target_path)
            .version(http::Version::HTTP_11)
            .header(HOST, sni)
            .header("user-agent", "Ferrum/0.29.0")
            .header("x-raddy-probe-bytes", transfer_bytes.to_string())
            .header("connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| {
                CleartextProbeFailure::PreResponse(ProbeError::new(
                    ProbeFailureStage::Xhttp,
                    e.to_string(),
                ))
            })?;

        let rem = remaining_budget(deadline, ProbeFailureStage::Xhttp)
            .map_err(CleartextProbeFailure::PreResponse)?;
        let resp = timeout(rem, tx.send_request(req))
            .await
            .map_err(|_| {
                CleartextProbeFailure::PreResponse(ProbeError::new(
                    ProbeFailureStage::Xhttp,
                    "XHTTP HTTP/1.1 response timed out",
                ))
            })?
            .map_err(|e| {
                CleartextProbeFailure::PreResponse(ProbeError::new(
                    ProbeFailureStage::Xhttp,
                    format!("XHTTP HTTP/1.1 request failed: {e}"),
                ))
            })?;

        read_probe_response(resp, transfer_bytes, deadline)
            .await
            .map_err(CleartextProbeFailure::PostResponse)
    }
}

async fn read_probe_response(
    resp: http::Response<hyper::body::Incoming>,
    transfer_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<(), ProbeError> {
    if !resp.status().is_success() {
        return Err(ProbeError::new(
            ProbeFailureStage::Xhttp,
            format!("unexpected probe HTTP status {}", resp.status()),
        ));
    }

    let mut body = resp.into_body();
    let mut received = 0usize;
    while received < transfer_bytes {
        let rem = remaining_budget(deadline, ProbeFailureStage::Stall)?;
        let frame_opt = timeout(rem, body.frame()).await.map_err(|_| {
            ProbeError::new(
                ProbeFailureStage::Stall,
                format!("probe transfer stalled after {received} of {transfer_bytes} bytes"),
            )
        })?;
        match frame_opt {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    received = received.saturating_add(data.len());
                }
            }
            Some(Err(err)) => {
                return Err(ProbeError::new(
                    ProbeFailureStage::Stall,
                    format!(
                        "probe stream dropped after {received} of {transfer_bytes} bytes: {err}"
                    ),
                ));
            }
            None => {
                if received < transfer_bytes {
                    return Err(ProbeError::new(
                        ProbeFailureStage::Stall,
                        format!(
                            "probe stream closed early at {received} of {transfer_bytes} bytes"
                        ),
                    ));
                }
                break;
            }
        }
    }
    Ok(())
}

async fn connect_tcp_with_deadline(
    upstream: &str,
    deadline: tokio::time::Instant,
) -> Result<TcpStream, ProbeError> {
    let rem = remaining_budget(deadline, ProbeFailureStage::Tcp)?;
    if let Ok(addr) = upstream.parse::<SocketAddr>() {
        return timeout(rem, TcpStream::connect(addr))
            .await
            .map_err(|_| ProbeError::new(ProbeFailureStage::Tcp, "TCP connect timed out"))?
            .map_err(|e| {
                ProbeError::new(ProbeFailureStage::Tcp, format!("TCP connect failed: {e}"))
            });
    }
    timeout(rem, TcpStream::connect(upstream))
        .await
        .map_err(|_| ProbeError::new(ProbeFailureStage::Tcp, "TCP connect timed out"))?
        .map_err(|e| ProbeError::new(ProbeFailureStage::Tcp, format!("TCP connect failed: {e}")))
}

#[inline]
fn remaining_budget(
    deadline: tokio::time::Instant,
    stage: ProbeFailureStage,
) -> Result<Duration, ProbeError> {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        Err(ProbeError::new(stage, "probe deadline exceeded"))
    } else {
        Ok(rem)
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct TempConfigGuard {
    dir: PathBuf,
}

impl Drop for TempConfigGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn generate_random_hex(num_bytes: usize) -> Result<String, ProbeError> {
    let mut raw = vec![0u8; num_bytes];
    SystemRandom::new().fill(&mut raw).map_err(|_| {
        ProbeError::new(
            ProbeFailureStage::Tcp,
            "failed to generate cryptographic random bytes for probe credentials",
        )
    })?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in raw {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn create_private_probe_config(contents: &[u8]) -> Result<(TempConfigGuard, PathBuf), ProbeError> {
    static CONFIG_SEQ: AtomicU32 = AtomicU32::new(0);
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_suffix = generate_random_hex(8)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir_path = std::env::temp_dir().join(format!(
        "raddy-ferrum-probe-{}-{seq}-{nanos}-{rand_suffix}",
        std::process::id()
    ));

    let mut dir_builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder.create(&dir_path).map_err(|e| {
        ProbeError::new(
            ProbeFailureStage::Tcp,
            format!("failed to create private probe temp dir: {e}"),
        )
    })?;
    // Bind TempConfigGuard immediately after dir creation so any write error cleans up.
    let guard = TempConfigGuard {
        dir: dir_path.clone(),
    };

    let cfg_path = dir_path.join("config.json");
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&cfg_path).map_err(|e| {
        ProbeError::new(
            ProbeFailureStage::Tcp,
            format!("failed to create private probe config file: {e}"),
        )
    })?;
    file.write_all(contents).map_err(|e| {
        ProbeError::new(
            ProbeFailureStage::Tcp,
            format!("failed to write ephemeral ferrum config: {e}"),
        )
    })?;
    Ok((guard, cfg_path))
}

fn is_xray_ferrum_cli(bin: &Path) -> bool {
    let Some(name) = bin.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower == "ferrum"
        || lower == "xray"
        || ((lower.starts_with("ferrum-") || lower.starts_with("xray-"))
            && !lower.contains("probe"))
}

fn classify_ferrum_output(output: &str) -> ProbeFailureStage {
    let lower = output.to_ascii_lowercase();
    if lower.contains("connection refused")
        || lower.contains("no route to host")
        || lower.contains("network is unreachable")
        || lower.contains("invalid probe upstream")
    {
        ProbeFailureStage::Tcp
    } else if lower.contains("tls")
        || lower.contains("utls")
        || lower.contains("handshake")
        || lower.contains("certificate")
        || lower.contains("x509")
        || lower.contains("unknownissuer")
        || lower.contains("badcertificate")
        || lower.contains("causedasendentity")
        || lower.contains("pinnedpeercertsha256")
        || lower.contains("peer cert")
        || lower.contains("noapplicationprotocol")
        || lower.contains("no_application_protocol")
        || lower.contains("application protocol")
        || lower.contains("alpn")
    {
        ProbeFailureStage::Tls
    } else if lower.contains("dial tcp")
        || lower.contains("failed to dial")
        || lower.contains("tcp")
        || lower.contains("connect")
    {
        ProbeFailureStage::Tcp
    } else if lower.contains("stall") || lower.contains("timeout") || lower.contains("deadline") {
        ProbeFailureStage::Stall
    } else {
        ProbeFailureStage::Xhttp
    }
}

fn is_alpn_mismatch_output(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("noapplicationprotocol")
        || lower.contains("no_application_protocol")
        || lower.contains("application protocol")
        || lower.contains("alpn")
}

fn summarize_ferrum_output(raw: &str) -> String {
    let relevant: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with("Xray ")
                && !line.starts_with("ferrum ")
                && !line.starts_with("A unified platform for anti-censorship")
                && !line.contains("Reading config:")
                && !line.contains("core: Xray ")
                && !line.contains("socks inbound listening")
                && !line.contains("listening tcp on 127.0.0.1")
                && !line.contains("is deprecated, will be removed soon")
                && !line.contains("TCP Connect request to ")
                && !line.contains(" accepted tcp:")
                && !line.contains("app/dispatcher: default route for ")
                && !line.contains("transport/internet/tcp: dialing TCP to ")
                && !line.contains("proxy/freedom: connection opened to ")
                && !(line.contains("connection ends ")
                    && (!line.contains("error=") || line.contains("error=none")))
        })
        .collect();
    relevant.join(" | ")
}

fn spawn_bounded_pipe_reader<R>(pipe: Option<R>) -> JoinHandle<Vec<u8>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(p) = pipe {
            let _ = p.take(64 * 1024).read_to_end(&mut buf).await;
        }
        buf
    })
}

async fn collect_child_output(
    stdout_task: JoinHandle<Vec<u8>>,
    stderr_task: JoinHandle<Vec<u8>>,
) -> String {
    let stderr_bytes = timeout(Duration::from_millis(200), stderr_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let stdout_bytes = timeout(Duration::from_millis(200), stdout_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    match (stderr.trim().is_empty(), stdout.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stderr.trim().to_owned(),
        (true, false) => stdout.trim().to_owned(),
        (false, false) => format!("{}\n{}", stderr.trim(), stdout.trim()),
    }
}

fn pinned_cert_cache() -> &'static Mutex<HashMap<(String, String), String>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn fetch_peer_leaf_cert_sha256(
    upstream: &str,
    sni: &str,
    deadline: tokio::time::Instant,
) -> Option<String> {
    let server_name = ServerName::try_from(sni.to_owned()).ok()?;
    let tcp = connect_tcp_with_deadline(upstream, deadline).await.ok()?;
    let _ = tcp.set_nodelay(true);
    let captured = Arc::new(Mutex::new(None));
    let provider = ferrum_ordered_crypto_provider();
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinCaptureSkipVerify {
            provider,
            leaf_sha256_hex: captured.clone(),
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let rem = remaining_budget(deadline, ProbeFailureStage::Tls).ok()?;
    let mut tls = timeout(
        rem,
        TlsConnector::from(Arc::new(cfg)).connect(server_name, tcp),
    )
    .await
    .ok()?
    .ok()?;
    let _ = tls.shutdown().await;
    captured.lock().ok().and_then(|mut g| g.take())
}

async fn get_or_fetch_pinned_cert_sha256(
    upstream: &str,
    sni: &str,
    deadline: tokio::time::Instant,
) -> Option<(String, bool)> {
    let key = (upstream.to_owned(), sni.to_owned());
    if let Ok(guard) = pinned_cert_cache().lock()
        && let Some(cached) = guard.get(&key)
    {
        return Some((cached.clone(), true));
    }
    let fetched = fetch_peer_leaf_cert_sha256(upstream, sni, deadline).await?;
    if let Ok(mut guard) = pinned_cert_cache().lock() {
        if guard.len() >= MAX_TRACKED_BRIDGE_PROBES {
            guard.clear();
        }
        guard.insert(key, fetched.clone());
    }
    Some((fetched, false))
}

fn evict_pinned_cert_sha256(upstream: &str, sni: &str) {
    if let Ok(mut guard) = pinned_cert_cache().lock() {
        guard.remove(&(upstream.to_owned(), sni.to_owned()));
    }
}

fn parse_upstream_host_port(upstream: &str) -> Result<(String, u16), ProbeError> {
    if let Ok(addr) = upstream.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    if let Some((host, port_str)) = upstream.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
        && port != 0
    {
        return Ok((host.trim_matches(['[', ']']).to_owned(), port));
    }
    Err(ProbeError::new(
        ProbeFailureStage::Tcp,
        format!("invalid probe upstream {upstream:?}"),
    ))
}

async fn socks5_connect(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    deadline: tokio::time::Instant,
) -> Result<(), ProbeError> {
    let rem = remaining_budget(deadline, ProbeFailureStage::Tcp)?;
    timeout(rem, async {
        // RFC 1928: offer only Username/Password authentication (0x02).
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut method_reply = [0u8; 2];
        stream.read_exact(&mut method_reply).await?;
        if method_reply != [0x05, 0x02] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SOCKS5 username/password auth negotiation rejected",
            ));
        }
        // RFC 1929: Username/Password sub-negotiation.
        let user_bytes = user.as_bytes();
        let pass_bytes = pass.as_bytes();
        if user_bytes.is_empty()
            || user_bytes.len() > 255
            || pass_bytes.is_empty()
            || pass_bytes.len() > 255
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid SOCKS5 credentials length",
            ));
        }
        let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
        auth_req.push(0x01);
        auth_req.push(user_bytes.len() as u8);
        auth_req.extend_from_slice(user_bytes);
        auth_req.push(pass_bytes.len() as u8);
        auth_req.extend_from_slice(pass_bytes);
        stream.write_all(&auth_req).await?;
        let mut auth_reply = [0u8; 2];
        stream.read_exact(&mut auth_reply).await?;
        if auth_reply != [0x01, 0x00] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "SOCKS5 authentication failed",
            ));
        }
        let mut req = Vec::with_capacity(8 + host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let host_bytes = host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "SOCKS5 host too long",
                ));
            }
            req.push(0x03);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
        }
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("SOCKS5 connect failed with code {}", head[1]),
            ));
        }
        match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
                stream.read_exact(&mut rest).await?;
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unsupported SOCKS5 ATYP {other}"),
                ));
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| ProbeError::new(ProbeFailureStage::Tcp, "SOCKS5 connect timed out"))?
    .map_err(|e| {
        ProbeError::new(
            ProbeFailureStage::Tcp,
            format!("SOCKS5 connect failed: {e}"),
        )
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_external_ferrum_probe(
    bin: &Path,
    upstream: &str,
    sni: &str,
    xhttp_path: &str,
    transfer_bytes: usize,
    budget: Duration,
    insecure_skip_verify: bool,
) -> Result<(), ProbeError> {
    let deadline = tokio::time::Instant::now() + budget;
    if is_xray_ferrum_cli(bin) {
        return execute_ferrum_run_config_probe(
            bin,
            upstream,
            sni,
            xhttp_path,
            transfer_bytes,
            insecure_skip_verify,
            deadline,
        )
        .await;
    }

    if upstream.starts_with('-') {
        return Err(ProbeError::new(
            ProbeFailureStage::Tcp,
            format!("invalid probe upstream {upstream:?}"),
        ));
    }

    let mut cmd = TokioCommand::new(bin);
    cmd.arg("--sni")
        .arg(sni)
        .arg("--upstream")
        .arg(upstream)
        .arg("--path")
        .arg(xhttp_path)
        .arg("--bytes")
        .arg(transfer_bytes.to_string())
        .arg("--timeout")
        .arg(budget.as_secs().max(1).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if insecure_skip_verify {
        cmd.arg("--insecure");
    }

    let mut child = cmd.spawn().map_err(|e| {
        ProbeError::new(
            ProbeFailureStage::Tcp,
            format!("failed to launch ferrum binary {}: {e}", bin.display()),
        )
    })?;
    let stdout_task = spawn_bounded_pipe_reader(child.stdout.take());
    let stderr_task = spawn_bounded_pipe_reader(child.stderr.take());

    let rem = remaining_budget(deadline, ProbeFailureStage::Stall)?;
    let status = match timeout(rem, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_millis(200), child.wait()).await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(ProbeError::new(
                ProbeFailureStage::Tcp,
                format!("failed waiting for ferrum probe: {e}"),
            ));
        }
        Err(_) => {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_millis(200), child.wait()).await;
            let _ = collect_child_output(stdout_task, stderr_task).await;
            return Err(ProbeError::new(
                ProbeFailureStage::Stall,
                "external ferrum probe timed out",
            ));
        }
    };

    let combined = collect_child_output(stdout_task, stderr_task).await;
    if status.success() {
        return Ok(());
    }
    let summary = summarize_ferrum_output(&combined);
    let detail = if summary.is_empty() {
        combined.trim()
    } else {
        summary.as_str()
    };
    Err(ProbeError::new(
        classify_ferrum_output(detail),
        format!("external ferrum probe exited with {status}: {detail}"),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn execute_ferrum_run_config_probe(
    bin: &Path,
    upstream: &str,
    sni: &str,
    xhttp_path: &str,
    transfer_bytes: usize,
    insecure_skip_verify: bool,
    deadline: tokio::time::Instant,
) -> Result<(), ProbeError> {
    let (up_host, up_port) = parse_upstream_host_port(upstream)?;

    // Xray 26+ and Ferrum 0.29+ removed `"allowInsecure": true` in favor of
    // `"pinnedPeerCertSha256"` + `"verifyPeerCertByName"`. When `insecure_skip_verify`
    // is enabled, resolve and cache the peer leaf certificate's SHA-256 digest (falling
    // back cleanly if the port is unreachable so `bin` still executes and classifies the
    // failure, and refreshing once on cached-pin mismatch after cert rotation).
    let mut pin_info = if insecure_skip_verify {
        get_or_fetch_pinned_cert_sha256(upstream, sni, deadline).await
    } else {
        None
    };

    for attempt in 0..2 {
        let pinned_sha = pin_info.as_ref().map(|(sha, _)| sha.as_str());
        let used_cached_pin = pin_info.as_ref().is_some_and(|(_, from_cache)| *from_cache);

        match execute_single_ferrum_run_attempt(
            bin,
            &up_host,
            up_port,
            sni,
            xhttp_path,
            transfer_bytes,
            pinned_sha,
            true,
            deadline,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err((err, raw_output)) => {
                // If an HTTP/1.1-only TLS endpoint rejected ALPN `["h2"]` or omitted ALPN and
                // rejected the HTTP/2 client preface without any outbound dial/TLS error, retry
                // once with `["http/1.1"]`.
                let non_routine = summarize_ferrum_output(&raw_output);
                let h1_fallback_candidate = is_alpn_mismatch_output(&non_routine)
                    || (non_routine.is_empty()
                        && (err.message.starts_with("H2 handshake failed")
                            || err.message.starts_with("XHTTP H2 request failed")));
                if h1_fallback_candidate
                    && remaining_budget(deadline, ProbeFailureStage::Tls).is_ok()
                {
                    return execute_single_ferrum_run_attempt(
                        bin,
                        &up_host,
                        up_port,
                        sni,
                        xhttp_path,
                        transfer_bytes,
                        pinned_sha,
                        false,
                        deadline,
                    )
                    .await
                    .map_err(|(e, _)| e);
                }

                // If a cached self-signed certificate pin became stale after rotation, refresh once.
                if attempt == 0
                    && insecure_skip_verify
                    && used_cached_pin
                    && err.stage == ProbeFailureStage::Tls
                    && remaining_budget(deadline, ProbeFailureStage::Tls).is_ok()
                {
                    evict_pinned_cert_sha256(upstream, sni);
                    pin_info = get_or_fetch_pinned_cert_sha256(upstream, sni, deadline).await;
                    continue;
                }

                return Err(err);
            }
        }
    }

    Err(ProbeError::new(
        ProbeFailureStage::Tls,
        "external ferrum probe failed after certificate pin refresh",
    ))
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_ferrum_run_attempt(
    bin: &Path,
    up_host: &str,
    up_port: u16,
    sni: &str,
    xhttp_path: &str,
    transfer_bytes: usize,
    pinned_cert_sha256: Option<&str>,
    use_h2: bool,
    deadline: tokio::time::Instant,
) -> std::result::Result<(), (ProbeError, String)> {
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| {
        (
            ProbeError::new(
                ProbeFailureStage::Tcp,
                format!("failed to reserve local port for ferrum probe: {e}"),
            ),
            String::new(),
        )
    })?;
    let socks_addr = reserve.local_addr().map_err(|e| {
        (
            ProbeError::new(
                ProbeFailureStage::Tcp,
                format!("failed to read reserved local port: {e}"),
            ),
            String::new(),
        )
    })?;
    drop(reserve);

    let socks_user = generate_random_hex(16).map_err(|e| (e, String::new()))?;
    let socks_pass = generate_random_hex(16).map_err(|e| (e, String::new()))?;

    let alpn = if use_h2 {
        serde_json::json!(["h2"])
    } else {
        serde_json::json!(["http/1.1"])
    };
    let mut tls_settings = serde_json::json!({
        "serverName": sni,
        "fingerprint": "chrome",
        "alpn": alpn
    });
    if let Some(pin) = pinned_cert_sha256
        && let Some(obj) = tls_settings.as_object_mut()
    {
        obj.insert(
            "pinnedPeerCertSha256".to_owned(),
            serde_json::Value::String(pin.to_owned()),
        );
        obj.insert(
            "verifyPeerCertByName".to_owned(),
            serde_json::Value::String(String::new()),
        );
    }

    // Use `protocol: "freedom"` with `"network": "raw", "security": "tls"` so `ferrum`/`xray`
    // originates the authentic Chrome uTLS handshake directly on the wire to `up_host:up_port`,
    // while Raddy drives the cleartext HTTP/2 (or HTTP/1.1) XHTTP GET transfer over SOCKS5
    // without double-wrapping TLS or XHTTP. `finalRules: [{"action": "allow"}]` permits
    // probing loopback/RFC1918 targets under Ferrum's default outbound firewall.
    let cfg_json = serde_json::json!({
        "log": { "loglevel": "info" },
        "inbounds": [{
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "port": socks_addr.port(),
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [{
                    "user": socks_user,
                    "pass": socks_pass,
                }],
                "udp": false
            }
        }],
        "outbounds": [{
            "tag": "probe-out",
            "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow" }]
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": tls_settings
            }
        }]
    });
    let (_cfg_guard, cfg_path) = create_private_probe_config(cfg_json.to_string().as_bytes())
        .map_err(|e| (e, String::new()))?;

    let mut cmd = TokioCommand::new(bin);
    cmd.arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| {
        (
            ProbeError::new(
                ProbeFailureStage::Tcp,
                format!("failed to launch ferrum binary {}: {e}", bin.display()),
            ),
            String::new(),
        )
    })?;
    let stdout_task = spawn_bounded_pipe_reader(child.stdout.take());
    let stderr_task = spawn_bounded_pipe_reader(child.stderr.take());

    let mut stream = loop {
        if let Ok(Some(status)) = child.try_wait() {
            let combined = collect_child_output(stdout_task, stderr_task).await;
            let summary = summarize_ferrum_output(&combined);
            let detail = if summary.is_empty() {
                combined.trim()
            } else {
                summary.as_str()
            };
            return Err((
                ProbeError::new(
                    classify_ferrum_output(detail),
                    format!("ferrum run -c exited with {status}: {detail}"),
                ),
                combined,
            ));
        }
        let rem =
            remaining_budget(deadline, ProbeFailureStage::Tcp).map_err(|e| (e, String::new()))?;
        match timeout(
            rem.min(Duration::from_millis(100)),
            TcpStream::connect(socks_addr),
        )
        .await
        {
            Ok(Ok(s)) => break s,
            Ok(Err(_)) | Err(_) => {
                let rem = remaining_budget(deadline, ProbeFailureStage::Tcp)
                    .map_err(|e| (e, String::new()))?;
                tokio::time::sleep(rem.min(Duration::from_millis(15))).await;
            }
        }
    };

    let _ = stream.set_nodelay(true);
    let probe_outcome = match socks5_connect(
        &mut stream,
        up_host,
        up_port,
        &socks_user,
        &socks_pass,
        deadline,
    )
    .await
    {
        Ok(()) => {
            run_xhttp_over_negotiated_stream(
                stream,
                sni,
                xhttp_path,
                transfer_bytes,
                use_h2,
                deadline,
            )
            .await
        }
        Err(e) => Err(CleartextProbeFailure::PreResponse(e)),
    };

    // Give ferrum/xray a brief moment on pre-response failure to flush its outbound dial/TLS error line.
    if matches!(probe_outcome, Err(CleartextProbeFailure::PreResponse(_))) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let _ = child.start_kill();
    let _ = timeout(Duration::from_millis(200), child.wait()).await;
    let combined = collect_child_output(stdout_task, stderr_task).await;

    match probe_outcome {
        Ok(()) => Ok(()),
        Err(CleartextProbeFailure::PostResponse(err)) => Err((err, combined)),
        Err(CleartextProbeFailure::PreResponse(err)) => {
            let summary = summarize_ferrum_output(&combined);
            if !summary.is_empty() {
                let stage = classify_ferrum_output(&summary);
                Err((
                    ProbeError::new(stage, format!("{}: {summary}", err.message)),
                    combined,
                ))
            } else {
                Err((err, combined))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::{Full, StreamBody};
    use hyper::{
        Response, StatusCode,
        body::{Frame, Incoming},
        server::conn::http2 as h2_server,
        service::service_fn,
    };
    use rustls::{
        ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn test_tls_acceptor(sni: &str) -> TlsAcceptor {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec![sni.to_owned()]).unwrap();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut server_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        TlsAcceptor::from(Arc::new(server_cfg))
    }

    async fn spawn_probe_h2_server(
        sni: &str,
        response_bytes: Arc<std::sync::atomic::AtomicUsize>,
        drop_early: Arc<AtomicBool>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let acceptor = test_tls_acceptor(sni);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let response_bytes = response_bytes.clone();
                let drop_early = drop_early.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(tls),
                            service_fn(move |_req: Request<Incoming>| {
                                let total = response_bytes.load(Ordering::Acquire);
                                let should_drop = drop_early.load(Ordering::Acquire);
                                async move {
                                    if !should_drop {
                                        let payload = Bytes::from(vec![b'x'; total]);
                                        let body: http_body_util::combinators::BoxBody<
                                            Bytes,
                                            std::io::Error,
                                        > = Full::new(payload)
                                            .map_err(|never| match never {})
                                            .boxed();
                                        Ok::<_, Infallible>(Response::new(body))
                                    } else {
                                        // Simulate TSPU 20 KB stall/drop after sending initial chunk
                                        let stream = futures_util::stream::unfold(
                                            0u8,
                                            move |step| async move {
                                                match step {
                                                    0 => Some((
                                                        Ok::<_, std::io::Error>(Frame::data(
                                                            Bytes::from(vec![b'x'; total]),
                                                        )),
                                                        1,
                                                    )),
                                                    1 => {
                                                        tokio::time::sleep(Duration::from_millis(
                                                            20,
                                                        ))
                                                        .await;
                                                        Some((
                                                            Err(std::io::Error::new(
                                                                std::io::ErrorKind::ConnectionReset,
                                                                "simulated TSPU RST at 20 KB",
                                                            )),
                                                            2,
                                                        ))
                                                    }
                                                    _ => None,
                                                }
                                            },
                                        );
                                        let body: http_body_util::combinators::BoxBody<
                                            Bytes,
                                            std::io::Error,
                                        > = StreamBody::new(stream).boxed();
                                        Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .body(body)
                                                .unwrap(),
                                        )
                                    }
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn healthy_160kb_probe_passes_and_20kb_stall_triggers_fall_and_rise_recovery() {
        let sni = "bridge.example.test";
        let response_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(163_840));
        let drop_early = Arc::new(AtomicBool::new(false));
        let (addr, server_handle) =
            spawn_probe_h2_server(sni, response_bytes.clone(), drop_early.clone()).await;

        let callback_events = Arc::new(Mutex::new(Vec::new()));
        let cb_clone = callback_events.clone();
        let active_healthy = Arc::new(AtomicBool::new(true));
        let target = BridgeProbeTarget::new("0.0.0.0:443", addr.to_string())
            .with_active_healthy(active_healthy.clone())
            .with_health_callback(Arc::new(move |healthy| {
                cb_clone.lock().unwrap().push(healthy);
            }));

        let cfg = BridgeProbeConfig {
            enabled: true,
            interval_secs: 60,
            timeout_secs: 5,
            sni: sni.to_owned(),
            xhttp_path: "/xhttp/probe".to_owned(),
            transfer_bytes: 163_840,
            tls_fingerprint: FerrumTlsFingerprint::RustlsFerrumAligned,
            ferrum_binary: None,
            fall: 2,
            rise: 1,
            insecure_skip_verify: true,
        };
        let runner = Arc::new(BridgeProbeRunner::new(cfg, vec![target]).unwrap());

        // 1) Healthy 160 KB transfer succeeds and stays healthy.
        runner.probe_target(0).await.unwrap();
        assert!(active_healthy.load(Ordering::Acquire));

        // 2) Inject 20 KB stall/drop -> 1st failure keeps entry healthy (fall = 2).
        response_bytes.store(20 * 1024, Ordering::Release);
        drop_early.store(true, Ordering::Release);

        let err1 = runner.probe_target(0).await.unwrap_err();
        assert_eq!(err1.stage, ProbeFailureStage::Stall);
        assert!(
            active_healthy.load(Ordering::Acquire),
            "must remain healthy after 1 failure when fall=2"
        );

        // 3) 2nd consecutive 20 KB stall/drop triggers fall=2 -> drained (active_healthy = false).
        let err2 = runner.probe_target(0).await.unwrap_err();
        assert_eq!(err2.stage, ProbeFailureStage::Stall);
        assert!(
            !active_healthy.load(Ordering::Acquire),
            "must drain entry after 2 consecutive failures"
        );

        // 4) Restore full 160 KB transfer -> rise=1 re-enables entry.
        response_bytes.store(163_840, Ordering::Release);
        drop_early.store(false, Ordering::Release);
        runner.probe_target(0).await.unwrap();
        assert!(
            active_healthy.load(Ordering::Acquire),
            "must re-enable entry after rise=1 healthy probe"
        );

        // Verify Prometheus metrics output.
        let mut prom = String::new();
        runner.metrics().render_prometheus(&mut prom);
        assert!(
            prom.contains(&format!(
                "raddy_bridge_probe_up{{listener=\"0.0.0.0:443\",upstream=\"{addr}\",sni=\"{sni}\"}} 1"
            )),
            "{prom}"
        );
        assert!(
            prom.contains(&format!(
                "raddy_bridge_probe_failures_total{{listener=\"0.0.0.0:443\",upstream=\"{addr}\",sni=\"{sni}\",stage=\"stall\"}} 2"
            )),
            "{prom}"
        );
        assert!(
            prom.contains(&format!(
                "raddy_bridge_probe_duration_seconds{{listener=\"0.0.0.0:443\",upstream=\"{addr}\",sni=\"{sni}\"}}"
            )),
            "{prom}"
        );
        assert!(callback_events.lock().unwrap().contains(&false));
        assert!(callback_events.lock().unwrap().contains(&true));

        server_handle.abort();
    }

    #[tokio::test]
    async fn tcp_failure_classifies_tcp_stage_and_drains() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let target = BridgeProbeTarget::new("0.0.0.0:443", closed_addr.to_string());
        let flag = target.active_healthy.clone();
        let cfg = BridgeProbeConfig {
            enabled: true,
            interval_secs: 60,
            timeout_secs: 3,
            sni: "dead.example.test".to_owned(),
            fall: 1,
            rise: 1,
            insecure_skip_verify: true,
            ..BridgeProbeConfig::default()
        };
        let runner = BridgeProbeRunner::new(cfg, vec![target]).unwrap();
        let err = runner.probe_target(0).await.unwrap_err();
        assert_eq!(err.stage, ProbeFailureStage::Tcp);
        assert!(!flag.load(Ordering::Acquire));

        let mut prom = String::new();
        runner.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("stage=\"tcp\"} 1"), "{prom}");
        assert!(
            prom.contains("raddy_bridge_probe_up{listener=\"0.0.0.0:443\""),
            "{prom}"
        );
        assert!(prom.contains("} 0\n"), "{prom}");
    }

    #[test]
    fn prune_inactive_removes_stale_rows_after_reload() {
        let metrics = BridgeProbeMetrics::new();
        metrics.record_probe(
            "0.0.0.0:443",
            "198.51.100.1:443",
            "a.example.test",
            false,
            Duration::from_millis(25),
            Some(ProbeFailureStage::Stall),
        );
        metrics.record_probe(
            "0.0.0.0:443",
            "198.51.100.2:443",
            "b.example.test",
            true,
            Duration::from_millis(12),
            None,
        );

        let mut active = HashSet::new();
        active.insert((
            "0.0.0.0:443".to_owned(),
            "198.51.100.2:443".to_owned(),
            "b.example.test".to_owned(),
        ));
        metrics.prune_inactive(&active);

        let mut prom = String::new();
        metrics.render_prometheus(&mut prom);
        assert!(!prom.contains("198.51.100.1:443"), "{prom}");
        assert!(!prom.contains("a.example.test"), "{prom}");
        assert!(prom.contains("198.51.100.2:443"), "{prom}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_ferrum_probe_kills_subprocess_on_timeout_and_supports_run_config() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "raddy-ferrum-ext-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1) Hanging custom probe wrapper must be killed on timeout without leaking child.
        let pid_file = dir.join("hang.pid");
        let hang_script = dir.join("mock-probe.sh");
        std::fs::write(
            &hang_script,
            format!(
                "#!/bin/sh\necho $$ > {}\nexec sleep 30\n",
                pid_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&hang_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&hang_script, perms).unwrap();

        let err = execute_external_ferrum_probe(
            &hang_script,
            "127.0.0.1:443",
            "bridge.example.test",
            "/xhttp/probe",
            163_840,
            Duration::from_millis(250),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(err.stage, ProbeFailureStage::Stall);
        if let Ok(pid_txt) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = pid_txt.trim().parse::<libc::pid_t>()
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            assert!(!alive, "timed-out probe child pid {pid} leaked");
        }

        // 2) `ferrum-*` binary name invokes `run -c <ephemeral-config.json>` with raw+tls freedom
        //    outbound (Chrome uTLS, no double-wrap, and no removed `allowInsecure` key).
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let args_log = dir.join("ferrum-args.log");
        let ferrum_mock = dir.join("ferrum-0-mock");
        std::fs::write(
            &ferrum_mock,
            format!(
                "#!/bin/sh\necho \"$1 $2\" > {}\ncat \"$3\" > {}.json\necho 'tls handshake mock fail' >&2\nexit 1\n",
                args_log.display(),
                args_log.display()
            ),
        )
        .unwrap();
        let mut fperms = std::fs::metadata(&ferrum_mock).unwrap().permissions();
        fperms.set_mode(0o755);
        std::fs::set_permissions(&ferrum_mock, fperms).unwrap();

        let ferrum_err = execute_external_ferrum_probe(
            &ferrum_mock,
            &format!("127.0.0.1:{closed_port}"),
            "sni.example.test",
            "/xhttp/custom",
            163_840,
            Duration::from_secs(2),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(ferrum_err.stage, ProbeFailureStage::Tls);
        let logged_args = std::fs::read_to_string(&args_log).unwrap();
        assert_eq!(logged_args.trim(), "run -c");
        let logged_json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{}.json", args_log.display())).unwrap(),
        )
        .unwrap();
        assert_eq!(logged_json["inbounds"][0]["settings"]["auth"], "password");
        let acct = &logged_json["inbounds"][0]["settings"]["accounts"][0];
        assert_eq!(acct["user"].as_str().unwrap().len(), 32);
        assert_eq!(acct["pass"].as_str().unwrap().len(), 32);
        assert_eq!(logged_json["outbounds"][0]["protocol"], "freedom");
        assert_eq!(
            logged_json["outbounds"][0]["streamSettings"]["network"],
            "raw"
        );
        assert_eq!(
            logged_json["outbounds"][0]["streamSettings"]["security"],
            "tls"
        );
        assert_eq!(
            logged_json["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
            "sni.example.test"
        );
        assert_eq!(
            logged_json["outbounds"][0]["streamSettings"]["tlsSettings"]["fingerprint"],
            "chrome"
        );
        assert!(
            logged_json["outbounds"][0]["streamSettings"]["tlsSettings"]
                .get("allowInsecure")
                .is_none(),
            "removed allowInsecure field must never be emitted"
        );

        // 3) Startup errors printed ONLY to stdout (as Ferrum 0.29+ and Xray 26+ do on exit 23)
        //    must be captured and classified rather than discarded via Stdio::null().
        let stdout_mock = dir.join("xray-stdout-mock");
        std::fs::write(
            &stdout_mock,
            "#!/bin/sh\necho 'Xray 26.11.9 (Xray, Penetrates Everything.)'\necho 'Failed to start: main: failed to load config > Failed to build TLS config.'\nexit 23\n",
        )
        .unwrap();
        let mut sperms = std::fs::metadata(&stdout_mock).unwrap().permissions();
        sperms.set_mode(0o755);
        std::fs::set_permissions(&stdout_mock, sperms).unwrap();

        let stdout_err = execute_external_ferrum_probe(
            &stdout_mock,
            &format!("127.0.0.1:{closed_port}"),
            "sni.example.test",
            "/xhttp/custom",
            163_840,
            Duration::from_secs(2),
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(stdout_err.stage, ProbeFailureStage::Tls);
        assert!(
            stdout_err.message.contains("Failed to build TLS config"),
            "stdout error was lost: {}",
            stdout_err.message
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_ferrum_live_binaries_pass_160kb_and_detect_stall_tls_tcp_alpn_and_rotation() {
        use hyper::server::conn::http1 as h1_server;
        use std::sync::RwLock;

        let mut candidates = Vec::new();
        for fixed in ["/usr/local/bin/ferrum", "/usr/local/bin/xray"] {
            let p = PathBuf::from(fixed);
            if p.is_file() {
                candidates.push(p);
            }
        }
        if let Some(path_os) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_os) {
                for name in ["ferrum", "xray"] {
                    let p = dir.join(name);
                    if p.is_file() {
                        candidates.push(p);
                    }
                }
            }
        }
        let mut seen = HashSet::new();
        let binaries: Vec<PathBuf> = candidates
            .into_iter()
            .filter(|p| {
                let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                seen.insert(canon)
            })
            .collect();
        if binaries.is_empty() {
            return;
        }

        let sni = "bridge.example.test";
        let acceptor_slot = Arc::new(RwLock::new(test_tls_acceptor(sni)));
        let response_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(163_840));
        let drop_early = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let slot_clone = acceptor_slot.clone();
        let bytes_clone = response_bytes.clone();
        let drop_clone = drop_early.clone();
        let h2_handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = slot_clone.read().unwrap().clone();
                let response_bytes = bytes_clone.clone();
                let drop_early = drop_clone.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(tls),
                            service_fn(move |_req: Request<Incoming>| {
                                let total = response_bytes.load(Ordering::Acquire);
                                let should_drop = drop_early.load(Ordering::Acquire);
                                async move {
                                    if !should_drop {
                                        let payload = Bytes::from(vec![b'x'; total]);
                                        let body: http_body_util::combinators::BoxBody<
                                            Bytes,
                                            std::io::Error,
                                        > = Full::new(payload)
                                            .map_err(|never| match never {})
                                            .boxed();
                                        Ok::<_, Infallible>(Response::new(body))
                                    } else {
                                        let stream = futures_util::stream::unfold(
                                            0u8,
                                            move |step| async move {
                                                match step {
                                                    0 => Some((
                                                        Ok::<_, std::io::Error>(Frame::data(
                                                            Bytes::from(vec![b'x'; total]),
                                                        )),
                                                        1,
                                                    )),
                                                    1 => {
                                                        tokio::time::sleep(Duration::from_millis(
                                                            20,
                                                        ))
                                                        .await;
                                                        Some((
                                                            Err(std::io::Error::new(
                                                                std::io::ErrorKind::ConnectionReset,
                                                                "simulated TSPU RST at 20 KB",
                                                            )),
                                                            2,
                                                        ))
                                                    }
                                                    _ => None,
                                                }
                                            },
                                        );
                                        let body: http_body_util::combinators::BoxBody<
                                            Bytes,
                                            std::io::Error,
                                        > = StreamBody::new(stream).boxed();
                                        Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .body(body)
                                                .unwrap(),
                                        )
                                    }
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        // HTTP/1.1-only TLS server (`alpn = ["http/1.1"]`) to verify automatic H2 -> H1 fallback.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let h1_cert = rcgen::generate_simple_self_signed(vec![sni.to_owned()]).unwrap();
        let mut h1_tls_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(h1_cert.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    h1_cert.signing_key.serialize_der(),
                )),
            )
            .unwrap();
        h1_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let h1_acceptor = TlsAcceptor::from(Arc::new(h1_tls_cfg));
        let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h1_handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = h1_listener.accept().await else {
                    break;
                };
                let acceptor = h1_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let _ = h1_server::Builder::new()
                        .serve_connection(
                            TokioIo::new(tls),
                            service_fn(|_req: Request<Incoming>| async move {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(vec![
                                    b'h';
                                    163_840
                                ]))))
                            }),
                        )
                        .await;
                });
            }
        });

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        for bin in &binaries {
            evict_pinned_cert_sha256(&addr.to_string(), sni);
            evict_pinned_cert_sha256(&h1_addr.to_string(), sni);
            response_bytes.store(163_840, Ordering::Release);
            drop_early.store(false, Ordering::Release);

            let active_healthy = Arc::new(AtomicBool::new(true));
            let target = BridgeProbeTarget::new("0.0.0.0:443", addr.to_string())
                .with_active_healthy(active_healthy.clone());
            let cfg = BridgeProbeConfig {
                enabled: true,
                interval_secs: 60,
                timeout_secs: 8,
                sni: sni.to_owned(),
                xhttp_path: "/xhttp/probe".to_owned(),
                transfer_bytes: 163_840,
                tls_fingerprint: FerrumTlsFingerprint::ExternalFerrum,
                ferrum_binary: Some(bin.clone()),
                fall: 2,
                rise: 1,
                insecure_skip_verify: true,
            };
            let runner = BridgeProbeRunner::new(cfg.clone(), vec![target]).unwrap();

            // 1) Healthy 160 KiB H2 transfer passes with real ferrum/xray binary.
            runner
                .probe_target(0)
                .await
                .unwrap_or_else(|e| panic!("{} healthy H2 probe failed: {e}", bin.display()));
            assert!(active_healthy.load(Ordering::Acquire));

            // 2) Simulated 20 KiB TSPU stall/RST classifies as Stall and drains after fall=2.
            response_bytes.store(20 * 1024, Ordering::Release);
            drop_early.store(true, Ordering::Release);
            let stall1 = runner.probe_target(0).await.unwrap_err();
            assert_eq!(stall1.stage, ProbeFailureStage::Stall, "{}", bin.display());
            assert!(active_healthy.load(Ordering::Acquire));
            let stall2 = runner.probe_target(0).await.unwrap_err();
            assert_eq!(stall2.stage, ProbeFailureStage::Stall, "{}", bin.display());
            assert!(!active_healthy.load(Ordering::Acquire));

            // Restore 160 KiB -> rise=1 recovers healthy state.
            response_bytes.store(163_840, Ordering::Release);
            drop_early.store(false, Ordering::Release);
            runner.probe_target(0).await.unwrap();
            assert!(active_healthy.load(Ordering::Acquire));

            // 3) Rotate self-signed server certificate while old pin is cached -> refresh succeeds.
            *acceptor_slot.write().unwrap() = test_tls_acceptor(sni);
            runner.probe_target(0).await.unwrap_or_else(|e| {
                panic!(
                    "{} failed after self-signed cert rotation: {e}",
                    bin.display()
                )
            });

            // 4) Untrusted self-signed cert with insecure_skip_verify=false fails at Tls stage.
            let strict_runner = BridgeProbeRunner::new(
                BridgeProbeConfig {
                    insecure_skip_verify: false,
                    fall: 1,
                    ..cfg.clone()
                },
                vec![BridgeProbeTarget::new("0.0.0.0:443", addr.to_string())],
            )
            .unwrap();
            let tls_err = strict_runner.probe_target(0).await.unwrap_err();
            assert_eq!(
                tls_err.stage,
                ProbeFailureStage::Tls,
                "{}: {}",
                bin.display(),
                tls_err
            );

            // 5) Closed TCP port fails at Tcp stage.
            let dead_runner = BridgeProbeRunner::new(
                BridgeProbeConfig {
                    fall: 1,
                    ..cfg.clone()
                },
                vec![BridgeProbeTarget::new("0.0.0.0:443", dead_addr.to_string())],
            )
            .unwrap();
            let tcp_err = dead_runner.probe_target(0).await.unwrap_err();
            assert_eq!(
                tcp_err.stage,
                ProbeFailureStage::Tcp,
                "{}: {}",
                bin.display(),
                tcp_err
            );

            // 6) HTTP/1.1-only TLS server succeeds via ALPN fallback.
            let h1_runner = BridgeProbeRunner::new(
                cfg,
                vec![BridgeProbeTarget::new("0.0.0.0:443", h1_addr.to_string())],
            )
            .unwrap();
            h1_runner.probe_target(0).await.unwrap_or_else(|e| {
                panic!("{} HTTP/1.1 fallback probe failed: {e}", bin.display())
            });
        }

        h2_handle.abort();
        h1_handle.abort();
    }

    #[cfg(unix)]
    #[test]
    fn private_probe_config_uses_0700_dir_0600_file_and_cleans_up_on_drop() {
        use std::os::unix::fs::PermissionsExt;

        let (guard, cfg_path) = create_private_probe_config(br#"{"ok":true}"#).unwrap();
        let dir_path = cfg_path.parent().unwrap().to_path_buf();
        let dir_mode = std::fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        drop(guard);
        assert!(!dir_path.exists());

        // Relative ferrum_binary must be rejected by validate().
        let rel_cfg = BridgeProbeConfig {
            enabled: true,
            sni: "bridge.example.test".to_owned(),
            tls_fingerprint: FerrumTlsFingerprint::ExternalFerrum,
            ferrum_binary: Some(PathBuf::from("ferrum")),
            ..Default::default()
        };
        assert!(rel_cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_malformed_sni_xhttp_path_and_unix_upstreams() {
        let valid_dns = BridgeProbeConfig {
            enabled: true,
            sni: "bridge.example.test".to_owned(),
            xhttp_path: "/xhttp/probe?stream=1".to_owned(),
            ..Default::default()
        };
        assert!(valid_dns.validate().is_ok());

        let valid_ipv4 = BridgeProbeConfig {
            enabled: true,
            sni: "198.51.100.10".to_owned(),
            xhttp_path: "/xhttp/probe".to_owned(),
            ..Default::default()
        };
        assert!(valid_ipv4.validate().is_ok());

        for bad_sni in [
            "",
            "   ",
            " bridge.example.test",
            "bridge.example.test ",
            "bad host.example.test",
            "bridge.example.test\r\n",
            "bridge.example.test:443",
            "2001:db8::1",
            "[2001:db8::1]",
            ".example.test",
            "a..example.test",
        ] {
            let cfg = BridgeProbeConfig {
                enabled: true,
                sni: bad_sni.to_owned(),
                ..Default::default()
            };
            assert!(
                cfg.validate().is_err(),
                "expected invalid bridge_probe.sni {bad_sni:?} to be rejected"
            );
        }

        for bad_path in [
            "",
            "xhttp/probe",
            "/xhttp/bad path",
            "/xhttp/probe\n",
            "/xhttp/probe\x00",
            "/xhttp/probe#frag",
            "/xhttp/[bad]",
        ] {
            let cfg = BridgeProbeConfig {
                enabled: true,
                sni: "bridge.example.test".to_owned(),
                xhttp_path: bad_path.to_owned(),
                ..Default::default()
            };
            assert!(
                cfg.validate().is_err(),
                "expected invalid bridge_probe.xhttp_path {bad_path:?} to be rejected"
            );
        }

        let unix_err = BridgeProbeRunner::new(
            valid_dns,
            vec![BridgeProbeTarget::new(
                "0.0.0.0:443",
                "unix:///tmp/back.sock",
            )],
        )
        .err()
        .expect("Unix socket target must be rejected");
        assert!(
            unix_err
                .to_string()
                .contains("bridge_probe cannot be used with Unix domain socket upstreams"),
            "{unix_err:#}"
        );
    }
}
