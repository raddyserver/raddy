#[cfg(unix)]
use std::path::PathBuf;
use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use hickory_resolver::{Resolver, TokioResolver};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, Sleep, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    config::{StreamConfig, StreamHealthCheckType, StreamLbPolicy, StreamMode, TcpKeepaliveConfig},
    ip_set::IpSet,
    proxy_protocol::{self, Addresses, Version},
};

const INITIAL_PREFIX_CAP: usize = 2048;
const MAX_HANDSHAKE_RECORDS: usize = 64;
const SCRATCH_BUF_SIZE: usize = 16 * 1024;
#[cfg(any(target_os = "linux", test))]
const SPLICE_PROMOTE_READS: u8 = 2;
const MAX_ITERS_PER_POLL: usize = 8;
const DNS_CACHE_DEFAULT_TTL: Duration = Duration::from_secs(30);
const DNS_CACHE_MIN_TTL: Duration = Duration::from_secs(1);
const DNS_CACHE_MAX_TTL: Duration = Duration::from_secs(300);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;

pub(crate) struct BufferedStream {
    prefix: Bytes,
    inner: TcpStream,
}

impl BufferedStream {
    pub(crate) fn new(prefix: Bytes, inner: TcpStream) -> Self {
        Self { prefix, inner }
    }
}

impl AsyncRead for BufferedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for BufferedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

struct CachedIps {
    ips: Arc<[IpAddr]>,
    expires_at: std::time::Instant,
    inserted_at: std::time::Instant,
}

#[derive(Default)]
pub(crate) struct DnsCache {
    resolver: OnceLock<Option<TokioResolver>>,
    entries: RwLock<HashMap<String, CachedIps>>,
}

impl DnsCache {
    fn get_cached(&self, host: &str) -> Option<(Arc<[IpAddr]>, std::time::Instant)> {
        let now = std::time::Instant::now();
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let entry = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            guard.get(&host.to_ascii_lowercase())?
        } else {
            guard.get(host)?
        };
        (entry.expires_at > now).then(|| (entry.ips.clone(), entry.inserted_at))
    }

    fn insert(&self, host: &str, ips: Arc<[IpAddr]>, ttl: Duration) {
        let key = host.to_ascii_lowercase();
        let now = std::time::Instant::now();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= DNS_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
            guard.retain(|_, entry| entry.expires_at > now);
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            key,
            CachedIps {
                ips,
                expires_at: now + ttl,
                inserted_at: now,
            },
        );
    }

    fn invalidate(&self, host: &str, expected_ips: Option<&Arc<[IpAddr]>>) {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let key: std::borrow::Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(host.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(host)
        };
        let should_remove = match expected_ips {
            Some(expected) => guard
                .get(key.as_ref())
                .is_some_and(|entry| Arc::ptr_eq(&entry.ips, expected)),
            None => true,
        };
        if should_remove {
            guard.remove(key.as_ref());
        }
    }

    async fn resolve_fresh(&self, host: &str, port: u16) -> io::Result<Arc<[IpAddr]>> {
        let dns = self.resolver.get_or_init(|| {
            Resolver::builder_tokio().ok().and_then(|mut builder| {
                // Disable Hickory's internal LRU cache so DnsCache::invalidate always fetches fresh
                // DNS, while preserving /etc/resolv.conf options (ndots, timeout, attempts, rotate).
                builder.options_mut().cache_size = 0;
                builder.build().ok()
            })
        });
        if let Some(dns) = dns
            && let Ok(lookup) = dns.lookup_ip(host).await
        {
            let ips: Arc<[IpAddr]> = lookup.iter().collect();
            if !ips.is_empty() {
                let now = std::time::Instant::now();
                let ttl = lookup
                    .valid_until()
                    .saturating_duration_since(now)
                    .clamp(DNS_CACHE_MIN_TTL, DNS_CACHE_MAX_TTL);
                self.insert(host, ips.clone(), ttl);
                return Ok(ips);
            }
        }
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, port))
            .await?
            .map(|addr| addr.ip())
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS lookup returned no addresses for {host}"),
            ));
        }
        let ips: Arc<[IpAddr]> = addrs.into();
        self.insert(host, ips.clone(), DNS_CACHE_DEFAULT_TTL);
        Ok(ips)
    }

    async fn connect(&self, host: &str, port: u16, budget: Duration) -> io::Result<TcpStream> {
        let deadline = Instant::now() + budget;
        if let Some((ips, inserted_at)) = self.get_cached(host) {
            let can_refresh = inserted_at.elapsed() >= DNS_CACHE_MIN_TTL;
            let attempt_budget = if can_refresh {
                (budget / 2).max(Duration::from_millis(250).min(budget))
            } else {
                budget
            };
            match connect_any_ip(&ips, port, attempt_budget).await {
                Ok(stream) => return Ok(stream),
                Err(err) if !can_refresh => return Err(err),
                Err(_) => {
                    // Cached IP failed (refused or timed out) after >= 1s; invalidate only if
                    // another concurrent task has not already refreshed the entry.
                    self.invalidate(host, Some(&ips));
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out connecting to {host}:{port}"),
            ));
        }
        let ips = timeout(remaining, Box::pin(self.resolve_fresh(host, port)))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("DNS lookup timed out for {host}"),
                )
            })??;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out connecting to {host}:{port}"),
            ));
        }
        connect_any_ip(&ips, port, remaining).await
    }

    pub(crate) fn try_get_udp_addr(
        &self,
        host: &str,
        port: u16,
        rr_hint: usize,
    ) -> Option<SocketAddr> {
        let (ips, _) = self.get_cached(host)?;
        if ips.is_empty() {
            return None;
        }
        Some(SocketAddr::new(ips[rr_hint % ips.len()], port))
    }

    pub(crate) async fn resolve_udp_addr_with_hint(
        &self,
        host: &str,
        port: u16,
        budget: Duration,
        rr_hint: usize,
    ) -> io::Result<SocketAddr> {
        if let Some(addr) = self.try_get_udp_addr(host, port, rr_hint) {
            return Ok(addr);
        }
        let ips = timeout(budget, Box::pin(self.resolve_fresh(host, port)))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("DNS lookup timed out for {host}"),
                )
            })??;
        if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS lookup returned no addresses for {host}"),
            ));
        }
        Ok(SocketAddr::new(ips[rr_hint % ips.len()], port))
    }

    pub(crate) fn invalidate_host(&self, host: &str) {
        self.invalidate(host, None);
    }
}

async fn connect_any_ip(ips: &[IpAddr], port: u16, budget: Duration) -> io::Result<TcpStream> {
    let count = ips.len();
    if count == 0 {
        return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
    }
    if count == 1 {
        return timeout(budget, TcpStream::connect(SocketAddr::new(ips[0], port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?;
    }
    let deadline = Instant::now() + budget;
    let mut last_err = None;
    for (idx, &ip) in ips.iter().enumerate() {
        let remaining = if idx == 0 {
            budget
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        if remaining.is_zero() {
            return Err(last_err
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "connect timed out")));
        }
        let per_ip = remaining / (count - idx) as u32;
        match timeout(per_ip, TcpStream::connect(SocketAddr::new(ip, port))).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => last_err = Some(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)))
}

pub struct StreamProxy {
    listener: StreamConfig,
    routes: Arc<[StreamRoute]>,
    needs_addresses: bool,
    dns_cache: DnsCache,
    tcp_keepalive: TcpKeepaliveConfig,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    route_tls_acceptors: Vec<Option<tokio_rustls::TlsAcceptor>>,
    handshake_log: Option<Arc<crate::tls_log::HandshakeLog>>,
    shaping_policy: Option<Arc<crate::shaping::ShapingPolicy>>,
    #[cfg(test)]
    probe_detector: Option<Arc<crate::probe_detector::ProbeDetector>>,
    created_at: std::time::Instant,
}

enum RelayStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl RelayStream {
    fn configure_socket(&self, keepalive: TcpKeepaliveConfig) {
        if let Self::Tcp(stream) = self {
            configure_tcp_socket_with(stream, keepalive);
        }
    }
}

impl AsyncRead for RelayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(stream) => stream.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) enum UpstreamTarget {
    Addr(SocketAddr),
    Host(String, u16),
    #[cfg(unix)]
    Unix(PathBuf),
    Raw(String),
}

impl UpstreamTarget {
    pub(crate) fn parse(raw: &str) -> Self {
        #[cfg(unix)]
        if let Some(path) = crate::config::parse_unix_socket_path(raw) {
            return Self::Unix(PathBuf::from(path));
        }
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            return Self::Addr(addr);
        }
        if let Some((host, port)) = raw.rsplit_once(':')
            && let Ok(port) = port.parse::<u16>()
            && !host.is_empty()
        {
            let host = host.trim_matches(['[', ']']);
            return Self::Host(host.to_ascii_lowercase(), port);
        }
        Self::Raw(raw.to_owned())
    }

    async fn connect(&self, dns_cache: &DnsCache, budget: Duration) -> io::Result<RelayStream> {
        match self {
            Self::Addr(addr) => timeout(budget, TcpStream::connect(*addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
                .map(RelayStream::Tcp),
            Self::Host(host, port) => Box::pin(dns_cache.connect(host, *port, budget))
                .await
                .map(RelayStream::Tcp),
            #[cfg(unix)]
            Self::Unix(path) => timeout(budget, UnixStream::connect(path))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
                .map(RelayStream::Unix),
            Self::Raw(raw) => timeout(budget, TcpStream::connect(raw.as_str()))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
                .map(RelayStream::Tcp),
        }
    }

    pub(crate) fn try_resolve_udp_addr_cached(
        &self,
        dns_cache: &DnsCache,
        rr_hint: usize,
    ) -> Option<io::Result<SocketAddr>> {
        match self {
            Self::Addr(addr) => Some(Ok(*addr)),
            Self::Host(host, port) => dns_cache.try_get_udp_addr(host, *port, rr_hint).map(Ok),
            #[cfg(unix)]
            Self::Unix(path) => Some(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "Unix socket upstream {} is not supported for UDP",
                    path.display()
                ),
            ))),
            Self::Raw(_) => None,
        }
    }

    pub(crate) async fn resolve_udp_addr_with_hint(
        &self,
        dns_cache: &DnsCache,
        budget: Duration,
        rr_hint: usize,
    ) -> io::Result<SocketAddr> {
        match self {
            Self::Addr(addr) => Ok(*addr),
            Self::Host(host, port) => {
                dns_cache
                    .resolve_udp_addr_with_hint(host, *port, budget, rr_hint)
                    .await
            }
            #[cfg(unix)]
            Self::Unix(path) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "Unix socket upstream {} is not supported for UDP",
                    path.display()
                ),
            )),
            Self::Raw(raw) => timeout(budget, tokio::net::lookup_host(raw.as_str()))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??
                .next()
                .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)),
        }
    }

    pub(crate) fn invalidate_dns(&self, dns_cache: &DnsCache) {
        if let Self::Host(host, _) = self {
            dns_cache.invalidate_host(host);
        }
    }
}

impl fmt::Display for UpstreamTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addr(addr) => write!(f, "{addr}"),
            Self::Host(host, port) => write!(f, "{host}:{port}"),
            #[cfg(unix)]
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
            Self::Raw(raw) => f.write_str(raw),
        }
    }
}

pub(crate) fn hash_ip(ip: IpAddr) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            for &b in &v4.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for &b in &v6.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    h
}

#[derive(Debug)]
struct ProbeSkipVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for ProbeSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn probe_tls_connector() -> Option<tokio_rustls::TlsConnector> {
    static CONN: OnceLock<Option<tokio_rustls::TlsConnector>> = OnceLock::new();
    CONN.get_or_init(|| {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ProbeSkipVerify(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
    })
    .clone()
}

fn derive_passthrough_probe_sni(
    route_sni: Option<&str>,
    target: &UpstreamTarget,
) -> Option<String> {
    let sni = route_sni?.trim().trim_end_matches('.');
    if sni.is_empty() || sni == "*" {
        return None;
    }
    if !sni.contains('*') {
        return Some(sni.to_owned());
    }
    let base = sni
        .strip_prefix("*.")
        .filter(|base| !base.is_empty() && !base.contains('*'))?;
    if let UpstreamTarget::Host(host, _) = target {
        let host_trimmed = host.trim().trim_end_matches('.');
        if host_trimmed.parse::<IpAddr>().is_err()
            && sni_matches(sni, host_trimmed)
            && rustls::pki_types::ServerName::try_from(host_trimmed).is_ok()
        {
            return Some(host_trimmed.to_owned());
        }
    }
    let candidate = format!("healthcheck.{base}");
    if rustls::pki_types::ServerName::try_from(candidate.as_str()).is_ok() {
        return Some(candidate);
    }
    let short = format!("a.{base}");
    rustls::pki_types::ServerName::try_from(short.as_str())
        .is_ok()
        .then_some(short)
}

fn resolve_probe_sni<'a>(sni_hint: Option<&'a str>, target: &'a UpstreamTarget) -> &'a str {
    if let Some(s) = sni_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return s;
    }
    match target {
        UpstreamTarget::Host(h, _)
            if h.parse::<IpAddr>().is_err()
                && rustls::pki_types::ServerName::try_from(h.as_str()).is_ok() =>
        {
            h.as_str()
        }
        _ => "localhost",
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_stream_upstream(
    target: &UpstreamTarget,
    dns_cache: &DnsCache,
    budget: Duration,
    proxy_protocol: Option<Version>,
    check_type: StreamHealthCheckType,
    force_tls: bool,
    sni_hint: Option<&str>,
    http_path: &str,
    expected_statuses: &[u16],
) -> bool {
    let deadline = Instant::now() + budget;
    let Ok(mut stream) = target.connect(dns_cache, budget).await else {
        return false;
    };
    if let Some(ver) = proxy_protocol {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return false;
        }
        let Ok(Ok(())) = timeout(rem, proxy_protocol::write(&mut stream, ver, None)).await else {
            return false;
        };
    }
    match check_type {
        StreamHealthCheckType::Tcp => true,
        StreamHealthCheckType::Tls => {
            let Some(connector) = probe_tls_connector() else {
                return false;
            };
            let sni_str = resolve_probe_sni(sni_hint, target);
            let Ok(server_name) = rustls::pki_types::ServerName::try_from(sni_str.to_owned())
            else {
                return false;
            };
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            timeout(rem, connector.connect(server_name, stream))
                .await
                .is_ok_and(|r| r.is_ok())
        }
        StreamHealthCheckType::Xhttp => {
            let use_tls = force_tls
                || sni_hint.is_some()
                || matches!(
                    target,
                    UpstreamTarget::Addr(a) if a.port() == 443
                )
                || matches!(target, UpstreamTarget::Host(_, 443));
            let host_hdr = resolve_probe_sni(sni_hint, target);
            let req = format!(
                "GET {http_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: raddy-healthcheck\r\nConnection: close\r\n\r\n"
            );
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            if use_tls {
                let Some(connector) = probe_tls_connector() else {
                    return false;
                };
                let Ok(server_name) = rustls::pki_types::ServerName::try_from(host_hdr.to_owned())
                else {
                    return false;
                };
                let Ok(Ok(mut tls)) = timeout(rem, connector.connect(server_name, stream)).await
                else {
                    return false;
                };
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return false;
                }
                timeout(rem, async {
                    tls.write_all(req.as_bytes()).await?;
                    tls.flush().await?;
                    let head = read_xhttp_status_line(&mut tls).await?;
                    Ok::<bool, io::Error>(xhttp_status_acceptable(&head, expected_statuses))
                })
                .await
                .is_ok_and(|r| r.unwrap_or(false))
            } else {
                timeout(rem, async {
                    stream.write_all(req.as_bytes()).await?;
                    stream.flush().await?;
                    let head = read_xhttp_status_line(&mut stream).await?;
                    Ok::<bool, io::Error>(xhttp_status_acceptable(&head, expected_statuses))
                })
                .await
                .is_ok_and(|r| r.unwrap_or(false))
            }
        }
    }
}

async fn read_xhttp_status_line<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut buf = [0u8; 64];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].contains(&b'\n') {
            break;
        }
    }
    Ok(buf[..filled].to_vec())
}

fn xhttp_status_acceptable(head: &[u8], expected_statuses: &[u16]) -> bool {
    if head.len() < 12
        || !head.starts_with(b"HTTP/1.")
        || !matches!(head[7], b'0' | b'1')
        || head[8] != b' '
    {
        return false;
    }
    let Some(code_bytes) = head.get(9..12) else {
        return false;
    };
    let Ok(code_str) = std::str::from_utf8(code_bytes) else {
        return false;
    };
    let Ok(code) = code_str.parse::<u16>() else {
        return false;
    };
    if expected_statuses.is_empty() {
        (200..=399).contains(&code)
    } else {
        expected_statuses.contains(&code)
    }
}

pub(crate) struct UpstreamState {
    pub(crate) target: UpstreamTarget,
    consecutive_fails: AtomicU32,
    unhealthy_until_ms: AtomicU64,
    active_healthy: Arc<AtomicBool>,
    bridge_probe_healthy: Arc<AtomicBool>,
    consecutive_health_passes: AtomicU32,
    consecutive_health_fails: AtomicU32,
    pub(crate) active_conns: AtomicU64,
    pub(crate) total_conns: AtomicU64,
    pub(crate) dial_errors: AtomicU64,
    pub(crate) ewma_latency_us: AtomicU64,
}

impl UpstreamState {
    pub(crate) fn new(target: UpstreamTarget) -> Self {
        Self {
            target,
            consecutive_fails: AtomicU32::new(0),
            unhealthy_until_ms: AtomicU64::new(0),
            active_healthy: Arc::new(AtomicBool::new(true)),
            bridge_probe_healthy: Arc::new(AtomicBool::new(true)),
            consecutive_health_passes: AtomicU32::new(0),
            consecutive_health_fails: AtomicU32::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            dial_errors: AtomicU64::new(0),
            ewma_latency_us: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn is_healthy(&self, now_ms: u64) -> bool {
        self.active_healthy.load(Ordering::Relaxed)
            && self.bridge_probe_healthy.load(Ordering::Relaxed)
            && self.unhealthy_until_ms.load(Ordering::Relaxed) <= now_ms
    }

    #[inline]
    pub(crate) fn record_latency(&self, elapsed: Duration) {
        let sample = elapsed.as_micros().clamp(1, u64::MAX as u128) as u64;
        let mut prev = self.ewma_latency_us.load(Ordering::Relaxed);
        loop {
            let next = if prev == 0 {
                sample
            } else {
                (prev.saturating_mul(3).saturating_add(sample)) / 4
            };
            match self.ewma_latency_us.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    #[inline]
    pub(crate) fn record_success(&self, active_probe_controlled: bool) {
        self.consecutive_fails.store(0, Ordering::Relaxed);
        self.unhealthy_until_ms.store(0, Ordering::Relaxed);
        if !active_probe_controlled {
            self.active_healthy.store(true, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_failure(
        &self,
        max_fails: u32,
        fail_duration: Option<Duration>,
        now_ms: u64,
    ) {
        self.dial_errors.fetch_add(1, Ordering::Relaxed);
        if let Some(fail_dur) = fail_duration {
            let fails = self.consecutive_fails.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= max_fails {
                let dur_ms = fail_dur.as_millis().min(u64::MAX as u128) as u64;
                let until = now_ms.saturating_add(dur_ms).max(1);
                self.unhealthy_until_ms.store(until, Ordering::Relaxed);
                self.consecutive_fails.store(0, Ordering::Relaxed);
            }
        }
    }

    fn record_probe_result(
        &self,
        ok: bool,
        latency: Option<Duration>,
        rise: u32,
        fall: u32,
    ) -> bool {
        if let Some(lat) = latency {
            self.record_latency(lat);
        }
        if ok {
            self.consecutive_health_fails.store(0, Ordering::Relaxed);
            let passes = self
                .consecutive_health_passes
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            if passes >= rise.max(1) {
                let prev = self.active_healthy.swap(true, Ordering::Relaxed);
                self.consecutive_fails.store(0, Ordering::Relaxed);
                self.unhealthy_until_ms.store(0, Ordering::Relaxed);
                return !prev;
            }
        } else {
            self.dial_errors.fetch_add(1, Ordering::Relaxed);
            self.consecutive_health_passes.store(0, Ordering::Relaxed);
            let fails = self
                .consecutive_health_fails
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            if fails >= fall.max(1) {
                let prev = self.active_healthy.swap(false, Ordering::Relaxed);
                return prev;
            }
        }
        false
    }
}

impl fmt::Display for UpstreamState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.target.fmt(f)
    }
}

struct UpstreamConnGuard<'a>(&'a UpstreamState);

impl<'a> UpstreamConnGuard<'a> {
    fn acquire(state: &'a UpstreamState) -> Self {
        state.active_conns.fetch_add(1, Ordering::Relaxed);
        state.total_conns.fetch_add(1, Ordering::Relaxed);
        Self(state)
    }
}

impl Drop for UpstreamConnGuard<'_> {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct StreamRoute {
    sni: Option<String>,
    remote_ip: Option<IpSet>,
    upstreams: Vec<UpstreamState>,
    next_upstream: AtomicUsize,
    proxy_protocol: Option<Version>,
    lb_policy: StreamLbPolicy,
    fail_duration: Option<Duration>,
    max_fails: u32,
    health_interval: Option<Duration>,
    health_timeout: Duration,
    health_check_type: StreamHealthCheckType,
    health_tls_sni: Option<String>,
    health_http_path: Option<String>,
    health_rise: u32,
    health_fall: u32,
    health_expected_statuses: Vec<u16>,
    bridge_probe: crate::bridge_probe::BridgeProbeConfig,
    pub(crate) metrics: Arc<crate::metrics::StreamRouteMetrics>,
}

impl StreamProxy {
    pub fn try_new(config: StreamConfig) -> Result<Self> {
        Self::try_new_with_keepalive(config, TcpKeepaliveConfig::default())
    }

    pub(crate) fn try_new_with_keepalive(
        config: StreamConfig,
        tcp_keepalive: TcpKeepaliveConfig,
    ) -> Result<Self> {
        let listener_label = config.listen.to_string();
        let mode_label = match config.mode {
            StreamMode::Tcp => "tcp",
            StreamMode::TlsPassthrough => "tls_passthrough",
            StreamMode::TlsTerminate => "tls_terminate",
            StreamMode::Udp | StreamMode::QuicPassthrough => {
                bail!("UDP and QUIC streams must be served via UdpListener")
            }
        };
        let mut seen_route_metrics: Vec<Arc<crate::metrics::StreamRouteMetrics>> = Vec::new();
        let mut routes = Vec::with_capacity(config.routes.len());
        for route in &config.routes {
            route.bridge_probe.validate()?;
            if route.bridge_probe.enabled {
                for u in &route.upstreams {
                    if crate::config::parse_unix_socket_path(u).is_some() {
                        bail!("bridge_probe cannot be used with Unix domain socket upstreams: {u}");
                    }
                }
            }
            let remote_ip = route.compile_remote_ip()?;
            let sni = match (&config.mode, route.sni.as_deref()) {
                (StreamMode::TlsTerminate, None) => Some("*".to_owned()),
                (_, Some(name)) => Some(name.trim_end_matches('.').to_ascii_lowercase()),
                (_, None) => None,
            };
            let sni_label = sni
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("*")
                .to_owned();
            let route_metrics = if let Some(existing) = seen_route_metrics.iter().find(|m| {
                m.listener == listener_label && m.sni == sni_label && m.mode == mode_label
            }) {
                Arc::clone(existing)
            } else {
                let created = crate::metrics::global().adopt_or_create_stream_route_metrics(
                    listener_label.clone(),
                    sni_label,
                    mode_label.to_owned(),
                );
                seen_route_metrics.push(Arc::clone(&created));
                created
            };
            routes.push(StreamRoute {
                sni,
                remote_ip,
                upstreams: route
                    .upstreams
                    .iter()
                    .map(|raw| UpstreamState::new(UpstreamTarget::parse(raw)))
                    .collect(),
                next_upstream: AtomicUsize::new(0),
                proxy_protocol: route.proxy_protocol,
                lb_policy: route.lb_policy,
                fail_duration: route.effective_fail_duration(),
                max_fails: route.max_fails.max(1),
                health_interval: route
                    .health_interval_secs
                    .filter(|&secs| secs > 0)
                    .map(Duration::from_secs),
                health_timeout: Duration::from_secs(route.health_timeout_secs.unwrap_or(3).max(1)),
                health_check_type: route.health_check_type,
                health_tls_sni: route.health_tls_sni.clone(),
                health_http_path: route.health_http_path.clone(),
                health_rise: route.health_rise.max(1),
                health_fall: route.health_fall.max(1),
                health_expected_statuses: route.health_expected_statuses.clone(),
                bridge_probe: route.bridge_probe.clone(),
                metrics: route_metrics,
            });
        }
        let needs_addresses = routes.iter().any(|route| route.proxy_protocol.is_some());
        let handshake_log = (config.mode == StreamMode::TlsTerminate).then(Arc::default);
        Ok(Self {
            listener: config,
            routes: routes.into(),
            needs_addresses,
            dns_cache: DnsCache::default(),
            tcp_keepalive,
            tls_acceptor: None,
            route_tls_acceptors: Vec::new(),
            handshake_log,
            shaping_policy: None,
            #[cfg(test)]
            probe_detector: None,
            created_at: std::time::Instant::now(),
        })
    }

    #[inline]
    fn effective_probe_detector(&self) -> &crate::probe_detector::ProbeDetector {
        #[cfg(test)]
        if let Some(det) = &self.probe_detector {
            return det;
        }
        crate::probe_detector::ProbeDetector::global()
    }

    #[cfg(test)]
    fn with_probe_detector(mut self, detector: Arc<crate::probe_detector::ProbeDetector>) -> Self {
        self.probe_detector = Some(detector);
        self
    }

    pub fn with_tls_acceptor(mut self, acceptor: tokio_rustls::TlsAcceptor) -> Self {
        self.tls_acceptor = Some(acceptor);
        self
    }

    pub(crate) fn with_route_tls_acceptors(
        mut self,
        acceptors: Vec<Option<tokio_rustls::TlsAcceptor>>,
    ) -> Self {
        self.route_tls_acceptors = acceptors;
        self
    }

    pub(crate) fn with_shaping_policy(
        mut self,
        policy: Option<Arc<crate::shaping::ShapingPolicy>>,
    ) -> Self {
        self.shaping_policy = policy;
        self
    }

    pub(crate) fn start_handshake_log(&self, stop: &CancellationToken) {
        if let Some(log) = &self.handshake_log {
            log.start(self.listener.listen, stop.clone());
        }
    }

    #[inline]
    fn elapsed_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    pub(crate) fn stream_route_metrics(&self) -> Vec<Arc<crate::metrics::StreamRouteMetrics>> {
        self.routes.iter().map(|r| Arc::clone(&r.metrics)).collect()
    }

    /// Exports per-backend health, active connections, totals, errors, and EWMA latency
    /// for Prometheus (`raddy_l4_backend_*`).
    pub(crate) fn metrics_snapshots(&self) -> Vec<crate::metrics::L4BackendMetricsSnapshot> {
        let now_ms = self.elapsed_ms();
        let listener = self.listener.listen.to_string();
        let mut out = Vec::new();
        for route in self.routes.iter() {
            for u in &route.upstreams {
                out.push(crate::metrics::L4BackendMetricsSnapshot {
                    listener: listener.clone(),
                    upstream: u.target.to_string(),
                    healthy: u.is_healthy(now_ms),
                    active_conns: u.active_conns.load(Ordering::Relaxed),
                    total_conns: u.total_conns.load(Ordering::Relaxed),
                    dial_errors: u.dial_errors.load(Ordering::Relaxed),
                    latency_ms: u.ewma_latency_us.load(Ordering::Relaxed) as f64 / 1000.0,
                });
            }
        }
        out
    }

    pub fn active_bridge_probe_keys(&self) -> Vec<(String, String, String)> {
        let listener_label = self.listener.listen.to_string();
        let mut keys = Vec::new();
        for route in self.routes.iter() {
            if !route.bridge_probe.enabled {
                continue;
            }
            for u in &route.upstreams {
                keys.push((
                    listener_label.clone(),
                    u.target.to_string(),
                    route.bridge_probe.sni.clone(),
                ));
            }
        }
        keys
    }

    pub(crate) fn spawn_health_checks(self: &Arc<Self>, cancel: &CancellationToken) {
        for (route_idx, route) in self.routes.iter().enumerate() {
            if route.bridge_probe.enabled && !route.upstreams.is_empty() {
                let listener_label = self.listener.listen.to_string();
                let targets = route
                    .upstreams
                    .iter()
                    .map(|u| {
                        crate::bridge_probe::BridgeProbeTarget::new(
                            listener_label.clone(),
                            u.target.to_string(),
                        )
                        .with_active_healthy(Arc::clone(&u.bridge_probe_healthy))
                    })
                    .collect();
                match crate::bridge_probe::BridgeProbeRunner::with_global_metrics(
                    route.bridge_probe.clone(),
                    targets,
                ) {
                    Ok(runner) => {
                        drop(Arc::new(runner).spawn(cancel.clone()));
                    }
                    Err(err) => {
                        tracing::warn!(
                            listener = %self.listener.listen,
                            error = %format_args!("{err:#}"),
                            "failed to start B14 bridge_probe runner"
                        );
                    }
                }
            }
            let Some(interval) = route.health_interval else {
                continue;
            };
            if route.upstreams.is_empty() {
                continue;
            }
            let proxy = self.clone();
            let cancel = cancel.clone();
            let probe_timeout = route.health_timeout;
            let proxy_protocol = route.proxy_protocol;
            let check_type = route.health_check_type;
            let force_tls = self.listener.mode == StreamMode::TlsPassthrough;
            let rise = route.health_rise;
            let fall = route.health_fall;
            let explicit_sni = route
                .health_tls_sni
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let route_sni = route.sni.clone();
            let http_path = route
                .health_http_path
                .clone()
                .unwrap_or_else(|| "/".to_owned());
            let expected_statuses = route.health_expected_statuses.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    let count = proxy.routes[route_idx].upstreams.len();
                    let mut probes = JoinSet::new();
                    for upstream_idx in 0..count {
                        let proxy = proxy.clone();
                        let cancel = cancel.clone();
                        let explicit_sni = explicit_sni.clone();
                        let route_sni = route_sni.clone();
                        let http_path = http_path.clone();
                        let expected_statuses = expected_statuses.clone();
                        probes.spawn(async move {
                            let upstream = &proxy.routes[route_idx].upstreams[upstream_idx];
                            let upstream_has_domain_host = matches!(
                                &upstream.target,
                                UpstreamTarget::Host(h, _)
                                    if h.parse::<IpAddr>().is_err()
                                        && rustls::pki_types::ServerName::try_from(h.as_str()).is_ok()
                            );
                            let sni_hint = explicit_sni.or_else(|| {
                                let use_route_sni = force_tls
                                    || proxy.listener.mode == StreamMode::TlsPassthrough
                                    || (check_type == StreamHealthCheckType::Tls
                                        && !upstream_has_domain_host);
                                use_route_sni
                                    .then(|| {
                                        derive_passthrough_probe_sni(
                                            route_sni.as_deref(),
                                            &upstream.target,
                                        )
                                    })
                                    .flatten()
                            });
                            let started = Instant::now();
                            let ok = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return,
                                result = probe_stream_upstream(
                                    &upstream.target,
                                    &proxy.dns_cache,
                                    probe_timeout,
                                    proxy_protocol,
                                    check_type,
                                    force_tls,
                                    sni_hint.as_deref(),
                                    &http_path,
                                    &expected_statuses,
                                ) => result,
                            };
                            let lat = ok.then(|| started.elapsed());
                            let changed = upstream.record_probe_result(ok, lat, rise, fall);
                            if changed {
                                debug!(
                                    upstream = %upstream.target,
                                    healthy = upstream.active_healthy.load(Ordering::Relaxed),
                                    probe = ?check_type,
                                    "stream upstream active health state changed"
                                );
                            }
                        });
                    }
                    loop {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {
                                probes.abort_all();
                                while probes.join_next().await.is_some() {}
                                return;
                            }
                            res = probes.join_next() => {
                                if res.is_none() {
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
    }

    pub fn new(config: StreamConfig) -> Self {
        Self::try_new(config).expect("valid stream config")
    }

    pub(crate) fn needs_addresses(&self) -> bool {
        self.needs_addresses
    }

    pub async fn run(self) -> Result<()> {
        run_proxies([self]).await
    }
}

pub(crate) fn is_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
    )
}

pub(crate) fn is_resource_accept_error(error: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    ) {
        return true;
    }
    error.kind() == io::ErrorKind::OutOfMemory
}

async fn accept_loop(proxy: Arc<StreamProxy>, listener: TcpListener) -> Result<()> {
    let address = proxy.listener.listen;
    let mut last_warning: Option<Instant> = None;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error) if is_transient_accept_error(&error) => continue,
            Err(error) if is_resource_accept_error(&error) => {
                if last_warning.is_none_or(|previous| previous.elapsed() >= Duration::from_secs(5))
                {
                    warn!(%address, %error, "accept resource limit; backing off");
                    last_warning = Some(Instant::now());
                }
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to accept on {address}"));
            }
        };
        let proxy = proxy.clone();
        tokio::spawn(async move {
            if let Err(error) = proxy.serve_socket(stream).await {
                debug!(%peer, %error, "stream connection closed");
            }
        });
    }
}

pub(crate) fn listener_workers() -> usize {
    #[cfg(target_os = "linux")]
    return std::thread::available_parallelism().map_or(1, usize::from);
    #[cfg(not(target_os = "linux"))]
    return 1;
}

pub(crate) fn listener_workers_for(address: SocketAddr) -> usize {
    if address.port() == 0 {
        return 1;
    }
    listener_workers()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn bind_listener(address: SocketAddr, reuse_port: bool) -> Result<TcpListener> {
    bind_listener_with_freebind(address, reuse_port, false).await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn bind_listener_with_freebind(
    address: SocketAddr,
    reuse_port: bool,
    freebind: bool,
) -> Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if address.is_ipv6() && address.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if reuse_port && address.port() != 0 {
        socket.set_reuse_port(true)?;
    }
    #[cfg(target_os = "linux")]
    if freebind {
        use std::os::unix::io::AsRawFd;
        let enable: libc::c_int = 1;
        let (level, optname) = if address.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_FREEBIND)
        } else {
            (libc::IPPROTO_IP, libc::IP_FREEBIND)
        };
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                optname,
                (&raw const enable).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to enable freebind socket option for {address}"));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (reuse_port, freebind);
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::from(address))?;
    socket.listen(4096)?;
    TcpListener::from_std(socket.into()).map_err(Into::into)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn bind_listener(address: SocketAddr, _reuse_port: bool) -> Result<TcpListener> {
    bind_listener_with_freebind(address, false, false).await
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn bind_listener_with_freebind(
    address: SocketAddr,
    _reuse_port: bool,
    _freebind: bool,
) -> Result<TcpListener> {
    Ok(TcpListener::bind(address).await?)
}

pub(crate) fn configure_tcp_socket_with(stream: &TcpStream, config: TcpKeepaliveConfig) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    if !config.enabled {
        let _ = sock.set_keepalive(false);
        return;
    }
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(config.idle_secs))
        .with_interval(Duration::from_secs(config.interval_secs));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive.with_retries(config.retries);
    let _ = sock.set_tcp_keepalive(&keepalive);
}

impl StreamProxy {
    pub(crate) async fn serve_socket(&self, client: TcpStream) -> Result<()> {
        let addresses =
            client
                .peer_addr()
                .ok()
                .zip(client.local_addr().ok())
                .map(|(source, destination)| Addresses {
                    source,
                    destination,
                });
        self.serve_socket_with_addresses(client, addresses).await
    }

    pub(crate) async fn serve_socket_with_addresses(
        &self,
        client: TcpStream,
        addresses: Option<Addresses>,
    ) -> Result<()> {
        let client_ip = addresses
            .map(|addr| addr.source.ip())
            .or_else(|| client.peer_addr().ok().map(|addr| addr.ip()));
        self.serve_socket_inner(client, client_ip, addresses, None)
            .await
    }

    pub(crate) async fn serve_socket_with_drain(
        &self,
        client: TcpStream,
        client_ip: Option<IpAddr>,
        addresses: Option<Addresses>,
        drain: &CancellationToken,
    ) -> Result<()> {
        self.serve_socket_inner(client, client_ip, addresses, Some(drain))
            .await
    }

    async fn serve_socket_inner(
        &self,
        mut client: TcpStream,
        client_ip: Option<IpAddr>,
        addresses: Option<Addresses>,
        drain: Option<&CancellationToken>,
    ) -> Result<()> {
        let resolved_ip = client_ip
            .or_else(|| addresses.map(|addr| addr.source.ip()))
            .or_else(|| client.peer_addr().ok().map(|addr| addr.ip()))
            .map(|ip| ip.to_canonical());
        if let Some(ip) = resolved_ip
            && !self.may_match_ip(ip)
        {
            bail!(
                "no stream route matched (mode={:?}, client_ip={ip})",
                self.listener.mode
            );
        }
        if self.listener.mode == StreamMode::TlsTerminate {
            let peer_addr = addresses
                .map(|addr| addr.source)
                .or_else(|| client.peer_addr().ok());
            let probe_det = self.effective_probe_detector();
            let need_hello_peek = self.shaping_policy.is_some()
                || probe_det.is_enabled()
                || (crate::blocking_telemetry::is_enabled()
                    && crate::blocking_telemetry::global().should_capture_hellos());
            // Fast path: single catch-all route (`*`) without IP filter does not need SNI
            // peeking before TLS termination unless shaping, probe detection, or hello capture
            // needs the raw ClientHello.
            if !need_hello_peek
                && self.routes.len() == 1
                && matches!(self.routes[0].sni.as_deref(), None | Some("*"))
                && self.routes[0].remote_ip.is_none()
            {
                configure_tcp_socket_with(&client, self.tcp_keepalive);
                return Box::pin(self.relay_tls(
                    client,
                    0,
                    resolved_ip,
                    peer_addr,
                    None,
                    None,
                    false,
                    addresses,
                    drain,
                    None,
                ))
                .await;
            }
            let handshake_timeout = Duration::from_secs(self.listener.handshake_timeout_secs);
            let handshake_deadline = Instant::now() + handshake_timeout;
            let mut prefix =
                BytesMut::with_capacity(self.listener.max_handshake_bytes.min(INITIAL_PREFIX_CAP));
            let read_future = timeout(
                handshake_timeout,
                read_sni(&mut client, &mut prefix, self.listener.max_handshake_bytes),
            );
            let read_result = match drain {
                Some(drain) => {
                    tokio::select! {
                        biased;
                        _ = drain.cancelled() => return Ok(()),
                        result = read_future => result,
                    }
                }
                None => read_future.await,
            };
            let sni = match read_result {
                Ok(Ok(sni)) => sni,
                Ok(Err(error)) => {
                    self.record_peek_failure(peer_addr, resolved_ip, addresses, &prefix, &error);
                    return Err(error);
                }
                Err(elapsed) => {
                    self.record_peek_timeout(peer_addr, resolved_ip, addresses, &prefix);
                    return Err(elapsed).context("timed out reading TLS ClientHello");
                }
            };
            let Some(route_index) = self.route_index(sni.as_deref(), resolved_ip) else {
                if !prefix.is_empty()
                    && probe_det.is_enabled()
                    && let Some(ip) = resolved_ip
                {
                    let local_sock = addresses
                        .map(|a| a.destination)
                        .unwrap_or(self.listener.listen);
                    let (alpns_raw, alpn_malformed) =
                        crate::blocking_telemetry::extract_alpn_raw_from_client_hello(&prefix);
                    let alpn_slices: Vec<&[u8]> = alpns_raw.iter().map(Vec::as_slice).collect();
                    let malformed =
                        (prefix.first() == Some(&0x16) && prefix.len() < 43) || alpn_malformed;
                    probe_det.record_tls_hello(
                        ip,
                        local_sock,
                        sni.as_deref(),
                        &alpn_slices,
                        malformed,
                    );
                }
                bail!(
                    "no stream route matched (mode={:?}, sni={}, client_ip={})",
                    self.listener.mode,
                    sni.as_deref().unwrap_or("<absent>"),
                    resolved_ip
                        .map(|ip| ip.to_string())
                        .as_deref()
                        .unwrap_or("<unknown>")
                );
            };
            configure_tcp_socket_with(&client, self.tcp_keepalive);
            let remaining = handshake_deadline.saturating_duration_since(Instant::now());
            let prefix_bytes = prefix.freeze();
            let capture_hello = crate::blocking_telemetry::is_enabled()
                && crate::blocking_telemetry::global().should_capture_hellos();
            let need_raw_hello =
                !prefix_bytes.is_empty() && (capture_hello || probe_det.is_enabled());
            let record_probe = !prefix_bytes.is_empty();
            let raw_hello = need_raw_hello.then(|| prefix_bytes.clone());
            return Box::pin(self.relay_tls(
                BufferedStream::new(prefix_bytes, client),
                route_index,
                resolved_ip,
                peer_addr,
                sni,
                raw_hello,
                record_probe,
                addresses,
                drain,
                Some(remaining),
            ))
            .await;
        }
        let (sni, prefix) = match self.listener.mode {
            StreamMode::Tcp => (None, BytesMut::new()),
            StreamMode::TlsPassthrough => {
                let mut prefix = BytesMut::with_capacity(
                    self.listener.max_handshake_bytes.min(INITIAL_PREFIX_CAP),
                );
                let read_future = timeout(
                    Duration::from_secs(self.listener.handshake_timeout_secs),
                    read_sni(&mut client, &mut prefix, self.listener.max_handshake_bytes),
                );
                let sni = match drain {
                    Some(drain) => {
                        tokio::select! {
                            biased;
                            _ = drain.cancelled() => return Ok(()),
                            result = read_future => result,
                        }
                    }
                    None => read_future.await,
                }
                .context("timed out reading TLS ClientHello")??;
                (sni, prefix)
            }
            StreamMode::TlsTerminate => unreachable!("handled above"),
            StreamMode::Udp | StreamMode::QuicPassthrough => {
                bail!("UDP and QUIC streams cannot be served on a TCP socket")
            }
        };
        let route = self.route(sni.as_deref(), resolved_ip).ok_or_else(|| {
            anyhow!(
                "no stream route matched (mode={:?}, sni={}, client_ip={})",
                self.listener.mode,
                sni.as_deref().unwrap_or("<absent>"),
                resolved_ip
                    .map(|ip| ip.to_string())
                    .as_deref()
                    .unwrap_or("<unknown>")
            )
        })?;
        self.relay(client, route, prefix, sni, addresses).await
    }

    pub(crate) fn handshake_settings(&self) -> (Duration, usize) {
        (
            Duration::from_secs(self.listener.handshake_timeout_secs),
            self.listener.max_handshake_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn relay_by_index(
        &self,
        client: TcpStream,
        route_index: usize,
        prefix: BytesMut,
        sni: Option<String>,
        addresses: Option<Addresses>,
        drain: Option<&CancellationToken>,
        handshake_budget: Option<Duration>,
    ) -> Result<()> {
        let route = self
            .routes
            .get(route_index)
            .ok_or_else(|| anyhow!("stream route index {route_index} out of bounds"))?;
        if self.listener.mode == StreamMode::TlsTerminate {
            configure_tcp_socket_with(&client, self.tcp_keepalive);
            let peer_addr = addresses
                .map(|a| a.source)
                .or_else(|| client.peer_addr().ok());
            let client_ip = peer_addr.map(|a| a.ip().to_canonical());
            let need_raw_hello = !prefix.is_empty()
                && (self.effective_probe_detector().is_enabled()
                    || (crate::blocking_telemetry::is_enabled()
                        && crate::blocking_telemetry::global().should_capture_hellos()));
            return if prefix.is_empty() {
                Box::pin(self.relay_tls(
                    client,
                    route_index,
                    client_ip,
                    peer_addr,
                    sni,
                    None,
                    false,
                    addresses,
                    drain,
                    handshake_budget,
                ))
                .await
            } else {
                let prefix_bytes = prefix.freeze();
                let raw_hello = need_raw_hello.then(|| prefix_bytes.clone());
                Box::pin(self.relay_tls(
                    BufferedStream::new(prefix_bytes, client),
                    route_index,
                    client_ip,
                    peer_addr,
                    sni,
                    raw_hello,
                    true,
                    addresses,
                    drain,
                    handshake_budget,
                ))
                .await
            };
        }
        self.relay(client, route, prefix, sni, addresses).await
    }

    pub(crate) fn record_peek_failure(
        &self,
        peer_addr: Option<SocketAddr>,
        client_ip: Option<IpAddr>,
        addresses: Option<Addresses>,
        prefix: &[u8],
        error: &anyhow::Error,
    ) {
        let peer_sock = peer_addr.unwrap_or_else(|| {
            SocketAddr::new(
                client_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                0,
            )
        });
        let local_sock = addresses
            .map(|a| a.destination)
            .unwrap_or(self.listener.listen);
        let io_err = if let Some(inner) = error.downcast_ref::<io::Error>() {
            io::Error::new(inner.kind(), inner.to_string())
        } else if !prefix.is_empty() && prefix[0] != 22 {
            io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType),
            )
        } else {
            io::Error::new(io::ErrorKind::InvalidData, error.to_string())
        };
        let is_transport_io = error.downcast_ref::<io::Error>().is_some();
        // 0-byte clean TCP preconnect EOF (prefix.is_empty()) is normal browser/client behavior
        // and must never record a malformed TLS probe or mask client IPs. Likewise, a transport
        // EOF/reset mid-flight on a syntactically valid >= 43-byte truncated ClientHello (e.g.
        // dropped 2nd segment of a Post-Quantum ClientHello) must not be marked `malformed = true`.
        if !prefix.is_empty()
            && self.effective_probe_detector().is_enabled()
            && let Some(ip) = client_ip
        {
            let is_valid_truncated_hello = is_transport_io
                && prefix.first() == Some(&0x16)
                && prefix.len() >= 43
                && crate::blocking_telemetry::client_hello_needed_bytes(prefix).is_some();
            let parsed_sni = crate::blocking_telemetry::extract_sni_from_client_hello(prefix);
            let (mut alpns_raw, _alpn_malformed) =
                crate::blocking_telemetry::extract_alpn_raw_from_client_hello(prefix);
            self.filter_configured_alpns(None, &mut alpns_raw);
            let alpn_slices: Vec<&[u8]> = alpns_raw.iter().map(Vec::as_slice).collect();
            self.effective_probe_detector().record_tls_hello(
                ip,
                local_sock,
                parsed_sni.as_deref(),
                &alpn_slices,
                !is_valid_truncated_hello,
            );
        }
        if crate::blocking_telemetry::is_enabled()
            && let Some(ip) = client_ip
        {
            let tel = crate::blocking_telemetry::global();
            let local_label = local_sock.to_string();
            let reason = crate::blocking_telemetry::HandshakeFailReason::from_io_error(&io_err);
            let raw = (tel.should_capture_hellos() && !prefix.is_empty()).then(|| {
                &prefix[..prefix
                    .len()
                    .min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES)]
            });
            tel.record_handshake_start(ip);
            tel.record_entry_handshake_start(ip, &local_label, None);
            tel.record_handshake_failed_ctx(ip, reason, raw, &local_label, None);
        }
        if let Some(log) = &self.handshake_log {
            log.failed(peer_sock, io_err);
        }
    }

    fn filter_configured_alpns(&self, route_index: Option<usize>, alpns: &mut Vec<Vec<u8>>) {
        let allowed: &[String] = match route_index.and_then(|idx| self.listener.routes.get(idx)) {
            Some(cfg_route) => self.listener.effective_route_alpn(cfg_route),
            None => &self.listener.tls_alpn,
        };
        if !allowed.is_empty() {
            alpns.retain(|proto| {
                !allowed
                    .iter()
                    .any(|custom| custom.as_bytes() == proto.as_slice())
            });
        }
        if route_index.is_none() {
            for cfg_route in &self.listener.routes {
                if !cfg_route.tls_alpn.is_empty() {
                    alpns.retain(|proto| {
                        !cfg_route
                            .tls_alpn
                            .iter()
                            .any(|custom| custom.as_bytes() == proto.as_slice())
                    });
                }
            }
        }
    }

    pub(crate) fn record_peek_timeout(
        &self,
        peer_addr: Option<SocketAddr>,
        client_ip: Option<IpAddr>,
        addresses: Option<Addresses>,
        prefix: &[u8],
    ) {
        let peer_sock = peer_addr.unwrap_or_else(|| {
            SocketAddr::new(
                client_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                0,
            )
        });
        let local_sock = addresses
            .map(|a| a.destination)
            .unwrap_or(self.listener.listen);
        if crate::blocking_telemetry::is_enabled()
            && let Some(ip) = client_ip
        {
            let tel = crate::blocking_telemetry::global();
            let local_label = local_sock.to_string();
            let raw = (tel.should_capture_hellos() && !prefix.is_empty()).then(|| {
                &prefix[..prefix
                    .len()
                    .min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES)]
            });
            tel.record_handshake_start(ip);
            tel.record_entry_handshake_start(ip, &local_label, None);
            tel.record_handshake_failed_ctx(
                ip,
                crate::blocking_telemetry::HandshakeFailReason::Timeout,
                raw,
                &local_label,
                None,
            );
        }
        if let Some(log) = &self.handshake_log {
            log.timeout(peer_sock);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_tls<S>(
        &self,
        client: S,
        route_index: usize,
        client_ip: Option<IpAddr>,
        peer_addr: Option<SocketAddr>,
        sni: Option<String>,
        raw_hello: Option<Bytes>,
        record_probe: bool,
        addresses: Option<Addresses>,
        drain: Option<&CancellationToken>,
        handshake_budget: Option<Duration>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let route = &self.routes[route_index];
        let acceptor = self
            .route_tls_acceptors
            .get(route_index)
            .and_then(Option::as_ref)
            .or(self.tls_acceptor.as_ref())
            .ok_or_else(|| {
                anyhow!("TLS termination stream is missing a configured TLS acceptor")
            })?;
        let peer_sock = peer_addr.unwrap_or_else(|| {
            SocketAddr::new(
                client_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                0,
            )
        });
        let local_sock = addresses
            .map(|a| a.destination)
            .unwrap_or(self.listener.listen);
        let tel_enabled = crate::blocking_telemetry::is_enabled();
        if tel_enabled && let Some(ip) = client_ip {
            crate::blocking_telemetry::global().record_handshake_start(ip);
        }
        let pending_probe = if record_probe
            && self.effective_probe_detector().is_enabled()
            && let Some(ip) = client_ip
            && let Some(hello) = raw_hello.as_deref()
            && !hello.is_empty()
        {
            let (mut alpns_raw, alpn_malformed) =
                crate::blocking_telemetry::extract_alpn_raw_from_client_hello(hello);
            self.filter_configured_alpns(Some(route_index), &mut alpns_raw);
            let initial_malformed =
                (hello.first() == Some(&0x16) && hello.len() < 43) || alpn_malformed;
            Some((ip, alpns_raw, initial_malformed))
        } else {
            None
        };
        static L4_SHAPING_CONN_SEQ: AtomicU64 = AtomicU64::new(1);
        let matched_shaping = if let (Some(policy), Some(ip)) = (&self.shaping_policy, client_ip) {
            let seq = L4_SHAPING_CONN_SEQ.fetch_add(1, Ordering::Relaxed);
            let rule = policy.match_connection(ip, sni.as_deref(), seq);
            if let Some(r) = &rule {
                crate::shaping::global_telemetry().record_connection(&r.variant);
            }
            rule
        } else {
            None
        };

        let accept_budget = handshake_budget
            .unwrap_or_else(|| Duration::from_secs(self.listener.handshake_timeout_secs));
        let mut tls_stream = if accept_budget.is_zero() {
            if let Some((ip, alpns_raw, initial_malformed)) = &pending_probe {
                let alpn_slices: Vec<&[u8]> = alpns_raw.iter().map(Vec::as_slice).collect();
                self.effective_probe_detector().record_tls_hello(
                    *ip,
                    local_sock,
                    sni.as_deref(),
                    &alpn_slices,
                    *initial_malformed,
                );
            }
            if let Some(rule) = &matched_shaping {
                crate::shaping::global_telemetry()
                    .record_outcome(&rule.variant, crate::shaping::ShapingOutcome::HandshakeFail);
            }
            if tel_enabled && let Some(ip) = client_ip {
                let tel = crate::blocking_telemetry::global();
                let local_label = local_sock.to_string();
                let raw = raw_hello
                    .as_deref()
                    .filter(|b| !b.is_empty() && tel.should_capture_hellos())
                    .map(|b| {
                        &b[..b
                            .len()
                            .min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES)]
                    });
                tel.record_entry_handshake_start(ip, &local_label, sni.as_deref());
                tel.record_handshake_failed_ctx(
                    ip,
                    crate::blocking_telemetry::HandshakeFailReason::Timeout,
                    raw,
                    &local_label,
                    sni.as_deref(),
                );
            }
            if let Some(log) = &self.handshake_log {
                log.timeout(peer_sock);
            }
            bail!("timed out during TLS termination handshake");
        } else {
            let accept_future = timeout(accept_budget, acceptor.accept(client));
            let accept_res = match drain {
                Some(drain) => {
                    tokio::select! {
                        biased;
                        _ = drain.cancelled() => return Ok(()),
                        result = accept_future => result,
                    }
                }
                None => accept_future.await,
            };
            match accept_res {
                Ok(Ok(stream)) => {
                    if let Some((ip, alpns_raw, initial_malformed)) = &pending_probe {
                        let alpn_slices: Vec<&[u8]> = alpns_raw.iter().map(Vec::as_slice).collect();
                        self.effective_probe_detector().record_tls_hello(
                            *ip,
                            local_sock,
                            sni.as_deref(),
                            &alpn_slices,
                            *initial_malformed,
                        );
                    }
                    stream
                }
                Ok(Err(error)) => {
                    if let Some((ip, alpns_raw, initial_malformed)) = &pending_probe {
                        let malformed =
                            *initial_malformed || is_corrupt_tls_handshake_error(&error);
                        let alpn_slices: Vec<&[u8]> = alpns_raw.iter().map(Vec::as_slice).collect();
                        self.effective_probe_detector().record_tls_hello(
                            *ip,
                            local_sock,
                            sni.as_deref(),
                            &alpn_slices,
                            malformed,
                        );
                    } else if self.effective_probe_detector().is_enabled()
                        && let Some(ip) = client_ip
                        && is_corrupt_tls_handshake_error(&error)
                    {
                        self.effective_probe_detector().record_tls_hello(
                            ip,
                            local_sock,
                            sni.as_deref(),
                            &[],
                            true,
                        );
                    }
                    if let Some(rule) = &matched_shaping {
                        crate::shaping::global_telemetry().record_outcome(
                            &rule.variant,
                            crate::shaping::ShapingOutcome::HandshakeFail,
                        );
                    }
                    if tel_enabled && let Some(ip) = client_ip {
                        let tel = crate::blocking_telemetry::global();
                        let local_label = local_sock.to_string();
                        let reason =
                            crate::blocking_telemetry::HandshakeFailReason::from_io_error(&error);
                        let raw = raw_hello
                            .as_deref()
                            .filter(|b| !b.is_empty() && tel.should_capture_hellos())
                            .map(|b| {
                                &b[..b
                                    .len()
                                    .min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES)]
                            });
                        tel.record_entry_handshake_start(ip, &local_label, sni.as_deref());
                        tel.record_handshake_failed_ctx(
                            ip,
                            reason,
                            raw,
                            &local_label,
                            sni.as_deref(),
                        );
                    }
                    if let Some(log) = &self.handshake_log {
                        let msg = error.to_string();
                        log.failed(peer_sock, error);
                        bail!("TLS termination handshake failed: {msg}");
                    }
                    return Err(error).context("TLS termination handshake failed");
                }
                Err(elapsed) => {
                    if let Some((ip, alpns_raw, initial_malformed)) = &pending_probe {
                        let alpn_slices: Vec<&[u8]> = alpns_raw.iter().map(Vec::as_slice).collect();
                        self.effective_probe_detector().record_tls_hello(
                            *ip,
                            local_sock,
                            sni.as_deref(),
                            &alpn_slices,
                            *initial_malformed,
                        );
                    }
                    if let Some(rule) = &matched_shaping {
                        crate::shaping::global_telemetry().record_outcome(
                            &rule.variant,
                            crate::shaping::ShapingOutcome::HandshakeFail,
                        );
                    }
                    if tel_enabled && let Some(ip) = client_ip {
                        let tel = crate::blocking_telemetry::global();
                        let local_label = local_sock.to_string();
                        let raw = raw_hello
                            .as_deref()
                            .filter(|b| !b.is_empty() && tel.should_capture_hellos())
                            .map(|b| {
                                &b[..b
                                    .len()
                                    .min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES)]
                            });
                        tel.record_entry_handshake_start(ip, &local_label, sni.as_deref());
                        tel.record_handshake_failed_ctx(
                            ip,
                            crate::blocking_telemetry::HandshakeFailReason::Timeout,
                            raw,
                            &local_label,
                            sni.as_deref(),
                        );
                    }
                    if let Some(log) = &self.handshake_log {
                        log.timeout(peer_sock);
                    }
                    return Err(elapsed).context("timed out during TLS termination handshake");
                }
            }
        };
        drop(raw_hello);

        if tel_enabled && let Some(ip) = client_ip {
            let tel = crate::blocking_telemetry::global();
            let local_label = local_sock.to_string();
            let negotiated_sni = tls_stream.get_ref().1.server_name().or(sni.as_deref());
            tel.record_entry_handshake_start(ip, &local_label, negotiated_sni);
            tel.record_handshake_complete_ctx(ip, &local_label, negotiated_sni);
        }
        if let Some(rule) = &matched_shaping {
            crate::shaping::apply_tls_record_limit(tls_stream.get_mut().1, rule);
        }
        let _shaping_complete_guard = matched_shaping
            .as_ref()
            .map(|r| crate::shaping::ShapingConnGuard::new(r.variant.clone()));

        let metrics = crate::metrics::global();
        metrics.total_stream_conns.fetch_add(1, Ordering::Relaxed);
        let _active_stream = metrics.track_stream_conn();
        route.metrics.total_conns.fetch_add(1, Ordering::Relaxed);
        let _route_active = route.metrics.track_active_conn();

        let (mut upstream, upstream_state) =
            Box::pin(self.connect_upstream(route, client_ip)).await?;
        let _backend_guard = UpstreamConnGuard::acquire(upstream_state);
        let upstream_address = &upstream_state.target;
        upstream.configure_socket(self.tcp_keepalive);
        let idle = self.listener.effective_idle_timeout();
        let preface_timeout =
            idle.unwrap_or_else(|| Duration::from_secs(self.listener.connect_timeout_secs.max(10)));
        if let Some(version) = route.proxy_protocol {
            timeout(
                preface_timeout,
                proxy_protocol::write(&mut upstream, version, addresses),
            )
            .await
            .context("timed out writing PROXY protocol header to upstream")??;
        }
        debug!(
            sni = tls_stream
                .get_ref()
                .1
                .server_name()
                .or(sni.as_deref())
                .unwrap_or("-"),
            upstream = %upstream_address,
            "tls-terminated stream connected"
        );
        drop(sni);
        if let Some(rule) = matched_shaping
            && rule.needs_stream_shaping()
        {
            let mut shaped = crate::shaping::ShapedStream::new(tls_stream, &rule);
            copy_bidirectional_tls_relay(&mut shaped, &mut upstream, idle, Some(&route.metrics))
                .await?;
            return Ok(());
        }
        copy_bidirectional_tls_relay(&mut tls_stream, &mut upstream, idle, Some(&route.metrics))
            .await?;
        Ok(())
    }

    pub(crate) async fn relay(
        &self,
        mut client: TcpStream,
        route: &StreamRoute,
        prefix: BytesMut,
        sni: Option<String>,
        addresses: Option<Addresses>,
    ) -> Result<()> {
        let metrics = crate::metrics::global();
        metrics.total_stream_conns.fetch_add(1, Ordering::Relaxed);
        let _active_stream = metrics.track_stream_conn();
        route.metrics.total_conns.fetch_add(1, Ordering::Relaxed);
        let _route_active = route.metrics.track_active_conn();

        configure_tcp_socket_with(&client, self.tcp_keepalive);
        let client_ip = addresses
            .map(|a| a.source.ip().to_canonical())
            .or_else(|| client.peer_addr().ok().map(|a| a.ip().to_canonical()));
        let (mut upstream, upstream_state) =
            Box::pin(self.connect_upstream(route, client_ip)).await?;
        let _backend_guard = UpstreamConnGuard::acquire(upstream_state);
        let upstream_address = &upstream_state.target;
        upstream.configure_socket(self.tcp_keepalive);
        let idle = self.listener.effective_idle_timeout();
        let preface_timeout =
            idle.unwrap_or_else(|| Duration::from_secs(self.listener.connect_timeout_secs.max(10)));
        let prefix_len = prefix.len() as u64;
        if route.proxy_protocol.is_some() || !prefix.is_empty() {
            timeout(preface_timeout, async {
                match (route.proxy_protocol, prefix.is_empty()) {
                    (Some(version), false) => {
                        let header = proxy_protocol::encode(version, addresses);
                        write_all_vectored_pair(&mut upstream, header.as_slice(), &prefix).await
                    }
                    (Some(version), true) => {
                        proxy_protocol::write(&mut upstream, version, addresses).await
                    }
                    (None, false) => upstream.write_all(&prefix).await,
                    (None, true) => Ok(()),
                }
            })
            .await
            .context("timed out writing stream preface to upstream")??;
        }
        // Release handshake buffers immediately before entering the long-lived relay loop.
        drop(prefix);
        debug!(
            sni = sni.as_deref().unwrap_or("-"),
            upstream = %upstream_address,
            "stream connected"
        );
        drop(sni);
        copy_bidirectional_relay(
            &mut client,
            &mut upstream,
            idle,
            prefix_len,
            Some(&route.metrics),
        )
        .await?;
        Ok(())
    }

    async fn connect_upstream<'a>(
        &self,
        route: &'a StreamRoute,
        client_ip: Option<IpAddr>,
    ) -> Result<(RelayStream, &'a UpstreamState)> {
        let count = route.upstreams.len();
        if count == 0 {
            bail!("stream route has no upstreams");
        }
        let total_budget = Duration::from_secs(self.listener.connect_timeout_secs);
        let (now_ms, healthy_count, order) = if count == 1 {
            (0, 0, vec![0usize])
        } else {
            let now_ms = self.elapsed_ms();
            let healthy_count = route
                .upstreams
                .iter()
                .filter(|upstream| upstream.is_healthy(now_ms))
                .count();
            let rr = route.next_upstream.fetch_add(1, Ordering::Relaxed) % count;
            let mut order: Vec<usize> = (0..count).map(|off| (rr + off) % count).collect();
            match route.lb_policy {
                StreamLbPolicy::RoundRobin => {}
                StreamLbPolicy::IpHash => {
                    if let Some(ip) = client_ip {
                        let start = hash_ip(ip) as usize % count;
                        order = (0..count).map(|off| (start + off) % count).collect();
                    }
                }
                StreamLbPolicy::LeastConn => {
                    order.sort_by_key(|&idx| {
                        let u = &route.upstreams[idx];
                        (
                            u.active_conns.load(Ordering::Relaxed),
                            u.ewma_latency_us.load(Ordering::Relaxed),
                        )
                    });
                }
                StreamLbPolicy::LowestLatency => {
                    order.sort_by_key(|&idx| {
                        let u = &route.upstreams[idx];
                        let lat = u.ewma_latency_us.load(Ordering::Relaxed);
                        let active = u.active_conns.load(Ordering::Relaxed);
                        // Unmeasured upstreams get a neutral 50ms score so probes/initial traffic sample them
                        let base = if lat == 0 { 50_000 } else { lat };
                        // Bucket into 5ms latency bands and penalize active connections (10ms/conn)
                        // so concurrent tunnels spread cleanly across similar-latency healthy exits.
                        let penalized = base.saturating_add(active.saturating_mul(10_000));
                        (penalized / 5_000, active)
                    });
                }
            }
            (now_ms, healthy_count, order)
        };
        let deadline = Instant::now() + total_budget;
        let mut last_error: Option<anyhow::Error> = None;
        let mut only_healthy = healthy_count > 0;

        loop {
            let total_attempts = if only_healthy { healthy_count } else { count };
            let mut attempt = 0usize;
            for &idx in &order {
                let upstream = &route.upstreams[idx];
                if only_healthy && !upstream.is_healthy(now_ms) {
                    continue;
                }
                let remaining = if attempt == 0 && last_error.is_none() {
                    total_budget
                } else {
                    deadline.saturating_duration_since(Instant::now())
                };
                if remaining.is_zero() {
                    return Err(last_error.unwrap_or_else(|| {
                        anyhow!("timed out connecting to upstream {}", upstream.target)
                    }));
                }
                let left = total_attempts.saturating_sub(attempt).max(1) as u32;
                let per_attempt = remaining / left;
                attempt += 1;
                let started = Instant::now();
                match upstream.target.connect(&self.dns_cache, per_attempt).await {
                    Ok(stream) => {
                        upstream.record_latency(started.elapsed());
                        if count > 1 {
                            upstream.record_success(
                                route.health_interval.is_some() || route.bridge_probe.enabled,
                            );
                        }
                        return Ok((stream, upstream));
                    }
                    Err(error) => {
                        route.metrics.dial_errors.fetch_add(1, Ordering::Relaxed);
                        if count > 1 {
                            upstream.record_failure(
                                route.max_fails,
                                route.fail_duration,
                                self.elapsed_ms(),
                            );
                        } else {
                            upstream.dial_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        if error.kind() == io::ErrorKind::TimedOut {
                            debug!(
                                upstream = %upstream.target,
                                attempt,
                                total_attempts,
                                "stream upstream connect timed out"
                            );
                            last_error = Some(anyhow!(
                                "timed out connecting to upstream {}",
                                upstream.target
                            ));
                        } else {
                            debug!(
                                upstream = %upstream.target,
                                %error,
                                attempt,
                                total_attempts,
                                "stream upstream connect failed"
                            );
                            last_error = Some(anyhow::Error::new(error).context(format!(
                                "failed to connect to upstream {}",
                                upstream.target
                            )));
                        }
                    }
                }
            }
            // Only fall back to trying all upstreams if the `only_healthy` pass skipped every
            // candidate due to a concurrent unhealthy flip between the pre-scan and loop.
            if attempt > 0 || !only_healthy {
                break;
            }
            only_healthy = false;
        }
        Err(last_error.unwrap_or_else(|| anyhow!("failed to connect to any upstream")))
    }

    fn find_route_index<F>(&self, client_ip: Option<IpAddr>, matches_sni: F) -> Option<usize>
    where
        F: Fn(&StreamRoute) -> bool,
    {
        if let Some(ip) = client_ip
            && let Some(idx) = self.routes.iter().position(|route| {
                matches_sni(route) && route.remote_ip.as_ref().is_some_and(|set| set.contains(ip))
            })
        {
            return Some(idx);
        }
        self.routes
            .iter()
            .position(|route| matches_sni(route) && route.remote_ip.is_none())
    }

    pub(crate) fn route_index(
        &self,
        sni: Option<&str>,
        client_ip: Option<IpAddr>,
    ) -> Option<usize> {
        let client_ip = client_ip.map(|ip| ip.to_canonical());
        match self.listener.mode {
            StreamMode::Tcp | StreamMode::Udp => self.find_route_index(client_ip, |_| true),
            StreamMode::TlsPassthrough | StreamMode::TlsTerminate | StreamMode::QuicPassthrough => {
                let fallback = || {
                    self.find_route_index(client_ip, |route| {
                        matches!(route.sni.as_deref(), None | Some("*"))
                    })
                };
                let Some(sni) = sni.map(|sni| sni.trim_end_matches('.').to_ascii_lowercase())
                else {
                    return fallback();
                };
                self.find_route_index(client_ip, |route| {
                    route.sni.as_deref() == Some(sni.as_str())
                })
                .or_else(|| {
                    self.find_route_index(client_ip, |route| {
                        route
                            .sni
                            .as_deref()
                            .is_some_and(|pattern| pattern != "*" && sni_matches(pattern, &sni))
                    })
                })
                .or_else(fallback)
            }
        }
    }

    pub(crate) fn may_match_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.routes
            .iter()
            .any(|route| route.remote_ip.as_ref().is_none_or(|set| set.contains(ip)))
    }

    pub(crate) fn route_specificity(&self, index: usize) -> u8 {
        self.routes.get(index).map_or(0, StreamRoute::specificity)
    }

    pub(crate) fn route(
        &self,
        sni: Option<&str>,
        client_ip: Option<IpAddr>,
    ) -> Option<&StreamRoute> {
        self.route_index(sni, client_ip)
            .map(|index| &self.routes[index])
    }
}

async fn write_all_vectored_pair(
    stream: &mut (impl AsyncWrite + Unpin),
    mut first: &[u8],
    mut second: &[u8],
) -> io::Result<()> {
    while !first.is_empty() {
        let written = if second.is_empty() {
            stream.write(first).await?
        } else {
            let slices = [io::IoSlice::new(first), io::IoSlice::new(second)];
            stream.write_vectored(&slices).await?
        };
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        if written >= first.len() {
            second = &second[written - first.len()..];
            first = &[];
        } else {
            first = &first[written..];
        }
    }
    if !second.is_empty() {
        stream.write_all(second).await?;
    }
    Ok(())
}

impl StreamRoute {
    pub(crate) fn specificity(&self) -> u8 {
        let sni_spec = match self.sni.as_deref() {
            None | Some("*") => 0,
            Some(name) if name.starts_with("*.") => 1,
            Some(_) => 2,
        };
        (sni_spec << 1) | u8::from(self.remote_ip.is_some())
    }
}

pub fn sni_matches(pattern: &str, sni: &str) -> bool {
    if pattern == "*" || pattern.eq_ignore_ascii_case(sni) {
        return true;
    }
    pattern.strip_prefix("*.").is_some_and(|suffix| {
        let Some((first, rest)) = sni.split_once('.') else {
            return false;
        };
        !first.is_empty() && rest.eq_ignore_ascii_case(suffix)
    })
}

fn is_corrupt_tls_handshake_error(error: &io::Error) -> bool {
    if crate::tls_log::is_middlebox_ccs_probe(error) {
        return false;
    }
    if let Some(rustls_err) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        return matches!(
            rustls_err,
            rustls::Error::InvalidMessage(_)
                | rustls::Error::PeerMisbehaved(_)
                | rustls::Error::InappropriateHandshakeMessage { .. }
                | rustls::Error::InappropriateMessage { .. }
                | rustls::Error::DecryptError
        );
    }
    false
}

pub(crate) async fn read_sni(
    stream: &mut TcpStream,
    buffer: &mut BytesMut,
    limit: usize,
) -> Result<Option<String>> {
    // Bound reassembled handshake payload bytes separately from 5-byte TLS record headers
    // (capped at MAX_HANDSHAKE_RECORDS) so multi-record ClientHellos up to `limit` succeed.
    let mut record_offset = 0usize;
    let mut records = 0usize;
    let mut handshake_bytes = 0usize;
    let mut fragmented = Vec::new();
    let mut hello_length = None;
    loop {
        records += 1;
        if records > MAX_HANDSHAKE_RECORDS {
            bail!("too many TLS handshake records");
        }
        let header_end = record_offset
            .checked_add(5)
            .ok_or_else(|| anyhow!("TLS record length overflow"))?;
        let read_cap = header_end.saturating_add(limit.saturating_sub(handshake_bytes));
        while buffer.len() < header_end {
            read_chunk(stream, buffer, read_cap).await?;
        }
        if buffer[record_offset] != 22 {
            bail!("TLS connection does not start with a handshake record");
        }
        if buffer[record_offset + 1] != 3 || buffer[record_offset + 2] > 4 {
            bail!("unsupported TLS record version");
        }
        let record_length = usize::from(u16::from_be_bytes([
            buffer[record_offset + 3],
            buffer[record_offset + 4],
        ]));
        if record_length == 0 {
            bail!("empty TLS handshake record");
        }
        let next_handshake_bytes = handshake_bytes
            .checked_add(record_length)
            .ok_or_else(|| anyhow!("TLS record length overflow"))?;
        if next_handshake_bytes > limit {
            bail!("TLS record exceeds handshake limit");
        }
        handshake_bytes = next_handshake_bytes;
        let record_end = header_end
            .checked_add(record_length)
            .ok_or_else(|| anyhow!("TLS record length overflow"))?;
        let read_cap = record_end.saturating_add(limit.saturating_sub(handshake_bytes));
        while buffer.len() < record_end {
            read_chunk(stream, buffer, read_cap).await?;
        }
        let handshake = &buffer[header_end..record_end];
        if record_offset == 0 && handshake.len() >= 4 {
            let length = client_hello_length(handshake, limit)?;
            if let Some(hello) = handshake.get(..length) {
                return parse_client_hello(hello);
            }
            hello_length = Some(length);
        }
        fragmented.extend_from_slice(handshake);
        if hello_length.is_none() && fragmented.len() >= 4 {
            hello_length = Some(client_hello_length(&fragmented, limit)?);
        }
        if let Some(hello) = hello_length.and_then(|length| fragmented.get(..length)) {
            return parse_client_hello(hello);
        }
        record_offset = record_end;
    }
}

async fn read_chunk(stream: &mut TcpStream, buffer: &mut BytesMut, limit: usize) -> Result<()> {
    if buffer.len() >= limit {
        bail!("TLS handshake exceeds configured limit");
    }
    let remaining = limit - buffer.len();
    if buffer.len() == buffer.capacity() {
        buffer.reserve(remaining.min(4096));
    }
    if stream.read_buf(&mut buffer.limit(remaining)).await? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed during ClientHello",
        )
        .into());
    }
    Ok(())
}

fn client_hello_length(header: &[u8], limit: usize) -> Result<usize> {
    if header[0] != 1 {
        bail!("first TLS handshake message is not ClientHello");
    }
    let length = 4 + u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    if length > limit {
        bail!("ClientHello exceeds handshake limit");
    }
    Ok(length)
}

pub(crate) fn parse_client_hello(data: &[u8]) -> Result<Option<String>> {
    if data.len() < 39 || data[0] != 1 {
        bail!("truncated or invalid ClientHello");
    }
    let session_len = data[38] as usize;
    let cipher_len_offset = 39 + session_len;
    let cipher_len = take_u16(data, cipher_len_offset)? as usize;
    if !cipher_len.is_multiple_of(2) {
        bail!("odd cipher suite length");
    }
    let compression_offset = cipher_len_offset + 2 + cipher_len;
    if compression_offset >= data.len() {
        bail!("missing compression methods");
    }
    let compression_len = data[compression_offset] as usize;
    let extensions_offset = compression_offset + 1 + compression_len;
    if extensions_offset == data.len() {
        return Ok(None);
    }
    if extensions_offset + 2 > data.len() {
        bail!("truncated ClientHello extensions length");
    }
    let extension_bytes = take_u16(data, extensions_offset)? as usize;
    let mut cursor = extensions_offset + 2;
    let end = cursor
        .checked_add(extension_bytes)
        .ok_or_else(|| anyhow!("extension length overflow"))?;
    if end != data.len() {
        bail!(
            "invalid ClientHello extensions length: end={} len={}",
            end,
            data.len()
        );
    }
    let mut result = None;
    let mut seen_sni = false;
    while cursor < end {
        if cursor + 4 > end {
            bail!("truncated TLS extension header");
        }
        let kind = take_u16(data, cursor)?;
        let length = take_u16(data, cursor + 2)? as usize;
        cursor += 4;
        let extension_end = cursor
            .checked_add(length)
            .filter(|extension_end| *extension_end <= end)
            .ok_or_else(|| anyhow!("truncated TLS extension"))?;
        if kind != 0 {
            cursor = extension_end;
            continue;
        }
        if seen_sni {
            bail!("ClientHello contains duplicate SNI extension");
        }
        seen_sni = true;
        if cursor + 2 > extension_end {
            bail!("truncated SNI extension");
        }
        let list_length = take_u16(data, cursor)? as usize;
        let mut names = cursor + 2;
        let names_end = names
            .checked_add(list_length)
            .filter(|end| *end == extension_end)
            .ok_or_else(|| anyhow!("invalid SNI extension length"))?;
        let mut sni = None;
        while names < names_end {
            if names + 3 > names_end {
                bail!("truncated SNI entry");
            }
            let name_type = take_u8(data, names)?;
            let length = take_u16(data, names + 1)? as usize;
            names += 3;
            let name_end = names
                .checked_add(length)
                .filter(|end| *end <= names_end)
                .ok_or_else(|| anyhow!("truncated SNI name"))?;
            if name_type == 0 {
                if sni.is_some() {
                    bail!("ClientHello contains multiple host_name entries");
                }
                let name = std::str::from_utf8(&data[names..name_end])?;
                let normalized = name.strip_suffix('.').unwrap_or(name);
                if normalized.is_empty()
                    || normalized.split('.').any(|label| {
                        label.is_empty()
                            || !label
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    })
                {
                    bail!("invalid SNI hostname");
                }
                sni = Some(normalized.to_ascii_lowercase());
            }
            names = name_end;
        }
        result = sni;
        cursor = extension_end;
    }
    Ok(result)
}

fn take_u8(data: &[u8], offset: usize) -> Result<u8> {
    data.get(offset)
        .copied()
        .ok_or_else(|| anyhow!("truncated ClientHello"))
}

fn take_u16(data: &[u8], offset: usize) -> Result<u16> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| anyhow!("truncated ClientHello"))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

struct Direction {
    /// Lazily allocated only when `poll_write` hits TCP backpressure (partial write or Pending).
    pending: Vec<u8>,
    written: usize,
    read_done: bool,
    write_shutdown: bool,
    need_flush: bool,
    #[cfg(any(target_os = "linux", test))]
    full_reads: u8,
}

impl Direction {
    #[inline]
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            written: 0,
            read_done: false,
            write_shutdown: false,
            need_flush: false,
            #[cfg(any(target_os = "linux", test))]
            full_reads: 0,
        }
    }

    #[inline]
    fn has_pending(&self) -> bool {
        self.written < self.pending.len()
    }

    #[inline]
    fn clear_pending(&mut self) {
        self.pending = Vec::new();
        self.written = 0;
    }

    #[cfg(any(target_os = "linux", test))]
    #[inline]
    fn clear_pending_keep_cap(&mut self) {
        self.pending.clear();
        self.written = 0;
    }

    #[inline]
    fn release_if_empty(&mut self) {
        if !self.has_pending() && self.pending.capacity() > 0 {
            self.pending = Vec::new();
            self.written = 0;
        }
    }
}

enum DirOutcome {
    Done,
    Pending,
    Yielded,
}

#[inline]
fn poll_direction<R, W>(
    dir: &mut Direction,
    reader: &mut R,
    writer: &mut W,
    cx: &mut TaskContext<'_>,
    scratch: &mut [MaybeUninit<u8>; SCRATCH_BUF_SIZE],
    bytes_written: &mut u64,
) -> io::Result<DirOutcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if dir.write_shutdown {
        return Ok(DirOutcome::Done);
    }

    if !dir.has_pending() && dir.need_flush {
        match Pin::new(&mut *writer).poll_flush(cx) {
            Poll::Ready(Ok(())) => dir.need_flush = false,
            Poll::Ready(Err(err)) => return Err(err),
            Poll::Pending => return Ok(DirOutcome::Pending),
        }
    }

    for _ in 0..MAX_ITERS_PER_POLL {
        while dir.has_pending() {
            match Pin::new(&mut *writer).poll_write(cx, &dir.pending[dir.written..]) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    dir.written += n;
                    dir.need_flush = true;
                    *bytes_written += n as u64;
                }
                Poll::Ready(Err(err)) => return Err(err),
                Poll::Pending => return Ok(DirOutcome::Pending),
            }
        }
        if !dir.pending.is_empty() {
            dir.clear_pending();
        }

        if dir.read_done {
            return match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    dir.need_flush = false;
                    dir.write_shutdown = true;
                    Ok(DirOutcome::Done)
                }
                Poll::Ready(Err(err))
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotConnected
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    dir.need_flush = false;
                    dir.write_shutdown = true;
                    Ok(DirOutcome::Done)
                }
                Poll::Ready(Err(err)) => Err(err),
                Poll::Pending => Ok(DirOutcome::Pending),
            };
        }

        let mut read_buf = ReadBuf::uninit(scratch);
        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => {
                if dir.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => dir.need_flush = false,
                        Poll::Ready(Err(err)) => return Err(err),
                        Poll::Pending => return Ok(DirOutcome::Pending),
                    }
                }
                return Ok(DirOutcome::Pending);
            }
            Poll::Ready(Err(err)) => return Err(err),
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    dir.read_done = true;
                    continue;
                }
                #[cfg(any(target_os = "linux", test))]
                if filled.len() == SCRATCH_BUF_SIZE {
                    dir.full_reads = dir.full_reads.saturating_add(1);
                } else {
                    dir.full_reads = 0;
                }
                let mut offset = 0;
                while offset < filled.len() {
                    match Pin::new(&mut *writer).poll_write(cx, &filled[offset..]) {
                        Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                        Poll::Ready(Ok(n)) => {
                            offset += n;
                            dir.need_flush = true;
                            *bytes_written += n as u64;
                        }
                        Poll::Ready(Err(err)) => return Err(err),
                        Poll::Pending => {
                            dir.pending = filled[offset..].to_vec();
                            dir.written = 0;
                            return Ok(DirOutcome::Pending);
                        }
                    }
                }
            }
        }
    }

    Ok(DirOutcome::Yielded)
}

#[cfg(target_os = "linux")]
mod linux_splice {
    use std::{
        io,
        mem::MaybeUninit,
        os::fd::{AsRawFd, RawFd},
        pin::Pin,
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context as TaskContext, Poll},
    };

    use tokio::{
        io::{AsyncWrite, Interest},
        net::TcpStream,
    };

    use super::{DirOutcome, Direction, MAX_ITERS_PER_POLL};

    const SPLICE_CHUNK: usize = 64 * 1024;

    struct SplicePipe {
        read_fd: RawFd,
        write_fd: RawFd,
        poisoned: bool,
    }

    impl SplicePipe {
        fn new() -> io::Result<Self> {
            let mut fds: [libc::c_int; 2] = [0; 2];
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                read_fd: fds[0],
                write_fd: fds[1],
                poisoned: false,
            })
        }
    }

    impl Drop for SplicePipe {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.read_fd);
                libc::close(self.write_fd);
            }
        }
    }

    static SPLICE_PIPE_POOL: Mutex<Vec<SplicePipe>> = Mutex::new(Vec::new());
    static ACTIVE_SPLICE_RELAYS: AtomicUsize = AtomicUsize::new(0);

    fn max_pool_pipes() -> usize {
        static MAX: OnceLock<usize> = OnceLock::new();
        *MAX.get_or_init(|| {
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .clamp(1, 64)
        })
    }

    #[cfg(test)]
    pub(super) fn pool_len() -> usize {
        SPLICE_PIPE_POOL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    #[cfg(test)]
    pub(super) fn active_relays() -> usize {
        ACTIVE_SPLICE_RELAYS.load(Ordering::Acquire)
    }

    pub(super) struct SpliceRelayGuard;

    impl SpliceRelayGuard {
        pub(super) fn new() -> Self {
            ACTIVE_SPLICE_RELAYS.fetch_add(1, Ordering::AcqRel);
            Self
        }
    }

    impl Drop for SpliceRelayGuard {
        fn drop(&mut self) {
            if ACTIVE_SPLICE_RELAYS.fetch_sub(1, Ordering::AcqRel) == 1 {
                let mut pool = SPLICE_PIPE_POOL.lock().unwrap_or_else(|e| e.into_inner());
                if ACTIVE_SPLICE_RELAYS.load(Ordering::Acquire) == 0 {
                    pool.clear();
                }
            }
        }
    }

    struct BorrowedPipe(Option<SplicePipe>);

    impl BorrowedPipe {
        fn checkout() -> io::Result<Self> {
            let cached = {
                let mut pool = SPLICE_PIPE_POOL.lock().unwrap_or_else(|e| e.into_inner());
                pool.pop()
            };
            let pipe = match cached {
                Some(pipe) => pipe,
                None => SplicePipe::new()?,
            };
            Ok(Self(Some(pipe)))
        }

        #[inline]
        fn pipe_mut(&mut self) -> &mut SplicePipe {
            self.0.as_mut().expect("borrowed splice pipe present")
        }
    }

    impl Drop for BorrowedPipe {
        fn drop(&mut self) {
            let Some(pipe) = self.0.take() else {
                return;
            };
            if pipe.poisoned || ACTIVE_SPLICE_RELAYS.load(Ordering::Acquire) == 0 {
                // Dropping `pipe` closes both FDs immediately.
                return;
            }
            let cap = max_pool_pipes();
            let mut pool = SPLICE_PIPE_POOL.lock().unwrap_or_else(|e| e.into_inner());
            if ACTIVE_SPLICE_RELAYS.load(Ordering::Acquire) == 0 {
                pool.clear();
            } else if pool.len() < cap {
                pool.push(pipe);
            }
        }
    }

    pub(super) enum SpliceOutcome {
        Dir(DirOutcome),
        Fallback,
    }

    #[inline]
    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL | libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP)
        )
    }

    #[inline]
    fn splice_once(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        loop {
            let n = unsafe {
                libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn drain_pipe_to_vec(
        read_fd: RawFd,
        mut remaining: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        out.clear();
        if out.capacity() < remaining {
            out.reserve_exact(remaining);
        }
        while remaining > 0 {
            let spare = out.spare_capacity_mut();
            let to_read = remaining.min(spare.len());
            let n =
                unsafe { libc::read(read_fd, spare.as_mut_ptr().cast::<libc::c_void>(), to_read) };
            if n > 0 {
                let n = n as usize;
                unsafe {
                    out.set_len(out.len() + n);
                }
                remaining -= n;
            } else if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF draining splice pipe",
                ));
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    fn drain_pipe_discard(read_fd: RawFd, mut remaining: usize) -> bool {
        let mut sink = [MaybeUninit::<u8>::uninit(); 8192];
        while remaining > 0 {
            let to_read = remaining.min(sink.len());
            let n =
                unsafe { libc::read(read_fd, sink.as_mut_ptr().cast::<libc::c_void>(), to_read) };
            if n > 0 {
                remaining -= n as usize;
            } else if n == 0 {
                return false;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
        }
        true
    }

    /// Zero-copy TCP-to-TCP relay using a pooled nonblocking pipe (never held across `.await`).
    ///
    /// Invariant: the pipe is ALWAYS 100% empty before it is returned to `SPLICE_PIPE_POOL`
    /// (any partial-write residual is drained into `dir.pending`, and errors discard residual bytes
    /// or close the pipe via the `poisoned` flag). When the last `BiCopyTcp` drops, all pooled
    /// pipe FDs are closed immediately so open FDs return to baseline.
    pub(super) fn poll_direction_splice(
        dir: &mut Direction,
        reader: &mut TcpStream,
        writer: &mut TcpStream,
        cx: &mut TaskContext<'_>,
        bytes_written: &mut u64,
    ) -> io::Result<SpliceOutcome> {
        if dir.write_shutdown {
            return Ok(SpliceOutcome::Dir(DirOutcome::Done));
        }

        let mut borrowed: Option<BorrowedPipe> = None;

        for _ in 0..MAX_ITERS_PER_POLL {
            while dir.has_pending() {
                match Pin::new(&mut *writer).poll_write(cx, &dir.pending[dir.written..]) {
                    Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                    Poll::Ready(Ok(n)) => {
                        dir.written += n;
                        *bytes_written += n as u64;
                    }
                    Poll::Ready(Err(err)) => return Err(err),
                    Poll::Pending => return Ok(SpliceOutcome::Dir(DirOutcome::Pending)),
                }
            }
            if !dir.pending.is_empty() {
                dir.clear_pending_keep_cap();
            }

            if dir.read_done {
                dir.release_if_empty();
                return match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        dir.write_shutdown = true;
                        Ok(SpliceOutcome::Dir(DirOutcome::Done))
                    }
                    Poll::Ready(Err(err))
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotConnected
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        dir.write_shutdown = true;
                        Ok(SpliceOutcome::Dir(DirOutcome::Done))
                    }
                    Poll::Ready(Err(err)) => Err(err),
                    Poll::Pending => Ok(SpliceOutcome::Dir(DirOutcome::Pending)),
                };
            }

            match writer.poll_write_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Err(err),
                Poll::Pending => return Ok(SpliceOutcome::Dir(DirOutcome::Pending)),
            }
            match reader.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Err(err),
                Poll::Pending => {
                    dir.release_if_empty();
                    return Ok(SpliceOutcome::Dir(DirOutcome::Pending));
                }
            }

            let pipe = match borrowed.as_mut() {
                Some(b) => b.pipe_mut(),
                None => match BorrowedPipe::checkout() {
                    Ok(b) => borrowed.insert(b).pipe_mut(),
                    Err(_) => return Ok(SpliceOutcome::Fallback),
                },
            };

            let pipe_read_fd = pipe.read_fd;
            let pipe_write_fd = pipe.write_fd;
            pipe.poisoned = true;
            match reader.try_io(Interest::READABLE, || {
                splice_once(reader.as_raw_fd(), pipe_write_fd, SPLICE_CHUNK)
            }) {
                Ok(0) => {
                    pipe.poisoned = false;
                    dir.read_done = true;
                    continue;
                }
                Ok(mut in_pipe) => {
                    let mut hit_backpressure = false;
                    while in_pipe > 0 {
                        match writer.try_io(Interest::WRITABLE, || {
                            splice_once(pipe_read_fd, writer.as_raw_fd(), in_pipe)
                        }) {
                            Ok(0) => {
                                if drain_pipe_discard(pipe_read_fd, in_pipe) {
                                    pipe.poisoned = false;
                                }
                                return Err(io::ErrorKind::WriteZero.into());
                            }
                            Ok(written) => {
                                in_pipe -= written;
                                *bytes_written += written as u64;
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                drain_pipe_to_vec(pipe_read_fd, in_pipe, &mut dir.pending)?;
                                pipe.poisoned = false;
                                dir.written = 0;
                                hit_backpressure = true;
                                match writer.poll_write_ready(cx) {
                                    Poll::Ready(Ok(())) => break,
                                    Poll::Ready(Err(err)) => return Err(err),
                                    Poll::Pending => {
                                        return Ok(SpliceOutcome::Dir(DirOutcome::Pending));
                                    }
                                }
                            }
                            Err(err) if is_splice_unsupported(&err) => {
                                drain_pipe_to_vec(pipe_read_fd, in_pipe, &mut dir.pending)?;
                                pipe.poisoned = false;
                                dir.written = 0;
                                return Ok(SpliceOutcome::Fallback);
                            }
                            Err(err) => {
                                if drain_pipe_discard(pipe_read_fd, in_pipe) {
                                    pipe.poisoned = false;
                                }
                                return Err(err);
                            }
                        }
                    }
                    pipe.poisoned = false;
                    if !hit_backpressure {
                        dir.release_if_empty();
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    pipe.poisoned = false;
                    match reader.poll_read_ready(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(err)) => return Err(err),
                        Poll::Pending => {
                            dir.release_if_empty();
                            return Ok(SpliceOutcome::Dir(DirOutcome::Pending));
                        }
                    }
                }
                Err(err) if is_splice_unsupported(&err) => {
                    pipe.poisoned = false;
                    return Ok(SpliceOutcome::Fallback);
                }
                Err(err) => {
                    pipe.poisoned = false;
                    return Err(err);
                }
            }
        }

        Ok(SpliceOutcome::Dir(DirOutcome::Yielded))
    }
}

#[inline]
fn flush_stream_bytes(
    bytes_in: &mut u64,
    bytes_out: &mut u64,
    route_metrics: Option<&crate::metrics::StreamRouteMetrics>,
) {
    if *bytes_in == 0 && *bytes_out == 0 {
        return;
    }
    let metrics = crate::metrics::global();
    if *bytes_in > 0 {
        let delta = *bytes_in;
        metrics
            .total_stream_bytes_in
            .fetch_add(delta, Ordering::Relaxed);
        if let Some(rm) = route_metrics {
            rm.bytes_in.fetch_add(delta, Ordering::Relaxed);
        }
        *bytes_in = 0;
    }
    if *bytes_out > 0 {
        let delta = *bytes_out;
        metrics
            .total_stream_bytes_out
            .fetch_add(delta, Ordering::Relaxed);
        if let Some(rm) = route_metrics {
            rm.bytes_out.fetch_add(delta, Ordering::Relaxed);
        }
        *bytes_out = 0;
    }
}

struct BiCopy<'a, A, B> {
    client: &'a mut A,
    upstream: &'a mut B,
    c2u: Direction,
    u2c: Direction,
    bytes_in: u64,
    bytes_out: u64,
    route_metrics: Option<&'a crate::metrics::StreamRouteMetrics>,
    tick: Duration,
    max_quiet_ticks: u32,
    quiet_ticks: u32,
    activity: bool,
    sleep: Pin<&'a mut Sleep>,
}

impl<A, B> Drop for BiCopy<'_, A, B> {
    fn drop(&mut self) {
        flush_stream_bytes(&mut self.bytes_in, &mut self.bytes_out, self.route_metrics);
    }
}

impl<A, B> Future for BiCopy<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
        let before = this.bytes_in.wrapping_add(this.bytes_out);

        let c2u_was_active = !this.c2u.write_shutdown;
        let c2u = poll_direction(
            &mut this.c2u,
            this.client,
            this.upstream,
            cx,
            &mut scratch,
            &mut this.bytes_in,
        )?;
        // Reading from a TLS `client` stream can queue post-handshake TLS 1.3 control
        // messages (e.g. KeyUpdate responses or session tickets) even when upstream is idle
        // and no plaintext application bytes were produced; ensure `u2c` flushes them.
        if c2u_was_active && !this.u2c.write_shutdown {
            this.u2c.need_flush = true;
        }
        let u2c = poll_direction(
            &mut this.u2c,
            this.upstream,
            this.client,
            cx,
            &mut scratch,
            &mut this.bytes_out,
        )?;

        let made_progress = this.bytes_in.wrapping_add(this.bytes_out) != before;

        finish_bicopy_poll(
            c2u,
            u2c,
            &mut this.c2u,
            &mut this.u2c,
            &mut this.bytes_in,
            &mut this.bytes_out,
            this.route_metrics,
            made_progress,
            &mut this.activity,
            &mut this.quiet_ticks,
            this.max_quiet_ticks,
            this.tick,
            this.sleep.as_mut(),
            cx,
        )
    }
}

#[cfg(target_os = "linux")]
enum SpliceState {
    /// Start in zero-lock userspace `BiCopy` (optimal for small packets / short connections).
    Userspace,
    /// Promoted to zero-copy `splice(2)` after consecutive full `SCRATCH_BUF_SIZE` reads.
    Active {
        _guard: linux_splice::SpliceRelayGuard,
    },
    /// Kernel or socket rejected `splice(2)`; stay in userspace for the connection's lifetime.
    Disabled,
}

#[cfg(target_os = "linux")]
struct BiCopyTcp<'a> {
    client: &'a mut TcpStream,
    upstream: &'a mut TcpStream,
    c2u: Direction,
    u2c: Direction,
    bytes_in: u64,
    bytes_out: u64,
    route_metrics: Option<&'a crate::metrics::StreamRouteMetrics>,
    splice: SpliceState,
    tick: Duration,
    max_quiet_ticks: u32,
    quiet_ticks: u32,
    activity: bool,
    sleep: Pin<&'a mut Sleep>,
}

#[cfg(target_os = "linux")]
impl Drop for BiCopyTcp<'_> {
    fn drop(&mut self) {
        flush_stream_bytes(&mut self.bytes_in, &mut self.bytes_out, self.route_metrics);
    }
}

#[cfg(target_os = "linux")]
impl Future for BiCopyTcp<'_> {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let before = this.bytes_in.wrapping_add(this.bytes_out);

        let (c2u, u2c) = if matches!(this.splice, SpliceState::Active { .. }) {
            let c2u = match linux_splice::poll_direction_splice(
                &mut this.c2u,
                this.client,
                this.upstream,
                cx,
                &mut this.bytes_in,
            )? {
                linux_splice::SpliceOutcome::Dir(outcome) => outcome,
                linux_splice::SpliceOutcome::Fallback => {
                    this.splice = SpliceState::Disabled;
                    let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
                    poll_direction(
                        &mut this.c2u,
                        this.client,
                        this.upstream,
                        cx,
                        &mut scratch,
                        &mut this.bytes_in,
                    )?
                }
            };
            let u2c = if matches!(this.splice, SpliceState::Disabled) {
                let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
                poll_direction(
                    &mut this.u2c,
                    this.upstream,
                    this.client,
                    cx,
                    &mut scratch,
                    &mut this.bytes_out,
                )?
            } else {
                match linux_splice::poll_direction_splice(
                    &mut this.u2c,
                    this.upstream,
                    this.client,
                    cx,
                    &mut this.bytes_out,
                )? {
                    linux_splice::SpliceOutcome::Dir(outcome) => outcome,
                    linux_splice::SpliceOutcome::Fallback => {
                        this.splice = SpliceState::Disabled;
                        let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
                        poll_direction(
                            &mut this.u2c,
                            this.upstream,
                            this.client,
                            cx,
                            &mut scratch,
                            &mut this.bytes_out,
                        )?
                    }
                }
            };
            (c2u, u2c)
        } else {
            let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
            let c2u = poll_direction(
                &mut this.c2u,
                this.client,
                this.upstream,
                cx,
                &mut scratch,
                &mut this.bytes_in,
            )?;
            let u2c = poll_direction(
                &mut this.u2c,
                this.upstream,
                this.client,
                cx,
                &mut scratch,
                &mut this.bytes_out,
            )?;
            if matches!(this.splice, SpliceState::Userspace)
                && (this.c2u.full_reads >= SPLICE_PROMOTE_READS
                    || this.u2c.full_reads >= SPLICE_PROMOTE_READS)
            {
                this.splice = SpliceState::Active {
                    _guard: linux_splice::SpliceRelayGuard::new(),
                };
            }
            (c2u, u2c)
        };

        let made_progress = this.bytes_in.wrapping_add(this.bytes_out) != before;

        finish_bicopy_poll(
            c2u,
            u2c,
            &mut this.c2u,
            &mut this.u2c,
            &mut this.bytes_in,
            &mut this.bytes_out,
            this.route_metrics,
            made_progress,
            &mut this.activity,
            &mut this.quiet_ticks,
            this.max_quiet_ticks,
            this.tick,
            this.sleep.as_mut(),
            cx,
        )
    }
}

const STREAM_METRICS_YIELD_FLUSH_BYTES: u64 = 64 * 1024;

#[allow(clippy::too_many_arguments)]
#[inline]
fn finish_bicopy_poll(
    c2u: DirOutcome,
    u2c: DirOutcome,
    c2u_dir: &mut Direction,
    u2c_dir: &mut Direction,
    bytes_in: &mut u64,
    bytes_out: &mut u64,
    route_metrics: Option<&crate::metrics::StreamRouteMetrics>,
    made_progress: bool,
    activity: &mut bool,
    quiet_ticks: &mut u32,
    max_quiet_ticks: u32,
    tick: Duration,
    mut sleep: Pin<&mut Sleep>,
    cx: &mut TaskContext<'_>,
) -> Poll<Result<()>> {
    if matches!(c2u, DirOutcome::Done) && matches!(u2c, DirOutcome::Done) {
        flush_stream_bytes(bytes_in, bytes_out, route_metrics);
        return Poll::Ready(Ok(()));
    }

    if made_progress {
        *activity = true;
    }

    if matches!(c2u, DirOutcome::Yielded) || matches!(u2c, DirOutcome::Yielded) {
        if *bytes_in >= STREAM_METRICS_YIELD_FLUSH_BYTES
            || *bytes_out >= STREAM_METRICS_YIELD_FLUSH_BYTES
        {
            flush_stream_bytes(bytes_in, bytes_out, route_metrics);
        }
        cx.waker().wake_by_ref();
        return Poll::Pending;
    }

    // Both directions have drained currently ready socket buffers (`Poll::Pending`): flush
    // accumulated bytes immediately so live `tls://` / `tcp://` up/down speed telemetry never
    // waits for the quarter-`idle_timeout` (75s) maintenance timer.
    flush_stream_bytes(bytes_in, bytes_out, route_metrics);

    while sleep.as_mut().poll(cx).is_ready() {
        flush_stream_bytes(bytes_in, bytes_out, route_metrics);
        if *activity {
            *activity = false;
            *quiet_ticks = 0;
        } else {
            if max_quiet_ticks > 0 {
                *quiet_ticks += 1;
                if *quiet_ticks >= max_quiet_ticks {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "stream idle timeout",
                    )
                    .into()));
                }
            }
            c2u_dir.release_if_empty();
            u2c_dir.release_if_empty();
        }
        if let Some(next_deadline) = Instant::now().checked_add(tick) {
            sleep.as_mut().reset(next_deadline);
        } else {
            break;
        }
    }

    Poll::Pending
}

const IDLE_DISABLED_MAINTENANCE_TICK: Duration = Duration::from_secs(60);

fn idle_tick_schedule(idle: Option<Duration>) -> (Duration, u32) {
    let Some(idle) = idle.filter(|duration| !duration.is_zero()) else {
        return (IDLE_DISABLED_MAINTENANCE_TICK, 0);
    };
    let quarter = idle / 4;
    if quarter.is_zero() {
        (idle, 1)
    } else {
        (quarter, 4)
    }
}

async fn copy_bidirectional_tls_relay<'a, C>(
    client: &'a mut C,
    upstream: &'a mut RelayStream,
    idle: Option<Duration>,
    route_metrics: Option<&'a crate::metrics::StreamRouteMetrics>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (tick, max_quiet_ticks) = idle_tick_schedule(idle);
    let sleep = tokio::time::sleep(tick);
    tokio::pin!(sleep);
    match upstream {
        RelayStream::Tcp(upstream) => {
            BiCopy {
                client,
                upstream,
                c2u: Direction::new(),
                u2c: Direction::new(),
                bytes_in: 0,
                bytes_out: 0,
                route_metrics,
                tick,
                max_quiet_ticks,
                quiet_ticks: 0,
                activity: false,
                sleep,
            }
            .await
        }
        #[cfg(unix)]
        RelayStream::Unix(upstream) => {
            BiCopy {
                client,
                upstream,
                c2u: Direction::new(),
                u2c: Direction::new(),
                bytes_in: 0,
                bytes_out: 0,
                route_metrics,
                tick,
                max_quiet_ticks,
                quiet_ticks: 0,
                activity: false,
                sleep,
            }
            .await
        }
    }
}

async fn copy_bidirectional_relay<'a>(
    client: &'a mut TcpStream,
    upstream: &'a mut RelayStream,
    idle: Option<Duration>,
    initial_bytes_in: u64,
    route_metrics: Option<&'a crate::metrics::StreamRouteMetrics>,
) -> Result<()> {
    let (tick, max_quiet_ticks) = idle_tick_schedule(idle);
    let sleep = tokio::time::sleep(tick);
    tokio::pin!(sleep);
    match upstream {
        RelayStream::Tcp(upstream) => {
            #[cfg(target_os = "linux")]
            {
                BiCopyTcp {
                    client,
                    upstream,
                    c2u: Direction::new(),
                    u2c: Direction::new(),
                    bytes_in: initial_bytes_in,
                    bytes_out: 0,
                    route_metrics,
                    splice: SpliceState::Userspace,
                    tick,
                    max_quiet_ticks,
                    quiet_ticks: 0,
                    activity: false,
                    sleep,
                }
                .await
            }
            #[cfg(not(target_os = "linux"))]
            {
                BiCopy {
                    client,
                    upstream,
                    c2u: Direction::new(),
                    u2c: Direction::new(),
                    bytes_in: initial_bytes_in,
                    bytes_out: 0,
                    route_metrics,
                    tick,
                    max_quiet_ticks,
                    quiet_ticks: 0,
                    activity: false,
                    sleep,
                }
                .await
            }
        }
        #[cfg(unix)]
        RelayStream::Unix(upstream) => {
            BiCopy {
                client,
                upstream,
                c2u: Direction::new(),
                u2c: Direction::new(),
                bytes_in: initial_bytes_in,
                bytes_out: 0,
                route_metrics,
                tick,
                max_quiet_ticks,
                quiet_ticks: 0,
                activity: false,
                sleep,
            }
            .await
        }
    }
}

#[cfg(test)]
async fn copy_bidirectional_idle(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    idle: Option<Duration>,
) -> Result<()> {
    let (tick, max_quiet_ticks) = idle_tick_schedule(idle);
    let sleep = tokio::time::sleep(tick);
    tokio::pin!(sleep);
    #[cfg(target_os = "linux")]
    {
        BiCopyTcp {
            client,
            upstream,
            c2u: Direction::new(),
            u2c: Direction::new(),
            bytes_in: 0,
            bytes_out: 0,
            route_metrics: None,
            splice: SpliceState::Userspace,
            tick,
            max_quiet_ticks,
            quiet_ticks: 0,
            activity: false,
            sleep,
        }
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        BiCopy {
            client,
            upstream,
            c2u: Direction::new(),
            u2c: Direction::new(),
            bytes_in: 0,
            bytes_out: 0,
            route_metrics: None,
            tick,
            max_quiet_ticks,
            quiet_ticks: 0,
            activity: false,
            sleep,
        }
        .await
    }
}

pub async fn run_all(configs: Vec<StreamConfig>) -> Result<()> {
    let proxies = configs
        .into_iter()
        .map(StreamProxy::try_new)
        .collect::<Result<Vec<_>>>()?;
    run_proxies(proxies).await
}

async fn run_proxies(proxies: impl IntoIterator<Item = StreamProxy>) -> Result<()> {
    let mut listeners = Vec::new();
    let mut active_proxies = Vec::new();
    let mut addresses = std::collections::HashSet::new();
    for proxy in proxies {
        let address = proxy.listener.listen;
        if address.port() != 0 && !addresses.insert(address) {
            bail!("use Runtime for shared stream listeners on {address}");
        }
        let workers = listener_workers_for(address);
        let proxy = Arc::new(proxy);
        for _ in 0..workers {
            let listener = bind_listener(address, true)
                .await
                .with_context(|| format!("could not bind stream listener on {address}"))?;
            listeners.push((proxy.clone(), listener));
        }
        active_proxies.push(proxy.clone());
        info!(%address, mode = ?proxy.listener.mode, workers, "TCP stream listening");
    }
    let health_cancel = CancellationToken::new();
    let _health_guard = health_cancel.clone().drop_guard();
    for proxy in &active_proxies {
        proxy.spawn_health_checks(&health_cancel);
        proxy.start_handshake_log(&health_cancel);
    }
    let mut tasks = JoinSet::new();
    for (proxy, listener) in listeners {
        tasks.spawn(accept_loop(proxy, listener));
    }
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_routes_match_one_label_wildcards() {
        assert!(sni_matches("example.com", "EXAMPLE.com"));
        assert!(sni_matches("*.example.com", "www.example.com"));
        assert!(!sni_matches("*.example.com", "a.b.example.com"));
        assert!(!sni_matches("*.example.com", "example.com"));
        assert!(sni_matches("*", "anything.example.com"));
    }

    #[test]
    fn tls_routes_prioritize_exact_names_then_wildcards_then_fallback() {
        let config = StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: ["*.example.com", "*", "app.example.com"]
                .into_iter()
                .map(|name| crate::config::StreamRouteConfig {
                    sni: Some(name.to_owned()),
                    upstreams: vec!["127.0.0.1:443".to_owned()],
                    proxy_protocol: None,
                    ..Default::default()
                })
                .collect(),
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            handshake_timeout_secs: 10,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        };
        let proxy = StreamProxy::new(config);
        for (sni, pattern) in [
            (Some("app.example.com"), "app.example.com"),
            (Some("www.example.com"), "*.example.com"),
            (Some("other.test"), "*"),
            (None, "*"),
        ] {
            assert_eq!(
                proxy.route(sni, None).unwrap().sni.as_deref(),
                Some(pattern)
            );
        }
    }

    fn build_client_hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut hello = vec![1, 0, 0, 0, 3, 3];
        hello.extend_from_slice(&[0_u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0_u8, 2]);
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1);
        hello.push(0);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(extensions);
        let length = hello.len() - 4;
        hello[1..4].copy_from_slice(&(length as u32).to_be_bytes()[1..]);
        hello
    }

    fn sni_extension_bytes(name: &[u8]) -> Vec<u8> {
        let mut names = vec![0_u8];
        names.extend_from_slice(&(name.len() as u16).to_be_bytes());
        names.extend_from_slice(name);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0_u16.to_be_bytes());
        ext.extend_from_slice(&(2 + names.len() as u16).to_be_bytes());
        ext.extend_from_slice(&(names.len() as u16).to_be_bytes());
        ext.extend_from_slice(&names);
        ext
    }

    fn test_client_hello() -> Vec<u8> {
        build_client_hello_with_extensions(&sni_extension_bytes(b"www.example.com"))
    }

    #[test]
    fn parses_fragmented_and_tls13_client_hello() {
        let parsed = parse_client_hello(&test_client_hello()).unwrap();
        assert_eq!(parsed.as_deref(), Some("www.example.com"));
    }

    #[test]
    fn rejects_dot_only_duplicate_sni_and_trailing_bytes() {
        // Dot-only SNI
        let dot_only = build_client_hello_with_extensions(&sni_extension_bytes(b"..."));
        assert!(parse_client_hello(&dot_only).is_err());

        // Empty label in SNI
        let empty_label = build_client_hello_with_extensions(&sni_extension_bytes(b"a..b.com"));
        assert!(parse_client_hello(&empty_label).is_err());

        // Duplicate SNI extensions
        let mut dup = sni_extension_bytes(b"a.example.com");
        dup.extend_from_slice(&sni_extension_bytes(b"b.example.com"));
        let dup_hello = build_client_hello_with_extensions(&dup);
        assert!(parse_client_hello(&dup_hello).is_err());

        // Trailing bytes inside SNI extension
        let mut trailing_sni = sni_extension_bytes(b"a.example.com");
        let ext_len = u16::from_be_bytes([trailing_sni[2], trailing_sni[3]]) + 1;
        trailing_sni[2..4].copy_from_slice(&ext_len.to_be_bytes());
        trailing_sni.push(0x00);
        let trailing_sni_hello = build_client_hello_with_extensions(&trailing_sni);
        assert!(parse_client_hello(&trailing_sni_hello).is_err());

        // Trailing bytes after extensions block
        let mut trailing_hello = test_client_hello();
        trailing_hello.push(0x00);
        let new_len = trailing_hello.len() - 4;
        trailing_hello[1..4].copy_from_slice(&(new_len as u32).to_be_bytes()[1..]);
        assert!(parse_client_hello(&trailing_hello).is_err());
    }

    #[tokio::test]
    async fn allows_spec_max_16384_byte_tls_record() {
        // Build a 16,384-byte ClientHello payload (with padding extension) inside one TLS record
        // -> 16,389 wire bytes including 5-byte TLS record header.
        let sni_ext = sni_extension_bytes(b"pq.example.com");
        let base_overhead = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + sni_ext.len() + 4;
        let pad_len = 16384 - base_overhead;
        let mut exts = sni_ext;
        exts.extend_from_slice(&21_u16.to_be_bytes()); // padding extension
        exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0_u8, pad_len));
        let hello = build_client_hello_with_extensions(&exts);
        assert_eq!(hello.len(), 16384);
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        assert_eq!(record.len(), 16389);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
        let expected = record.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&record).await.unwrap();
        });
        let mut buf = BytesMut::with_capacity(INITIAL_PREFIX_CAP);
        let sni = read_sni(&mut server, &mut buf, 16384).await.unwrap();
        assert_eq!(sni.as_deref(), Some("pq.example.com"));
        assert_eq!(buf.as_ref(), expected.as_slice());
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn read_sni_rejects_bad_record_version_and_empty_record() {
        for bad in [
            &[22u8, 4, 0, 0, 5, 1, 0, 0, 1, 0][..],
            &[22, 3, 3, 0, 0][..],
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
            let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
            client.write_all(bad).await.unwrap();
            let mut buf = BytesMut::new();
            assert!(read_sni(&mut server, &mut buf, 16384).await.is_err());
        }
    }

    #[tokio::test]
    async fn upstream_connect_fails_over_to_healthy_backend() {
        // Reserve a closed port by binding then dropping a listener.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = live.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
        });

        let proxy = StreamProxy::new(StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                sni: None,
                upstreams: vec![dead_addr.to_string(), live_addr.to_string()],
                proxy_protocol: None,
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        });

        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = frontend.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (mut client, (downstream, _)) = (client.unwrap(), accepted.unwrap());

        let relay = tokio::spawn(async move { proxy.serve_socket(downstream).await });
        client.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");
        drop(client);
        echo_task.await.unwrap();
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn fragmented_handshake_is_parsed_and_preserved() {
        let hello = test_client_hello();
        let mut record = Vec::new();
        for fragment in [&hello[..2], &hello[2..3], &hello[3..]] {
            record.extend_from_slice(&[22, 3, 3]);
            record.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
            record.extend_from_slice(fragment);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = record.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = BytesMut::with_capacity(INITIAL_PREFIX_CAP);
            let sni = read_sni(&mut stream, &mut buffer, 16384).await.unwrap();
            assert_eq!(sni.as_deref(), Some("www.example.com"));
            assert_eq!(buffer.as_ref(), expected);
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        for chunk in record.chunks(3) {
            client.write_all(chunk).await.unwrap();
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn later_listener_bind_failure_is_reported() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap();
        let config = StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: Vec::new(),
            connect_timeout_secs: 1,
            idle_timeout_secs: 1,
            handshake_timeout_secs: 1,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        };
        let result = timeout(
            Duration::from_secs(2),
            run_all(vec![
                config.clone(),
                StreamConfig {
                    listen: address,
                    ..config
                },
            ]),
        )
        .await
        .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains(&address.to_string())
        );
    }

    #[tokio::test]
    async fn relay_preserves_large_writes_and_half_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, relay) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut client, (mut downstream, _)) = (client.unwrap(), relay.unwrap());
        let (backend, relay) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut backend, (mut upstream, _)) = (backend.unwrap(), relay.unwrap());
        let payload: Vec<u8> = (0..1_000_003).map(|i| (i % 251) as u8).collect();
        timeout(Duration::from_secs(10), async {
            let upload = async {
                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, payload);
            };
            let echo = async {
                let mut body = Vec::new();
                backend.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, payload);
                backend.write_all(&body).await.unwrap();
                backend.shutdown().await.unwrap();
            };
            let relay = copy_bidirectional_idle(
                &mut downstream,
                &mut upstream,
                Some(Duration::from_secs(3)),
            );
            let (_, _, result) = tokio::join!(upload, echo, relay);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn idle_timeout_is_shared_across_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, relay) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut client, (mut relay_client, _)) = (client.unwrap(), relay.unwrap());
        let (upstream, relay) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut upstream, (mut relay_upstream, _)) = (upstream.unwrap(), relay.unwrap());
        let idle = Duration::from_millis(200);
        timeout(Duration::from_secs(5), async {
            let traffic = async {
                for value in 0..12_u8 {
                    upstream.write_all(&[value]).await.unwrap();
                    assert_eq!(client.read_u8().await.unwrap(), value);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            };
            let relay = async {
                let error =
                    copy_bidirectional_idle(&mut relay_client, &mut relay_upstream, Some(idle))
                        .await
                        .unwrap_err();
                assert_eq!(
                    error.downcast_ref::<io::Error>().unwrap().kind(),
                    io::ErrorKind::TimedOut
                );
                drop(relay_client);
                drop(relay_upstream);
            };
            tokio::join!(traffic, relay);
        })
        .await
        .unwrap();
    }

    #[test]
    fn rejects_truncated_hello() {
        let hello = test_client_hello();
        for length in 0..39 {
            assert!(parse_client_hello(&hello[..length]).is_err());
        }
    }

    #[tokio::test]
    async fn dns_cache_hits_without_requery_and_supports_invalidation() {
        let cache = DnsCache::default();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        cache.insert(
            "Origin.Raddy.Test.",
            Arc::from([loopback]),
            Duration::from_secs(30),
        );
        // Case-insensitive lookup hits the cached entry.
        let (ips, _) = cache.get_cached("origin.raddy.test.").unwrap();
        assert_eq!(ips.as_ref(), &[loopback]);

        // Connect through cached entry directly to a local listener without any DNS query.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (conn, accepted) = tokio::join!(
            cache.connect("origin.raddy.test.", port, Duration::from_secs(2)),
            listener.accept()
        );
        assert!(conn.is_ok());
        assert!(accepted.is_ok());

        // Invalidation clears entry (case-insensitively).
        cache.invalidate("ORIGIN.RADDY.TEST.", None);
        assert!(cache.get_cached("origin.raddy.test.").is_none());

        // Expired entry is not returned.
        cache.insert(
            "expired.raddy.test.",
            Arc::from([loopback]),
            Duration::from_nanos(1),
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(cache.get_cached("expired.raddy.test.").is_none());
    }

    #[tokio::test]
    async fn dns_cache_invalidates_stale_refused_ip_and_connect_any_ip_fails_over() {
        // Multi-IP failover: TEST-NET-1 blackhole or closed IPv6 + live IPv4 loopback.
        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = live.local_addr().unwrap().port();
        let dead_v6: IpAddr = "::1".parse().unwrap();
        let live_v4: IpAddr = "127.0.0.1".parse().unwrap();
        let ips = [dead_v6, live_v4];
        let (conn, accepted) = tokio::join!(
            connect_any_ip(&ips, port, Duration::from_secs(2)),
            live.accept()
        );
        assert!(conn.is_ok());
        assert!(accepted.is_ok());

        // Stale cached entry (> DNS_CACHE_MIN_TTL old) that fails with ECONNREFUSED gets invalidated.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let cache = DnsCache::default();
        let past = std::time::Instant::now() - Duration::from_secs(5);
        cache.entries.write().unwrap().insert(
            "stale.invalid.".to_owned(),
            CachedIps {
                ips: Arc::from([live_v4]),
                expires_at: std::time::Instant::now() + Duration::from_secs(60),
                inserted_at: past,
            },
        );
        assert!(
            cache
                .connect("stale.invalid.", dead_port, Duration::from_secs(2))
                .await
                .is_err()
        );
        assert!(
            cache.get_cached("stale.invalid.").is_none(),
            "stale cached IP must be invalidated after failed connect"
        );
    }

    #[tokio::test]
    async fn multi_record_16k_client_hello_succeeds_and_multi_dot_sni_is_rejected() {
        // Single trailing dot is valid; multiple trailing dots must be rejected.
        let single_dot =
            build_client_hello_with_extensions(&sni_extension_bytes(b"a.example.com."));
        assert_eq!(
            parse_client_hello(&single_dot).unwrap().as_deref(),
            Some("a.example.com")
        );
        let multi_dot =
            build_client_hello_with_extensions(&sni_extension_bytes(b"a.example.com.."));
        assert!(parse_client_hello(&multi_dot).is_err());

        // Build a 16,384-byte ClientHello split across 2 TLS records (8192 + 8192 -> 16,394 wire bytes).
        let sni_ext = sni_extension_bytes(b"multi.example.com");
        let base_overhead = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + sni_ext.len() + 4;
        let pad_len = 16384 - base_overhead;
        let mut exts = sni_ext;
        exts.extend_from_slice(&21_u16.to_be_bytes());
        exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0_u8, pad_len));
        let hello = build_client_hello_with_extensions(&exts);
        assert_eq!(hello.len(), 16384);

        let mut wire = Vec::new();
        for chunk in hello.chunks(8192) {
            wire.extend_from_slice(&[22, 3, 1]);
            wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            wire.extend_from_slice(chunk);
        }
        assert_eq!(wire.len(), 16394);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
        let expected = wire.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&wire).await.unwrap();
        });
        let mut buf = BytesMut::with_capacity(INITIAL_PREFIX_CAP);
        let sni = read_sni(&mut server, &mut buf, 16384).await.unwrap();
        assert_eq!(sni.as_deref(), Some("multi.example.com"));
        assert_eq!(buf.as_ref(), expected.as_slice());
        writer.await.unwrap();

        // Exceeding MAX_HANDSHAKE_RECORDS (65 1-byte records) must fail.
        let mut too_many = Vec::new();
        for &b in hello.iter().take(MAX_HANDSHAKE_RECORDS + 1) {
            too_many.extend_from_slice(&[22, 3, 3, 0, 1, b]);
        }
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
        client.write_all(&too_many).await.unwrap();
        let mut buf = BytesMut::new();
        assert!(read_sni(&mut server, &mut buf, 16384).await.is_err());
    }

    #[tokio::test]
    async fn bicopy_handles_backpressure_and_half_close_gracefully() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, relay) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut client, (mut downstream, _)) = (client.unwrap(), relay.unwrap());
        let (backend, relay) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut backend, (mut upstream, _)) = (backend.unwrap(), relay.unwrap());

        // Push 2 MiB with slow reader to exercise BiCopy's lazy backpressure Vec.
        let payload: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        timeout(Duration::from_secs(10), async {
            let sender = async {
                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
                let mut ack = [0u8; 4];
                client.read_exact(&mut ack).await.unwrap();
                assert_eq!(&ack, b"done");
            };
            let receiver = async {
                let mut received = Vec::with_capacity(payload.len());
                let mut chunk = [0u8; 4096];
                loop {
                    let n = backend.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&chunk[..n]);
                }
                assert_eq!(received.len(), payload.len());
                assert_eq!(received, payload);
                backend.write_all(b"done").await.unwrap();
                backend.shutdown().await.unwrap();
            };
            let relay = copy_bidirectional_idle(
                &mut downstream,
                &mut upstream,
                Some(Duration::from_secs(3)),
            );
            let (_, _, res) = tokio::join!(sender, receiver, relay);
            res.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn direction_clear_pending_immediately_releases_heap_capacity() {
        let mut dir = Direction::new();
        assert_eq!(dir.pending.capacity(), 0);
        dir.pending = vec![0xAB; 4096];
        dir.written = 4096;
        assert!(!dir.has_pending());
        assert!(dir.pending.capacity() >= 4096);
        dir.clear_pending();
        assert_eq!(dir.pending.len(), 0);
        assert_eq!(dir.pending.capacity(), 0);
        assert_eq!(dir.written, 0);
    }

    #[test]
    fn direction_keep_cap_reuses_buffer_across_backpressure_and_releases_when_idle() {
        let mut dir = Direction::new();
        dir.pending = vec![0xCD; 65536];
        let ptr_before = dir.pending.as_ptr();
        let cap_before = dir.pending.capacity();
        dir.written = 65536;
        dir.clear_pending_keep_cap();
        assert_eq!(dir.pending.len(), 0);
        assert_eq!(dir.written, 0);
        assert_eq!(dir.pending.capacity(), cap_before);
        // Refilling up to retained capacity reuses the exact same allocation (no realloc).
        dir.pending.extend_from_slice(&[0xEF; 32768]);
        assert_eq!(dir.pending.as_ptr(), ptr_before);
        // Once drained and idle/recovered, release_if_empty drops capacity back to 0.
        dir.written = dir.pending.len();
        dir.release_if_empty();
        assert_eq!(dir.pending.len(), 0);
        assert_eq!(dir.pending.capacity(), 0);
    }

    #[test]
    fn stream_proxy_may_match_ip_filters_non_matching_ips() {
        let ip_filtered = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("app.example.com".to_owned()),
                remote_ip: vec!["198.51.100.0/24".to_owned()],
                upstreams: vec!["127.0.0.1:4443".to_owned()],
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();
        assert!(ip_filtered.may_match_ip("198.51.100.5".parse().unwrap()));
        assert!(ip_filtered.may_match_ip("::ffff:198.51.100.5".parse().unwrap()));
        assert!(!ip_filtered.may_match_ip("203.0.113.5".parse().unwrap()));

        let with_catchall = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.com".to_owned()),
                    remote_ip: vec!["198.51.100.0/24".to_owned()],
                    upstreams: vec!["127.0.0.1:4443".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("other.example.com".to_owned()),
                    upstreams: vec!["127.0.0.1:4444".to_owned()],
                    ..Default::default()
                },
            ],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();
        assert!(with_catchall.may_match_ip("203.0.113.5".parse().unwrap()));
    }

    #[tokio::test]
    async fn poll_direction_tracks_consecutive_full_reads_for_splice_promotion() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c1, a1) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut client, (mut reader, _)) = (c1.unwrap(), a1.unwrap());
        let (c2, a2) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut backend, (mut writer, _)) = (c2.unwrap(), a2.unwrap());

        // Small write (< SCRATCH_BUF_SIZE) must NOT trigger splice promotion.
        client.write_all(&[0x11; 1024]).await.unwrap();
        let mut dir = Direction::new();
        let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
        let mut bytes_written = 0u64;
        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        let mut received = [0u8; 1024];
        let read_small = tokio::spawn(async move {
            backend.read_exact(&mut received).await.unwrap();
            backend
        });
        // Poll until the 1024 bytes are forwarded.
        let deadline = Instant::now() + Duration::from_secs(2);
        while bytes_written == 0 {
            assert!(Instant::now() < deadline);
            poll_direction(
                &mut dir,
                &mut reader,
                &mut writer,
                &mut cx,
                &mut scratch,
                &mut bytes_written,
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            dir.full_reads, 0,
            "small reads must not increment full_reads"
        );
        let mut backend = read_small.await.unwrap();

        // Streaming >= 64 KiB triggers >= SPLICE_PROMOTE_READS consecutive full 16 KiB reads.
        let bulk = vec![0x22; 64 * 1024];
        let drain_bulk = tokio::spawn(async move {
            let mut got = vec![0u8; 64 * 1024];
            backend.read_exact(&mut got).await.unwrap();
            got
        });
        client.write_all(&bulk).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while dir.full_reads < SPLICE_PROMOTE_READS {
            assert!(Instant::now() < deadline);
            poll_direction(
                &mut dir,
                &mut reader,
                &mut writer,
                &mut cx,
                &mut scratch,
                &mut bytes_written,
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(dir.full_reads >= SPLICE_PROMOTE_READS);
        // Drain any remaining bytes so `drain_bulk` finishes cleanly.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !drain_bulk.is_finished() {
            assert!(Instant::now() < deadline);
            poll_direction(
                &mut dir,
                &mut reader,
                &mut writer,
                &mut cx,
                &mut scratch,
                &mut bytes_written,
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(drain_bulk.await.unwrap(), bulk);
    }

    #[tokio::test]
    async fn adversarial_tls_client_hello_corpus_never_panics() {
        let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        // 1) Pure parser fuzzing across 600 truncated/malformed/boundary ClientHello bodies.
        let valid = build_client_hello_with_extensions(&sni_extension_bytes(b"fuzz.example.com"));
        for cut in 0..valid.len() {
            let _ = parse_client_hello(&valid[..cut]);
        }
        for i in 0..600 {
            let len = (next_u64() as usize) % 256;
            let mut buf = Vec::with_capacity(len + 8);
            if i % 3 == 0 {
                // Handshake type ClientHello (1) + 3-byte length matching `len`
                buf.push(1);
                buf.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
            }
            for _ in 0..len {
                buf.push((next_u64() & 0xFF) as u8);
            }
            let _ = parse_client_hello(&buf);
        }

        // 2) Full async `read_sni` over TCP sockets with malformed/truncated/1-byte-fragmented records.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for i in 0..40 {
            let mut wire = Vec::new();
            match i % 5 {
                0 => {
                    let body_len = ((next_u64() as usize) % 128).max(1);
                    wire.extend_from_slice(&[22, 3, (next_u64() % 5) as u8]);
                    wire.extend_from_slice(&(body_len as u16).to_be_bytes());
                    for _ in 0..body_len {
                        wire.push((next_u64() & 0xFF) as u8);
                    }
                }
                1 => {
                    wire.extend_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96, 3, 3, 0, 0, 0, 0]);
                }
                2 => {
                    wire.extend_from_slice(&[22, 3, 3, 0xFF, 0xFF, 1, 0, 0, 0]);
                }
                3 => {
                    let cut = ((next_u64() as usize) % valid.len()).max(1);
                    wire.extend_from_slice(&[22, 3, 1]);
                    wire.extend_from_slice(&(cut as u16).to_be_bytes());
                    wire.extend_from_slice(&valid[..cut]);
                }
                _ => {
                    let len = (next_u64() as usize) % 64;
                    for _ in 0..len {
                        wire.push((next_u64() & 0xFF) as u8);
                    }
                }
            }
            let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
            let (mut client, (mut server, _)) = (client.unwrap(), accepted.unwrap());
            let writer = tokio::spawn(async move {
                if i < 5 {
                    for b in &wire {
                        if client.write_all(&[*b]).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = client.write_all(&wire).await;
                }
                let _ = client.shutdown().await;
            });
            let mut prefix = BytesMut::new();
            let _ = read_sni(&mut server, &mut prefix, 16384).await;
            let _ = writer.await;
        }
    }

    #[tokio::test]
    async fn passive_circuit_breaker_skips_dead_upstream_and_recovers_after_cooldown() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = live.accept().await.unwrap();
                let mut buf = [0u8; 4];
                sock.read_exact(&mut buf).await.unwrap();
                sock.write_all(b"live").await.unwrap();
            }
        });

        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                upstreams: vec![dead_addr.to_string(), live_addr.to_string()],
                fail_duration_secs: Some(1),
                max_fails: 1,
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let route = &proxy.routes[0];
        let (mut s1, target1) = proxy.connect_upstream(route, None).await.unwrap();
        assert_eq!(target1.to_string(), live_addr.to_string());
        assert!(
            !route.upstreams[0].is_healthy(proxy.elapsed_ms()),
            "dead upstream should enter passive cooldown after max_fails=1"
        );
        s1.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        s1.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"live");
        drop(s1);

        for _ in 0..2 {
            let (mut s, target) = proxy.connect_upstream(route, None).await.unwrap();
            assert_eq!(target.to_string(), live_addr.to_string());
            s.write_all(b"ping").await.unwrap();
            s.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"live");
        }

        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(route.upstreams[0].is_healthy(proxy.elapsed_ms()));

        let future_until = proxy.elapsed_ms() + 60_000;
        for u in &route.upstreams {
            u.unhealthy_until_ms.store(future_until, Ordering::Relaxed);
        }
        let (mut s_recover, target_recover) = proxy.connect_upstream(route, None).await.unwrap();
        assert_eq!(target_recover.to_string(), live_addr.to_string());
        assert!(
            route.upstreams[1].is_healthy(proxy.elapsed_ms()),
            "successful connect must clear cooldown"
        );
        s_recover.write_all(b"ping").await.unwrap();
        s_recover.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"live");

        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn active_health_checks_track_upstream_availability_and_stop_on_cancel() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let live_accept = tokio::spawn(async move {
            loop {
                if live.accept().await.is_err() {
                    break;
                }
            }
        });

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::Tcp,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![crate::config::StreamRouteConfig {
                    upstreams: vec![dead_addr.to_string(), live_addr.to_string()],
                    health_interval_secs: Some(1),
                    health_timeout_secs: Some(1),
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 5,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap(),
        );

        let cancel = CancellationToken::new();
        proxy.spawn_health_checks(&cancel);

        let deadline = Instant::now() + Duration::from_secs(3);
        while proxy.routes[0].upstreams[0]
            .active_healthy
            .load(Ordering::Relaxed)
        {
            assert!(
                Instant::now() < deadline,
                "active health check did not mark dead upstream unhealthy"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            proxy.routes[0].upstreams[1]
                .active_healthy
                .load(Ordering::Relaxed)
        );

        cancel.cancel();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&proxy) > 1 {
            assert!(
                Instant::now() < deadline,
                "health check task did not exit on cancellation"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        live_accept.abort();
    }

    #[tokio::test]
    async fn active_health_checks_probe_upstreams_concurrently() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let live_accept = tokio::spawn(async move {
            loop {
                if live.accept().await.is_err() {
                    break;
                }
            }
        });

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::Tcp,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![crate::config::StreamRouteConfig {
                    upstreams: vec![dead_addr.to_string(), live_addr.to_string()],
                    health_interval_secs: Some(1),
                    health_timeout_secs: Some(1),
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 5,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap(),
        );
        proxy.routes[0].upstreams[1]
            .active_healthy
            .store(false, Ordering::Relaxed);

        let cancel = CancellationToken::new();
        proxy.spawn_health_checks(&cancel);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !proxy.routes[0].upstreams[1]
            .active_healthy
            .load(Ordering::Relaxed)
        {
            assert!(
                Instant::now() < deadline,
                "concurrent health probe did not restore healthy upstream"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cancel.cancel();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&proxy) > 1 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        live_accept.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_pipe_pool_closes_fds_when_all_relays_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c1, a1) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut client, (mut downstream, _)) = (c1.unwrap(), a1.unwrap());
        let (c2, a2) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut backend, (mut upstream, _)) = (c2.unwrap(), a2.unwrap());

        let relay = tokio::spawn(async move {
            copy_bidirectional_idle(&mut downstream, &mut upstream, Some(Duration::from_secs(3)))
                .await
        });

        // Transfer 256 KiB (> 8 * 16 KiB) to ensure adaptive promotion to `linux_splice` runs.
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let sender = tokio::spawn(async move {
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut buf = Vec::with_capacity(expected.len());
        backend.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, expected);
        backend.shutdown().await.unwrap();
        sender.await.unwrap();
        relay.await.unwrap().unwrap();

        if linux_splice::active_relays() == 0 {
            assert_eq!(
                linux_splice::pool_len(),
                0,
                "splice pipe pool must release all FDs once all relays close"
            );
        }
    }

    #[tokio::test]
    async fn tls_passthrough_serve_socket_with_drain_exits_on_cancelled_drain() {
        let proxy = StreamProxy::new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("*".to_owned()),
                upstreams: vec!["127.0.0.1:9".to_owned()],
                proxy_protocol: None,
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 30,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (_client, (server, peer)) = (client.unwrap(), accepted.unwrap());

        let drain = CancellationToken::new();
        let drain_trigger = drain.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drain_trigger.cancel();
        });

        let started = Instant::now();
        let res = proxy
            .serve_socket_with_drain(server, Some(peer.ip()), None, &drain)
            .await;
        assert!(res.is_ok());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "serve_socket_with_drain did not exit promptly on drain cancellation"
        );
    }

    #[test]
    fn layer4_remote_ip_routing_priority_for_tcp_and_tls_passthrough() {
        let temp_dir = std::env::temp_dir().join(format!(
            "raddy-stream-ip-routes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let cidr_file = temp_dir.join("mobile.cidr");
        std::fs::write(
            &cidr_file,
            "# Mobile CIDRs\n100.64.0.0/10\n2001:db8:cafe::/48\n",
        )
        .unwrap();

        // TLS passthrough: IP-filtered exact route beats unconditional exact even if declared later,
        // and declared order among multiple IP routes for same SNI is preserved.
        let tls_proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.com".to_owned()),
                    upstreams: vec!["127.0.0.1:1001".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.com".to_owned()),
                    remote_ip: vec!["10.1.0.0/16".to_owned()],
                    upstreams: vec!["127.0.0.1:1002".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.com".to_owned()),
                    remote_ip: vec!["10.0.0.0/8".to_owned()],
                    remote_ip_file: vec![cidr_file.clone()],
                    upstreams: vec!["127.0.0.1:1003".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("*.example.com".to_owned()),
                    remote_ip: vec!["198.51.100.0/24".to_owned()],
                    upstreams: vec!["127.0.0.1:1004".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    upstreams: vec!["127.0.0.1:1005".to_owned()],
                    ..Default::default()
                },
            ],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        // Overlapping IP routes on same SNI pick the first declared matching route (1002).
        assert_eq!(
            tls_proxy.route_index(Some("app.example.com"), Some("10.1.2.3".parse().unwrap())),
            Some(1)
        );
        // IPv4-mapped IPv6 canonicalizes to IPv4 and matches 10.1.0.0/16 (1002).
        assert_eq!(
            tls_proxy.route_index(
                Some("app.example.com"),
                Some("::ffff:10.1.2.3".parse().unwrap())
            ),
            Some(1)
        );
        // File-loaded IPv4 and IPv6 CIDRs match route 2 (1003).
        assert_eq!(
            tls_proxy.route_index(Some("app.example.com"), Some("100.64.5.6".parse().unwrap())),
            Some(2)
        );
        assert_eq!(
            tls_proxy.route_index(
                Some("app.example.com"),
                Some("2001:db8:cafe::1".parse().unwrap())
            ),
            Some(2)
        );
        // Non-matching IP on exact SNI falls back to unconditional exact route (1001).
        assert_eq!(
            tls_proxy.route_index(
                Some("app.example.com"),
                Some("203.0.113.9".parse().unwrap())
            ),
            Some(0)
        );
        // Wildcard SNI with IP filter matches matching IP (1004), non-matching falls through to `*` (1005).
        assert_eq!(
            tls_proxy.route_index(
                Some("sub.example.com"),
                Some("198.51.100.7".parse().unwrap())
            ),
            Some(3)
        );
        assert_eq!(
            tls_proxy.route_index(
                Some("sub.example.com"),
                Some("203.0.113.9".parse().unwrap())
            ),
            Some(4)
        );

        // TCP mode: IP-filtered routes beat unconditional catch-all, and no catch-all returns None.
        let tcp_proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9444".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![
                crate::config::StreamRouteConfig {
                    upstreams: vec!["127.0.0.1:2001".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    remote_ip_file: vec![cidr_file.clone()],
                    upstreams: vec!["127.0.0.1:2002".to_owned()],
                    ..Default::default()
                },
            ],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();
        assert_eq!(
            tcp_proxy.route_index(None, Some("100.64.1.1".parse().unwrap())),
            Some(1)
        );
        assert_eq!(
            tcp_proxy.route_index(None, Some("203.0.113.1".parse().unwrap())),
            Some(0)
        );

        let tcp_ip_only = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9445".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                remote_ip: vec!["198.51.100.0/24".to_owned()],
                upstreams: vec!["127.0.0.1:2003".to_owned()],
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();
        assert_eq!(
            tcp_ip_only.route_index(None, Some("198.51.100.42".parse().unwrap())),
            Some(0)
        );
        assert_eq!(
            tcp_ip_only.route_index(None, Some("203.0.113.1".parse().unwrap())),
            None
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_tls_passthrough_proxy_protocol_v2_and_mixed_failover() {
        use tokio::net::UnixListener;

        let temp_dir = PathBuf::from("/tmp").join(format!(
            "raddy-u1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let sock_path = temp_dir.join("xray.sock");
        let dead_sock_path = temp_dir.join("missing.sock");
        let unix_listener = UnixListener::bind(&sock_path).unwrap();

        let hello_body =
            build_client_hello_with_extensions(&sni_extension_bytes(b"unix.example.com"));
        let mut hello_wire = vec![22, 3, 1];
        hello_wire.extend_from_slice(&(hello_body.len() as u16).to_be_bytes());
        hello_wire.extend_from_slice(&hello_body);

        let expected_wire = hello_wire.clone();
        let expected_addresses = Addresses {
            source: "198.51.100.25:54321".parse().unwrap(),
            destination: "203.0.113.10:443".parse().unwrap(),
        };
        let expected_pp_v2 = proxy_protocol::encode(Version::V2, Some(expected_addresses));
        let expected_pp_len = expected_pp_v2.as_slice().len();
        let expected_pp_bytes = expected_pp_v2.as_slice().to_vec();

        let backend = tokio::spawn(async move {
            let (mut sock, _) = unix_listener.accept().await.unwrap();
            let mut preface = vec![0u8; expected_pp_len + expected_wire.len()];
            sock.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface[..expected_pp_len], expected_pp_bytes.as_slice());
            assert_eq!(&preface[expected_pp_len..], expected_wire.as_slice());
            let mut body = [0u8; 9];
            sock.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"from-edge");
            sock.write_all(b"from-unix").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // Dead TCP + dead Unix fail over cleanly to live Unix socket!
        let dead_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_tcp_addr = dead_tcp.local_addr().unwrap();
        drop(dead_tcp);

        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("unix.example.com".to_owned()),
                remote_ip: vec!["198.51.100.0/24".to_owned()],
                upstreams: vec![
                    dead_tcp_addr.to_string(),
                    format!("unix/{}", dead_sock_path.display()),
                    format!("unix/{}", sock_path.display()),
                ],
                proxy_protocol: Some(Version::V2),
                ..Default::default()
            }],
            connect_timeout_secs: 3,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = frontend.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (mut client, (downstream, _)) = (client.unwrap(), accepted.unwrap());

        // Pass PROXY protocol source IP (198.51.100.25) so remote_ip matches even over 127.0.0.1!
        let relay = tokio::spawn(async move {
            proxy
                .serve_socket_with_addresses(downstream, Some(expected_addresses))
                .await
        });

        client.write_all(&hello_wire).await.unwrap();
        client.write_all(b"from-edge").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"from-unix");

        backend.await.unwrap();
        relay.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_tcp_relay_handles_backpressure_and_half_close() {
        use tokio::net::UnixListener;

        let temp_dir = PathBuf::from("/tmp").join(format!(
            "raddy-u2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let sock_path = temp_dir.join("echo.sock");
        let unix_listener = UnixListener::bind(&sock_path).unwrap();

        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let expected_payload = payload.clone();
        let backend = tokio::spawn(async move {
            let (mut sock, _) = unix_listener.accept().await.unwrap();
            let mut received = Vec::with_capacity(expected_payload.len());
            let mut chunk = [0u8; 4096];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(received, expected_payload);
            sock.write_all(b"unix-done").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                upstreams: vec![format!("unix:{}", sock_path.display())],
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = frontend.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (mut client, (downstream, _)) = (client.unwrap(), accepted.unwrap());

        let relay = tokio::spawn(async move { proxy.serve_socket(downstream).await });
        timeout(Duration::from_secs(10), async {
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut ack = Vec::new();
            client.read_to_end(&mut ack).await.unwrap();
            assert_eq!(ack, b"unix-done");
        })
        .await
        .unwrap();

        backend.await.unwrap();
        relay.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn idle_tick_schedule_disables_timeout_when_none_or_zero() {
        assert_eq!(idle_tick_schedule(None), (Duration::from_secs(60), 0));
        assert_eq!(
            idle_tick_schedule(Some(Duration::ZERO)),
            (Duration::from_secs(60), 0)
        );
        assert_eq!(
            idle_tick_schedule(Some(Duration::from_secs(300))),
            (Duration::from_secs(75), 4)
        );
    }

    #[tokio::test]
    async fn idle_timeout_disabled_survives_maintenance_ticks_and_writes_preface() {
        // 1. Direct BiCopy with max_quiet_ticks = 0 and fast 20ms maintenance tick:
        //    must flush byte metrics during idle without ever returning TimedOut.
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = frontend.local_addr().unwrap();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let back_addr = backend.local_addr().unwrap();

        let (client, accepted_front) =
            tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (mut client, (mut downstream, _)) = (client.unwrap(), accepted_front.unwrap());
        let (upstream, accepted_back) =
            tokio::join!(TcpStream::connect(back_addr), backend.accept());
        let (mut upstream, (mut backend_sock, _)) = (upstream.unwrap(), accepted_back.unwrap());

        let metrics = crate::metrics::global();
        let bytes_in_before = metrics.total_stream_bytes_in.load(Ordering::Relaxed);
        let relay = tokio::spawn(async move {
            let tick = Duration::from_millis(20);
            let sleep = tokio::time::sleep(tick);
            tokio::pin!(sleep);
            BiCopy {
                client: &mut downstream,
                upstream: &mut upstream,
                c2u: Direction::new(),
                u2c: Direction::new(),
                bytes_in: 0,
                bytes_out: 0,
                route_metrics: None,
                tick,
                max_quiet_ticks: 0,
                quiet_ticks: 0,
                activity: false,
                sleep,
            }
            .await
        });

        client.write_all(b"hello-idle").await.unwrap();
        let mut received = [0u8; 10];
        backend_sock.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hello-idle");

        // Wait through >5 quiet maintenance ticks; connection must stay open AND flush metrics.
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert!(
            metrics.total_stream_bytes_in.load(Ordering::Relaxed) >= bytes_in_before + 10,
            "maintenance tick must flush stream byte metrics even with idle_timeout disabled"
        );

        backend_sock.write_all(b"still-alive").await.unwrap();
        let mut reply = [0u8; 11];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"still-alive");

        client.shutdown().await.unwrap();
        backend_sock.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();

        // 2. End-to-end StreamProxy with idle_timeout_secs = 0 and a TLS ClientHello preface:
        //    preface write must NOT time out on Duration::ZERO and tunnel relays cleanly.
        let tls_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_back_addr = tls_backend.local_addr().unwrap();

        let hello_body =
            build_client_hello_with_extensions(&sni_extension_bytes(b"longlived.example.com"));
        let mut hello_wire = vec![22, 3, 1];
        hello_wire.extend_from_slice(&(hello_body.len() as u16).to_be_bytes());
        hello_wire.extend_from_slice(&hello_body);
        let expected_wire = hello_wire.clone();

        let tls_backend_task = tokio::spawn(async move {
            let (mut sock, _) = tls_backend.accept().await.unwrap();
            let mut preface = vec![0u8; expected_wire.len()];
            sock.read_exact(&mut preface).await.unwrap();
            assert_eq!(preface, expected_wire);
            let mut body = [0u8; 4];
            sock.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"ping");
            sock.write_all(b"pong").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("longlived.example.com".to_owned()),
                upstreams: vec![tls_back_addr.to_string()],
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 0,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let tls_frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_front_addr = tls_frontend.local_addr().unwrap();
        let (tls_client, tls_accepted) =
            tokio::join!(TcpStream::connect(tls_front_addr), tls_frontend.accept());
        let (mut tls_client, (tls_downstream, _)) = (tls_client.unwrap(), tls_accepted.unwrap());

        let tls_relay = tokio::spawn(async move { proxy.serve_socket(tls_downstream).await });
        tls_client.write_all(&hello_wire).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tls_client.write_all(b"ping").await.unwrap();
        tls_client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        tls_client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pong");

        tls_backend_task.await.unwrap();
        tls_relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ip_allowlisted_tls_passthrough_rejects_non_matching_ip_immediately() {
        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("*".to_owned()),
                remote_ip: vec!["198.51.100.0/24".to_owned()],
                upstreams: vec!["127.0.0.1:9".to_owned()],
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 30,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = frontend.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (_client, (downstream, _)) = (client.unwrap(), accepted.unwrap());

        // Client sends zero bytes; rejection must happen immediately without waiting 30s.
        let started = Instant::now();
        let result = timeout(Duration::from_secs(1), proxy.serve_socket(downstream))
            .await
            .expect("non-matching IP must not wait for handshake_timeout");
        assert!(
            result.is_err(),
            "non-matching IP must be rejected with no route error"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "expected immediate IP rejection, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn dns_cache_conditional_invalidate_preserves_freshly_refreshed_entry() {
        let cache = DnsCache::default();
        let old_ips: Arc<[IpAddr]> = Arc::from([IpAddr::from([198, 51, 100, 1])]);
        let fresh_ips: Arc<[IpAddr]> = Arc::from([IpAddr::from([198, 51, 100, 2])]);

        cache.insert(
            "origin.raddy.test",
            old_ips.clone(),
            Duration::from_secs(60),
        );
        cache.insert(
            "origin.raddy.test",
            fresh_ips.clone(),
            Duration::from_secs(60),
        );

        // Stale task failing on old_ips must NOT evict fresh_ips.
        cache.invalidate("ORIGIN.RADDY.TEST", Some(&old_ips));
        let (cached, _) = cache
            .get_cached("origin.raddy.test")
            .expect("fresh entry must remain cached");
        assert!(Arc::ptr_eq(&cached, &fresh_ips));

        // Invalidating with the matching Arc evicts it cleanly.
        cache.invalidate("origin.raddy.test", Some(&fresh_ips));
        assert!(cache.get_cached("origin.raddy.test").is_none());
    }

    #[tokio::test]
    async fn connect_upstream_handles_concurrent_health_recovery_without_underflow() {
        let dead1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead1_addr = dead1.local_addr().unwrap();
        drop(dead1);
        let dead2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead2_addr = dead2.local_addr().unwrap();
        drop(dead2);
        let dead3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead3_addr = dead3.local_addr().unwrap();
        drop(dead3);
        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let live_task =
            tokio::spawn(async move { while let Ok((_sock, _)) = live.accept().await {} });

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::Tcp,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![crate::config::StreamRouteConfig {
                    upstreams: vec![
                        dead1_addr.to_string(),
                        dead2_addr.to_string(),
                        dead3_addr.to_string(),
                        live_addr.to_string(),
                    ],
                    max_fails: 1,
                    fail_duration_secs: Some(60),
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 5,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap(),
        );

        let flipper_proxy = proxy.clone();
        let stop = CancellationToken::new();
        let flipper_stop = stop.clone();
        let flipper = tokio::spawn(async move {
            while !flipper_stop.is_cancelled() {
                for upstream in &flipper_proxy.routes[0].upstreams[1..] {
                    upstream.record_success(false);
                }
                tokio::task::yield_now().await;
            }
        });

        for _ in 0..32 {
            let now_ms = proxy.elapsed_ms();
            for upstream in &proxy.routes[0].upstreams[1..] {
                upstream.record_failure(1, Some(Duration::from_secs(60)), now_ms);
            }
            let route = &proxy.routes[0];
            let (_stream, target) = proxy.connect_upstream(route, None).await.unwrap();
            assert_eq!(target.to_string(), live_addr.to_string());
        }

        stop.cancel();
        flipper.await.unwrap();
        live_task.abort();
    }

    #[tokio::test]
    async fn xhttp_probe_rejects_502_and_honors_expected_statuses() {
        assert!(xhttp_status_acceptable(b"HTTP/1.1 200 OK\r\n\r\n", &[]));
        assert!(xhttp_status_acceptable(
            b"HTTP/1.1 204 No Content\r\n\r\n",
            &[]
        ));
        assert!(!xhttp_status_acceptable(
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            &[]
        ));
        assert!(!xhttp_status_acceptable(
            b"HTTP/1.1 404 Not Found\r\n\r\n",
            &[]
        ));
        assert!(xhttp_status_acceptable(
            b"HTTP/1.1 404 Not Found\r\n\r\n",
            &[200, 404]
        ));
        assert!(!xhttp_status_acceptable(b"NOT_HTTP", &[]));

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for status in ["502 Bad Gateway", "200 OK"] {
                let Ok((mut s, _)) = srv.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 256];
                let _ = s.read(&mut req_buf).await;
                let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let target = UpstreamTarget::Addr(addr);
        let dns = DnsCache::default();
        assert!(
            !probe_stream_upstream(
                &target,
                &dns,
                Duration::from_secs(2),
                None,
                StreamHealthCheckType::Xhttp,
                false,
                None,
                "/healthz",
                &[],
            )
            .await
        );
        assert!(
            probe_stream_upstream(
                &target,
                &dns,
                Duration::from_secs(2),
                None,
                StreamHealthCheckType::Xhttp,
                false,
                None,
                "/healthz",
                &[],
            )
            .await
        );
        task.abort();
    }

    #[tokio::test]
    async fn lowest_latency_spreads_concurrent_tunnels_across_comparable_healthy_backends() {
        let b1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = b1.local_addr().unwrap();
        let a2 = b2.local_addr().unwrap();
        let t1 = tokio::spawn(async move { while let Ok((_s, _)) = b1.accept().await {} });
        let t2 = tokio::spawn(async move { while let Ok((_s, _)) = b2.accept().await {} });

        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                upstreams: vec![a1.to_string(), a2.to_string()],
                lb_policy: StreamLbPolicy::LowestLatency,
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        proxy.routes[0].upstreams[0]
            .ewma_latency_us
            .store(1_000, Ordering::Relaxed);
        proxy.routes[0].upstreams[1]
            .ewma_latency_us
            .store(2_000, Ordering::Relaxed);

        let route = &proxy.routes[0];
        let (_s1, u1) = proxy.connect_upstream(route, None).await.unwrap();
        u1.active_conns.fetch_add(1, Ordering::Relaxed);
        let (_s2, u2) = proxy.connect_upstream(route, None).await.unwrap();
        assert_ne!(u1.target.to_string(), u2.target.to_string());
        u1.active_conns.fetch_sub(1, Ordering::Relaxed);

        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn bridge_probe_drained_backend_stays_unhealthy_on_fallback_tcp_connect() {
        let b1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = b1.local_addr().unwrap();
        let a2 = b2.local_addr().unwrap();
        let t1 = tokio::spawn(async move { while let Ok((_s, _)) = b1.accept().await {} });
        let t2 = tokio::spawn(async move { while let Ok((_s, _)) = b2.accept().await {} });

        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                upstreams: vec![a1.to_string(), a2.to_string()],
                bridge_probe: crate::bridge_probe::BridgeProbeConfig {
                    enabled: true,
                    sni: "bridge.example.test".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let route = &proxy.routes[0];
        // Simulate bridge_probe draining both backends (e.g., TSPU 20KB stall while TCP port still accepts).
        route.upstreams[0]
            .bridge_probe_healthy
            .store(false, Ordering::Release);
        route.upstreams[1]
            .bridge_probe_healthy
            .store(false, Ordering::Release);

        // Fallback TCP connect succeeds, and neither record_success nor active health probes may override bridge_probe_healthy.
        let (_s, picked) = proxy.connect_upstream(route, None).await.unwrap();
        assert!(
            !picked.bridge_probe_healthy.load(Ordering::Acquire),
            "bridge_probe-drained backend must stay bridge_probe_healthy == false across fallback TCP connect"
        );
        assert!(!route.upstreams[0].is_healthy(proxy.elapsed_ms()));
        assert!(!route.upstreams[1].is_healthy(proxy.elapsed_ms()));
        // MED-23: Passing an active TCP probe must not flip a bridge_probe-unhealthy upstream back to healthy.
        route.upstreams[0].record_probe_result(true, None, 1, 1);
        assert!(route.upstreams[0].active_healthy.load(Ordering::Acquire));
        assert!(!route.upstreams[0].is_healthy(proxy.elapsed_ms()));

        // Same invariant holds when StreamRoute uses active xhttp health_interval_secs.
        let xhttp_proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![crate::config::StreamRouteConfig {
                upstreams: vec![a1.to_string(), a2.to_string()],
                health_interval_secs: Some(30),
                health_check_type: StreamHealthCheckType::Xhttp,
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();
        let xroute = &xhttp_proxy.routes[0];
        xroute.upstreams[0]
            .active_healthy
            .store(false, Ordering::Release);
        xroute.upstreams[1]
            .active_healthy
            .store(false, Ordering::Release);
        let (_xs, xpicked) = xhttp_proxy.connect_upstream(xroute, None).await.unwrap();
        assert!(!xpicked.active_healthy.load(Ordering::Acquire));

        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn xhttp_health_probe_handles_split_status_line_segments() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await;
            sock.write_all(b"HTTP/1.1").await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            sock.write_all(b" 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            sock.flush().await.unwrap();
        });

        let dns_cache = DnsCache::default();
        let ok = probe_stream_upstream(
            &UpstreamTarget::Addr(addr),
            &dns_cache,
            Duration::from_secs(2),
            None,
            StreamHealthCheckType::Xhttp,
            false,
            None,
            "/xhttp",
            &[200],
        )
        .await;
        assert!(ok, "split HTTP status line must pass xhttp health probe");
        assert!(!xhttp_status_acceptable(b"HTTP/1.9 200 OK\r\n", &[200]));
        srv.abort();
    }

    fn test_self_signed_tls_pair(
        host: &str,
    ) -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        (
            tokio_rustls::TlsAcceptor::from(server_cfg),
            tokio_rustls::TlsConnector::from(client_cfg),
        )
    }

    #[tokio::test]
    async fn tls_relay_flushes_buffered_ciphertext_under_backpressure_without_deadlock() {
        const PAYLOAD_LEN: usize = 2 * 1024 * 1024;
        let (acceptor, connector) = test_self_signed_tls_pair("localhost");

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let _ = sock.set_nodelay(true);
            let mut req = [0u8; 8];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET /big");

            // Write 2 MiB keep-alive response WITHOUT closing or shutting down the socket.
            let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
            sock.write_all(&payload).await.unwrap();
            sock.flush().await.unwrap();

            // Wait for the client's follow-up keep-alive ping before replying and closing.
            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            sock.write_all(b"PONG").await.unwrap();
            sock.flush().await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (client_tcp, _) = relay_listener.accept().await.unwrap();
            let _ = client_tcp.set_nodelay(true);
            let _ = socket2::SockRef::from(&client_tcp).set_send_buffer_size(32 * 1024);
            let mut tls_srv = acceptor.accept(client_tcp).await.unwrap();
            let up_tcp = TcpStream::connect(upstream_addr).await.unwrap();
            let _ = up_tcp.set_nodelay(true);
            let mut up = RelayStream::Tcp(up_tcp);
            copy_bidirectional_tls_relay(
                &mut tls_srv,
                &mut up,
                Some(Duration::from_secs(10)),
                None,
            )
            .await
            .unwrap();
        });

        let client_fut = async {
            let client_tcp = TcpStream::connect(relay_addr).await.unwrap();
            let _ = client_tcp.set_nodelay(true);
            let _ = socket2::SockRef::from(&client_tcp).set_recv_buffer_size(32 * 1024);
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, client_tcp).await.unwrap();
            tls.write_all(b"GET /big").await.unwrap();
            tls.flush().await.unwrap();

            // Delay reading briefly so the relay hits TCP send-buffer backpressure while
            // upstream finishes writing and goes idle waiting for our keep-alive PING.
            sleep(Duration::from_millis(100)).await;

            let mut received = vec![0u8; PAYLOAD_LEN];
            tls.read_exact(&mut received).await.unwrap();
            assert_eq!(received[0], 0);
            assert_eq!(received[PAYLOAD_LEN - 1], ((PAYLOAD_LEN - 1) % 251) as u8);

            tls.write_all(b"PING").await.unwrap();
            tls.flush().await.unwrap();
            let mut pong = [0u8; 4];
            tls.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"PONG");
            tls.shutdown().await.unwrap();
        };

        timeout(Duration::from_secs(2), client_fut).await.expect(
            "C-01 regression: TLS relay deadlocked under backpressure on keep-alive stream",
        );
        upstream_task.await.unwrap();
        relay_task.await.unwrap();
    }

    #[tokio::test]
    async fn tls_terminate_omitted_sni_normalizes_to_catch_all_and_serves_traffic() {
        let (acceptor, connector) = test_self_signed_tls_pair("any.example.test");
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![crate::config::StreamRouteConfig {
                    sni: None,
                    upstreams: vec![backend_addr.to_string()],
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 5,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap()
            .with_tls_acceptor(acceptor),
        );

        assert_eq!(proxy.routes[0].sni.as_deref(), Some("*"));
        assert_eq!(proxy.route_index(Some("any.example.test"), None), Some(0));
        assert_eq!(proxy.route_index(None, None), Some(0));

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let proxy_task = {
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                proxy.serve_socket(sock).await.unwrap();
            })
        };

        {
            let tcp = TcpStream::connect(front_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("any.example.test").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(b"ping").await.unwrap();
            tls.flush().await.unwrap();
            let mut reply = Vec::new();
            tls.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
            tls.shutdown().await.unwrap();
        }

        backend_task.await.unwrap();
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn tls_terminate_xhttp_health_check_probes_plaintext_upstream_on_sni_route() {
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n > 0 && buf[..n].starts_with(b"GET /healthz HTTP/1.1\r\n") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![crate::config::StreamRouteConfig {
                    sni: Some("app.l4tls.test".to_owned()),
                    upstreams: vec![addr.to_string()],
                    health_interval_secs: Some(1),
                    health_timeout_secs: Some(2),
                    health_check_type: StreamHealthCheckType::Xhttp,
                    health_http_path: Some("/healthz".to_owned()),
                    health_rise: 1,
                    health_fall: 1,
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 5,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap(),
        );

        let upstream = &proxy.routes[0].upstreams[0];
        upstream.active_healthy.store(false, Ordering::Release);

        let cancel = CancellationToken::new();
        proxy.spawn_health_checks(&cancel);

        let deadline = Instant::now() + Duration::from_secs(3);
        while !upstream.active_healthy.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "H-03 regression: xhttp probe on SNI-routed TlsTerminate failed to mark plaintext upstream healthy"
            );
            sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(upstream.dial_errors.load(Ordering::Relaxed), 0);

        cancel.cancel();
        srv_task.abort();
    }

    #[test]
    fn route_specificity_ranks_ip_filtered_above_unconditional_same_sni() {
        let proxy = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsTerminate,
            certificates: Vec::new(),
            tls_alpn: Vec::new(),
            routes: vec![
                crate::config::StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    upstreams: vec!["127.0.0.1:8080".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("*".to_owned()),
                    remote_ip: vec!["10.0.0.0/8".to_owned()],
                    upstreams: vec!["127.0.0.1:8080".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("*.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:8080".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("*.example.test".to_owned()),
                    remote_ip: vec!["10.0.0.0/8".to_owned()],
                    upstreams: vec!["127.0.0.1:8080".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:8080".to_owned()],
                    ..Default::default()
                },
                crate::config::StreamRouteConfig {
                    sni: Some("app.example.test".to_owned()),
                    remote_ip: vec!["10.0.0.0/8".to_owned()],
                    upstreams: vec!["127.0.0.1:8080".to_owned()],
                    ..Default::default()
                },
            ],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        })
        .unwrap();

        let specs: Vec<u8> = (0..6).map(|i| proxy.route_specificity(i)).collect();
        assert_eq!(specs, vec![0, 1, 2, 3, 4, 5]);
    }

    #[tokio::test]
    async fn tls_terminate_peeked_route_uses_single_handshake_timeout_budget() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["slow.example.test".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let sni = rustls::pki_types::ServerName::try_from("slow.example.test").unwrap();
        let mut client_conn = rustls::ClientConnection::new(client_cfg, sni).unwrap();
        let mut hello_bytes = Vec::new();
        client_conn.write_tls(&mut hello_bytes).unwrap();

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![
                    crate::config::StreamRouteConfig {
                        sni: Some("slow.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:1".to_owned()],
                        ..Default::default()
                    },
                    crate::config::StreamRouteConfig {
                        sni: Some("other.example.test".to_owned()),
                        upstreams: vec!["127.0.0.1:1".to_owned()],
                        ..Default::default()
                    },
                ],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 1,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap()
            .with_tls_acceptor(acceptor),
        );

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(front_addr), front.accept());
        let (mut client, (server_sock, _)) = (client_res.unwrap(), accept_res.unwrap());

        let started = Instant::now();
        let serve_task = tokio::spawn(async move { proxy.serve_socket(server_sock).await });

        // Wait 600ms, then send a valid TLS 1.3 ClientHello and stall without completing
        // the handshake; total timeout must be 1x handshake_timeout_secs (1s), not 2x (2s).
        sleep(Duration::from_millis(600)).await;
        client.write_all(&hello_bytes).await.unwrap();
        client.flush().await.unwrap();

        let err = serve_task
            .await
            .unwrap()
            .expect_err("stalled TLS handshake should time out");
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err:#}"
        );
        assert!(
            elapsed < Duration::from_millis(1450),
            "L-01 regression: expected single 1s handshake budget, elapsed {elapsed:?}"
        );
        drop(client);
    }

    #[tokio::test]
    async fn live_open_tls_passthrough_and_tls_terminate_flush_up_down_bytes_in_real_time() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["speed.example.test".to_owned()])
            .expect("generate test cert");
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
        );
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .expect("server tls config"),
        );
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        // 1. Test `tls://` `TlsPassthrough` with default 300s `idle_timeout` (`tick = 75s`)
        //    and asymmetric payload sizes (> 256 KiB to exercise `linux_splice` promotion too).
        let tls_backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_backend_addr = tls_backend_listener.local_addr().unwrap();
        let backend_acceptor = tokio_rustls::TlsAcceptor::from(server_cfg.clone());

        let up_len: usize = 192 * 1024;
        let down_len: usize = 384 * 1024;

        let backend_task = tokio::spawn(async move {
            let (sock, _) = tls_backend_listener.accept().await.unwrap();
            let mut tls_srv = backend_acceptor.accept(sock).await.unwrap();
            let mut up_buf = vec![0u8; up_len];
            tls_srv.read_exact(&mut up_buf).await.unwrap();
            assert!(up_buf.iter().all(|&b| b == 0xA5));
            let down_payload = vec![0x5A; down_len];
            tls_srv.write_all(&down_payload).await.unwrap();
            tls_srv.flush().await.unwrap();
            // Keep backend connection open until test finishes!
            sleep(Duration::from_secs(5)).await;
        });

        let pass_proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:9443".parse().unwrap(),
                mode: StreamMode::TlsPassthrough,
                routes: vec![crate::config::StreamRouteConfig {
                    sni: Some("speed.example.test".to_owned()),
                    upstreams: vec![tls_backend_addr.to_string()],
                    ..Default::default()
                }],
                idle_timeout_secs: 300,
                ..Default::default()
            })
            .unwrap(),
        );
        let pass_route_metrics = Arc::clone(&pass_proxy.routes[0].metrics);

        let pass_front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pass_front_addr = pass_front.local_addr().unwrap();
        let pass_proxy_clone = Arc::clone(&pass_proxy);
        let pass_serve = tokio::spawn(async move {
            let (sock, _) = pass_front.accept().await.unwrap();
            let _ = pass_proxy_clone.serve_socket(sock).await;
        });

        let tcp_cli = TcpStream::connect(pass_front_addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_cfg.clone());
        let server_name = rustls::pki_types::ServerName::try_from("speed.example.test").unwrap();
        let mut tls_cli = connector
            .connect(server_name.clone(), tcp_cli)
            .await
            .unwrap();
        tls_cli.write_all(&vec![0xA5; up_len]).await.unwrap();
        tls_cli.flush().await.unwrap();
        let mut rx_down = vec![0u8; down_len];
        tls_cli.read_exact(&mut rx_down).await.unwrap();
        assert!(rx_down.iter().all(|&b| b == 0x5A));

        // Give relay task a brief scheduling turn while keeping the tunnel OPEN.
        sleep(Duration::from_millis(25)).await;
        let pass_in = pass_route_metrics.bytes_in.load(Ordering::Relaxed);
        let pass_out = pass_route_metrics.bytes_out.load(Ordering::Relaxed);
        assert!(
            pass_in >= up_len as u64,
            "open tls:// passthrough must flush upload bytes immediately (got {pass_in}, expected >= {up_len})"
        );
        assert!(
            pass_out >= down_len as u64,
            "open tls:// passthrough must flush download bytes immediately (got {pass_out}, expected >= {down_len})"
        );

        drop(tls_cli);
        backend_task.abort();
        pass_serve.abort();

        // 2. Test `tls://` `TlsTerminate` while connection stays OPEN with `idle_timeout = 300s`.
        let raw_backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_backend_addr = raw_backend_listener.local_addr().unwrap();
        let raw_backend_task = tokio::spawn(async move {
            let (mut sock, _) = raw_backend_listener.accept().await.unwrap();
            let mut up_buf = vec![0u8; up_len];
            sock.read_exact(&mut up_buf).await.unwrap();
            sock.write_all(&vec![0x3C; down_len]).await.unwrap();
            sock.flush().await.unwrap();
            sleep(Duration::from_secs(5)).await;
        });

        let term_proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:9444".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                routes: vec![crate::config::StreamRouteConfig {
                    sni: Some("speed.example.test".to_owned()),
                    upstreams: vec![raw_backend_addr.to_string()],
                    ..Default::default()
                }],
                idle_timeout_secs: 300,
                ..Default::default()
            })
            .unwrap()
            .with_tls_acceptor(tokio_rustls::TlsAcceptor::from(server_cfg)),
        );
        let term_route_metrics = Arc::clone(&term_proxy.routes[0].metrics);

        let term_front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let term_front_addr = term_front.local_addr().unwrap();
        let term_proxy_clone = Arc::clone(&term_proxy);
        let term_serve = tokio::spawn(async move {
            let (sock, _) = term_front.accept().await.unwrap();
            let _ = term_proxy_clone.serve_socket(sock).await;
        });

        let tcp_cli2 = TcpStream::connect(term_front_addr).await.unwrap();
        let connector2 = tokio_rustls::TlsConnector::from(client_cfg);
        let mut tls_cli2 = connector2.connect(server_name, tcp_cli2).await.unwrap();
        tls_cli2.write_all(&vec![0x11; up_len]).await.unwrap();
        tls_cli2.flush().await.unwrap();
        let mut rx_down2 = vec![0u8; down_len];
        tls_cli2.read_exact(&mut rx_down2).await.unwrap();
        assert!(rx_down2.iter().all(|&b| b == 0x3C));

        sleep(Duration::from_millis(25)).await;
        assert_eq!(
            term_route_metrics.bytes_in.load(Ordering::Relaxed),
            up_len as u64,
            "open tls:// terminate must flush exact upload bytes immediately"
        );
        assert_eq!(
            term_route_metrics.bytes_out.load(Ordering::Relaxed),
            down_len as u64,
            "open tls:// terminate must flush exact download bytes immediately"
        );

        drop(tls_cli2);
        raw_backend_task.abort();
        term_serve.abort();
    }

    #[tokio::test]
    async fn active_health_checks_write_proxy_protocol_local_and_unknown_headers() {
        // Backend strictly requires a PROXY protocol v2 LOCAL (or v1 UNKNOWN) header before HTTP.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(parsed) = proxy_protocol::read(&mut sock).await else {
                        return;
                    };
                    if parsed.is_some() {
                        return;
                    }
                    let mut req = [0u8; 256];
                    let n = sock.read(&mut req).await.unwrap_or(0);
                    if n > 0 && req[..n].starts_with(b"GET /pp-health HTTP/1.1\r\n") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let dns = DnsCache::default();
        let target = UpstreamTarget::Addr(addr);

        // Without PROXY header -> rejected by accept-proxy upstream
        assert!(
            !probe_stream_upstream(
                &target,
                &dns,
                Duration::from_secs(2),
                None,
                StreamHealthCheckType::Xhttp,
                false,
                None,
                "/pp-health",
                &[200],
            )
            .await
        );

        // With PROXY v2 LOCAL header -> succeeds!
        assert!(
            probe_stream_upstream(
                &target,
                &dns,
                Duration::from_secs(2),
                Some(Version::V2),
                StreamHealthCheckType::Xhttp,
                false,
                None,
                "/pp-health",
                &[200],
            )
            .await
        );

        // With PROXY v1 UNKNOWN header via spawn_health_checks -> marks route upstream healthy!
        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::Tcp,
                routes: vec![crate::config::StreamRouteConfig {
                    upstreams: vec![addr.to_string()],
                    proxy_protocol: Some(Version::V1),
                    health_interval_secs: Some(1),
                    health_timeout_secs: Some(2),
                    health_check_type: StreamHealthCheckType::Xhttp,
                    health_http_path: Some("/pp-health".to_owned()),
                    health_rise: 1,
                    health_fall: 1,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap(),
        );
        let upstream = &proxy.routes[0].upstreams[0];
        upstream.active_healthy.store(false, Ordering::Release);
        let cancel = CancellationToken::new();
        proxy.spawn_health_checks(&cancel);

        let deadline = Instant::now() + Duration::from_secs(3);
        while !upstream.active_healthy.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "M-26 regression: proxy_protocol upstream stayed unhealthy under active health check"
            );
            sleep(Duration::from_millis(25)).await;
        }
        cancel.cancel();
        srv.abort();
    }

    #[tokio::test]
    async fn tls_passthrough_xhttp_health_check_always_uses_tls_and_derives_wildcard_or_fallback_sni()
     {
        let ip_target = UpstreamTarget::Addr("127.0.0.1:8443".parse().unwrap());
        let matching_host_target = UpstreamTarget::Host("app.example.com".to_owned(), 8443);
        let nonmatching_host_target = UpstreamTarget::Host("backend.internal".to_owned(), 8443);

        assert_eq!(
            derive_passthrough_probe_sni(Some("app.example.test"), &ip_target).as_deref(),
            Some("app.example.test")
        );
        assert_eq!(
            derive_passthrough_probe_sni(Some("*.example.com"), &matching_host_target).as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            derive_passthrough_probe_sni(Some("*.example.com"), &ip_target).as_deref(),
            Some("healthcheck.example.com")
        );
        assert_eq!(
            derive_passthrough_probe_sni(Some("*.example.com"), &nonmatching_host_target)
                .as_deref(),
            Some("healthcheck.example.com")
        );
        assert_eq!(derive_passthrough_probe_sni(Some("*"), &ip_target), None);
        assert_eq!(
            resolve_probe_sni(
                None,
                &UpstreamTarget::Host("edge.example.test".to_owned(), 8443)
            ),
            "edge.example.test"
        );
        assert_eq!(resolve_probe_sni(None, &ip_target), "localhost");

        let (acceptor, _connector) = test_self_signed_tls_pair("example.com");
        let tls_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tls_srv.local_addr().unwrap();
        let seen_snis = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_snis);
        let srv_task = tokio::spawn(async move {
            while let Ok((sock, _)) = tls_srv.accept().await {
                let acc = acceptor.clone();
                let seen = Arc::clone(&seen_clone);
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(sock).await else {
                        return;
                    };
                    let sni = tls.get_ref().1.server_name().unwrap_or("<none>").to_owned();
                    seen.lock().unwrap().push(sni);
                    let mut buf = [0u8; 512];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    if n > 0 && buf[..n].starts_with(b"GET /xhttp-hc HTTP/1.1\r\n") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        // TlsPassthrough with wildcard `*.example.com` (both matching Host upstream and IP upstream)
        // and catch-all `*` on non-443 port.
        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::TlsPassthrough,
                routes: vec![
                    crate::config::StreamRouteConfig {
                        sni: Some("*.example.com".to_owned()),
                        upstreams: vec![
                            format!("app.example.com:{}", addr.port()),
                            addr.to_string(),
                        ],
                        health_interval_secs: Some(1),
                        health_timeout_secs: Some(2),
                        health_check_type: StreamHealthCheckType::Xhttp,
                        health_http_path: Some("/xhttp-hc".to_owned()),
                        health_rise: 1,
                        health_fall: 1,
                        ..Default::default()
                    },
                    crate::config::StreamRouteConfig {
                        sni: Some("*".to_owned()),
                        upstreams: vec![addr.to_string()],
                        health_interval_secs: Some(1),
                        health_timeout_secs: Some(2),
                        health_check_type: StreamHealthCheckType::Xhttp,
                        health_http_path: Some("/xhttp-hc".to_owned()),
                        health_rise: 1,
                        health_fall: 1,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            })
            .unwrap(),
        );
        proxy.dns_cache.insert(
            "app.example.com",
            Arc::from([IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]),
            Duration::from_secs(60),
        );

        proxy.routes[0].upstreams[0]
            .active_healthy
            .store(false, Ordering::Release);
        proxy.routes[0].upstreams[1]
            .active_healthy
            .store(false, Ordering::Release);
        proxy.routes[1].upstreams[0]
            .active_healthy
            .store(false, Ordering::Release);

        let cancel = CancellationToken::new();
        proxy.spawn_health_checks(&cancel);

        let deadline = Instant::now() + Duration::from_secs(3);
        while !proxy.routes[0].upstreams[0]
            .active_healthy
            .load(Ordering::Acquire)
            || !proxy.routes[0].upstreams[1]
                .active_healthy
                .load(Ordering::Acquire)
            || !proxy.routes[1].upstreams[0]
                .active_healthy
                .load(Ordering::Acquire)
        {
            assert!(
                Instant::now() < deadline,
                "M-27 regression: TlsPassthrough health check failed on wildcard/catch-all route"
            );
            sleep(Duration::from_millis(25)).await;
        }
        cancel.cancel();
        srv_task.abort();

        let recorded = seen_snis.lock().unwrap().clone();
        assert!(
            recorded.iter().any(|s| s == "app.example.com"),
            "wildcard *.example.com with Host(app.example.com) must probe SNI app.example.com, got {recorded:?}"
        );
        assert!(
            recorded.iter().any(|s| s == "healthcheck.example.com"),
            "wildcard *.example.com with IP upstream must probe SNI healthcheck.example.com, got {recorded:?}"
        );
        assert!(
            !recorded.iter().any(|s| s == "example.com"),
            "M-27: wildcard *.example.com must never send bare apex SNI example.com, got {recorded:?}"
        );
        assert!(
            recorded.iter().any(|s| s == "localhost"),
            "catch-all * with IP upstream should probe with fallback SNI localhost, got {recorded:?}"
        );
    }

    #[tokio::test]
    async fn tls_terminate_records_probe_detector_on_unmatched_sni_without_catch_all() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let detector = Arc::new(crate::probe_detector::ProbeDetector::new(
            crate::probe_detector::ProbeDetectorConfig {
                enabled: true,
                sni_pair_window_ms: 5_000,
                ..Default::default()
            },
        ));

        let (acceptor, _) = test_self_signed_tls_pair("matched-m29.example.test");
        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:19443".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                routes: vec![crate::config::StreamRouteConfig {
                    sni: Some("matched-m29.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:1".to_owned()],
                    ..Default::default()
                }],
                connect_timeout_secs: 1,
                handshake_timeout_secs: 2,
                ..Default::default()
            })
            .unwrap()
            .with_tls_acceptor(acceptor)
            .with_probe_detector(Arc::clone(&detector)),
        );

        // Build a valid ClientHello with SNI "matched-m29.example.test"
        let roots = rustls::RootCertStore::empty();
        let cli_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let mut sni_conn = rustls::ClientConnection::new(
            cli_cfg,
            rustls::pki_types::ServerName::try_from("matched-m29.example.test").unwrap(),
        )
        .unwrap();
        let mut hello_with_sni = Vec::new();
        sni_conn.write_tls(&mut hello_with_sni).unwrap();

        // Build a valid ClientHello WITHOUT SNI (unmatched route on listener with no `*` catch-all)
        let mut no_sni_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        no_sni_cfg.enable_sni = false;
        let mut nosni_conn = rustls::ClientConnection::new(
            Arc::new(no_sni_cfg),
            rustls::pki_types::ServerName::try_from("matched-m29.example.test").unwrap(),
        )
        .unwrap();
        let mut hello_without_sni = Vec::new();
        nosni_conn.write_tls(&mut hello_without_sni).unwrap();

        // Build a valid ClientHello with unmatched SNI + non-standard ALPN ("ssh/2.0")
        let mut bad_alpn_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        bad_alpn_cfg.alpn_protocols = vec![b"ssh/2.0".to_vec()];
        let mut bad_alpn_conn = rustls::ClientConnection::new(
            Arc::new(bad_alpn_cfg),
            rustls::pki_types::ServerName::try_from("unmatched-m29.example.test").unwrap(),
        )
        .unwrap();
        let mut hello_unmatched_bad_alpn = Vec::new();
        bad_alpn_conn
            .write_tls(&mut hello_unmatched_bad_alpn)
            .unwrap();

        let local_dst: SocketAddr = "127.0.0.1:19443".parse().unwrap();
        let prober_ip: SocketAddr = "198.51.100.241:50001".parse().unwrap();
        let alpn_prober_ip: SocketAddr = "198.51.100.242:50002".parse().unwrap();

        for (hello, src) in [
            (&hello_with_sni, prober_ip),
            (&hello_without_sni, prober_ip),
            (&hello_unmatched_bad_alpn, alpn_prober_ip),
        ] {
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let faddr = front.local_addr().unwrap();
            let p = Arc::clone(&proxy);
            let srv = tokio::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                let _ = p
                    .serve_socket_with_addresses(
                        sock,
                        Some(Addresses {
                            source: src,
                            destination: local_dst,
                        }),
                    )
                    .await;
            });
            let mut cli = TcpStream::connect(faddr).await.unwrap();
            cli.write_all(hello).await.unwrap();
            let _ = cli.shutdown().await;
            let _ = srv.await;
        }

        let mut prom = String::new();
        detector.render_prometheus(&mut prom);
        assert!(
            prom.contains(
                "raddy_probes_detected_total{local_addr=\"127.0.0.1:19443\",sni=\"matched-m29.example.test\",pattern=\"sni_nosni_pair\"} 1"
            ),
            "M-29 regression: unmatched no-SNI ClientHello failed to trigger sni_nosni_pair detection:\n{prom}"
        );
        assert!(
            prom.contains(
                "raddy_probes_detected_total{local_addr=\"127.0.0.1:19443\",sni=\"unmatched-m29.example.test\",pattern=\"malformed_alpn\"} 1"
            ),
            "M-29 regression: unmatched SNI with malformed ALPN was not recorded:\n{prom}"
        );
    }

    #[tokio::test]
    async fn tls_terminate_shaped_connection_records_completed_outcome() {
        let variant = "l4_m38_completed_variant";
        let (acceptor, connector) = test_self_signed_tls_pair("shaped-l4.example.test");

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            sock.write_all(b"world").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let policy = Arc::new(
            crate::shaping::ShapingPolicy::compile(&crate::shaping::PacketShapingConfig {
                enabled: true,
                rules: vec![crate::shaping::ShapingRule {
                    variant: variant.to_owned(),
                    sni: vec!["shaped-l4.example.test".to_owned()],
                    fraction: 1.0,
                    tls_record_max_bytes: Some(1024),
                    ..Default::default()
                }],
            })
            .unwrap(),
        );

        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                mode: StreamMode::TlsTerminate,
                routes: vec![crate::config::StreamRouteConfig {
                    sni: Some("shaped-l4.example.test".to_owned()),
                    upstreams: vec![backend_addr.to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap()
            .with_tls_acceptor(acceptor)
            .with_shaping_policy(Some(policy)),
        );

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let p = Arc::clone(&proxy);
        let serve_task = tokio::spawn(async move {
            let (sock, _) = front.accept().await.unwrap();
            p.serve_socket(sock).await.unwrap();
        });

        let tcp = TcpStream::connect(front_addr).await.unwrap();
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("shaped-l4.example.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(b"hello").await.unwrap();
        tls.flush().await.unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"world");
        let _ = tls.shutdown().await;
        drop(tls);

        backend_task.await.unwrap();
        serve_task.await.unwrap();

        let summary: serde_json::Value =
            serde_json::from_str(&crate::shaping::global_telemetry().summary_json()).unwrap();
        assert_eq!(summary[variant]["connections"], 1, "{summary}");
        assert_eq!(
            summary[variant]["completed"], 1,
            "M-38 regression: completed L4 tls_terminate shaped connection must record ShapingOutcome::Completed: {summary}"
        );
    }

    #[test]
    fn try_new_rejects_bridge_probe_with_unix_domain_socket_upstream() {
        let res = StreamProxy::try_new(StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("bridge.example.test".to_owned()),
                upstreams: vec!["unix:///tmp/raddy-bridge-m39.sock".to_owned()],
                bridge_probe: crate::bridge_probe::BridgeProbeConfig {
                    enabled: true,
                    sni: "bridge.example.test".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        });
        let err = match res {
            Ok(_) => panic!("expected Unix socket upstream with bridge_probe to fail"),
            Err(e) => e,
        };
        assert!(
            err.to_string()
                .contains("bridge_probe cannot be used with Unix domain socket upstreams"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn tls_terminate_grease_alpn_and_zero_byte_preconnect_eofs_do_not_mask_client_ip() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let detector = Arc::new(crate::probe_detector::ProbeDetector::new(
            crate::probe_detector::ProbeDetectorConfig {
                enabled: true,
                mask_duration_secs: 600,
                ..Default::default()
            },
        ));

        let host = "grease-l4.example.test";
        let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        // RFC 8701 GREASE ALPN values 0x8a8a and 0xfafa (invalid UTF-8 bytes!) + standard ALPNs
        client_cfg.alpn_protocols = vec![
            vec![0x8a, 0x8a],
            vec![0xfa, 0xfa],
            b"h2".to_vec(),
            b"http/1.1".to_vec(),
        ];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if sock.read_exact(&mut buf).await.is_ok() {
                        let _ = sock.write_all(b"pong").await;
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });

        let local_dst: SocketAddr = "127.0.0.1:19444".parse().unwrap();
        let proxy = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen: local_dst,
                mode: StreamMode::TlsTerminate,
                routes: vec![crate::config::StreamRouteConfig {
                    sni: Some(host.to_owned()),
                    upstreams: vec![backend_addr.to_string()],
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                handshake_timeout_secs: 2,
                ..Default::default()
            })
            .unwrap()
            .with_tls_acceptor(acceptor)
            .with_probe_detector(Arc::clone(&detector)),
        );

        // 1) 6 full handshakes with RFC 8701 GREASE ALPNs 0x8a8a & 0xfafa -> NEVER masked!
        let grease_src: SocketAddr = "198.51.100.55:51000".parse().unwrap();
        for _ in 0..6 {
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_addr = front.local_addr().unwrap();
            let p = Arc::clone(&proxy);
            let srv = tokio::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                p.serve_socket_with_addresses(
                    sock,
                    Some(Addresses {
                        source: grease_src,
                        destination: local_dst,
                    }),
                )
                .await
            });
            let tcp = TcpStream::connect(front_addr).await.unwrap();
            let mut tls = connector
                .connect(rustls::pki_types::ServerName::try_from(host).unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            tls.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            let _ = tls.shutdown().await;
            srv.await.unwrap().unwrap();
        }
        assert!(
            !detector.is_masked(grease_src.ip(), "/"),
            "H-10: RFC 8701 GREASE ALPN 0x8a8a/0xfafa on L4 TlsTerminate must never mask client IP"
        );

        // 2) 6 zero-byte TCP preconnect EOFs -> NEVER masked!
        let preconnect_src: SocketAddr = "198.51.100.56:52000".parse().unwrap();
        for _ in 0..6 {
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_addr = front.local_addr().unwrap();
            let p = Arc::clone(&proxy);
            let srv = tokio::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                let _ = p
                    .serve_socket_with_addresses(
                        sock,
                        Some(Addresses {
                            source: preconnect_src,
                            destination: local_dst,
                        }),
                    )
                    .await;
            });
            let mut cli = TcpStream::connect(front_addr).await.unwrap();
            let _ = cli.shutdown().await;
            drop(cli);
            srv.await.unwrap();
        }
        assert!(
            !detector.is_masked(preconnect_src.ip(), "/"),
            "H-10: 0-byte TCP preconnect EOFs on L4 TlsTerminate must never mask client IP"
        );
        assert_eq!(detector.masked_subnets_count(), 0);

        backend_task.abort();
    }

    #[tokio::test]
    async fn f3_02_tls_terminate_health_check_preserves_backend_domain_sni_and_long_wildcard_bounds()
     {
        let _ = rustls::crypto::ring::default_provider().install_default();

        // 1) Near-max-length wildcard `*.<245-char-base>` (247 chars total) where `healthcheck.<base>`
        //    would be 257 chars (> 253 RFC 6066 limit) must fall back to `a.<base>` (247 chars <= 253)!
        let label60 = "a".repeat(60);
        let long_base = format!("{label60}.{label60}.{label60}.{label60}.te"); // 60*4 + 4 + 2 = 246 chars
        let long_wildcard = format!("*.{long_base}"); // 248 chars <= 253
        assert!(long_wildcard.len() <= 253 && format!("healthcheck.{long_base}").len() > 253);
        let ip_target = UpstreamTarget::Addr("127.0.0.1:9443".parse().unwrap());
        let derived = derive_passthrough_probe_sni(Some(&long_wildcard), &ip_target)
            .expect("must derive valid <= 253-byte SNI");
        assert_eq!(derived, format!("a.{long_base}"));
        assert!(rustls::pki_types::ServerName::try_from(derived.as_str()).is_ok());

        // 2) `StreamMode::TlsTerminate` with external `route_sni = "front.public.com"` and a domain
        //    upstream `localhost:<port>` with `health_check_type = Tls` MUST send SNI `"localhost"`
        //    (the backend's own domain), NOT `"front.public.com"`!
        let backend_cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let backend_cert_der =
            rustls::pki_types::CertificateDer::from(backend_cert.cert.der().to_vec());
        let backend_key_der =
            rustls::pki_types::PrivateKeyDer::try_from(backend_cert.signing_key.serialize_der())
                .unwrap();
        let backend_tls_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![backend_cert_der], backend_key_der)
                .unwrap(),
        );
        let backend_acceptor = tokio_rustls::TlsAcceptor::from(backend_tls_cfg);

        let back_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let back_port = back_v4.local_addr().unwrap().port();
        let back_v6 = TcpListener::bind(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            back_port,
        ))
        .await
        .ok();
        let observed_snis = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mut srv_tasks = Vec::new();
        for listener in std::iter::once(back_v4).chain(back_v6) {
            let acc = backend_acceptor.clone();
            let snis = observed_snis.clone();
            srv_tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        break;
                    };
                    let acc = acc.clone();
                    let snis = snis.clone();
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(sock).await
                            && let Some(name) = tls.get_ref().1.server_name()
                        {
                            snis.lock().unwrap().push(name.to_owned());
                        }
                    });
                }
            }));
        }

        let front_cert =
            rcgen::generate_simple_self_signed(vec!["front.public.com".to_owned()]).unwrap();
        let front_cert_der =
            rustls::pki_types::CertificateDer::from(front_cert.cert.der().to_vec());
        let front_key_der =
            rustls::pki_types::PrivateKeyDer::try_from(front_cert.signing_key.serialize_der())
                .unwrap();
        let front_tls_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![front_cert_der], front_key_der)
                .unwrap(),
        );

        let cfg = crate::config::StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::TlsTerminate,
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("front.public.com".to_owned()),
                upstreams: vec![format!("localhost:{back_port}")],
                health_interval_secs: Some(1),
                health_timeout_secs: Some(1),
                health_check_type: crate::config::StreamHealthCheckType::Tls,
                health_rise: 1,
                health_fall: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let front_acceptor = tokio_rustls::TlsAcceptor::from(front_tls_cfg);
        let proxy = Arc::new(
            StreamProxy::try_new(cfg)
                .unwrap()
                .with_tls_acceptor(front_acceptor),
        );
        let cancel = CancellationToken::new();
        proxy.spawn_health_checks(&cancel);

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if !observed_snis.lock().unwrap().is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for TlsTerminate active TLS health probe"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        cancel.cancel();
        for t in srv_tasks {
            t.abort();
        }
        let snis = observed_snis.lock().unwrap().clone();
        assert!(
            snis.iter().all(|s| s == "localhost"),
            "F3-02: TlsTerminate TLS health probe to domain upstream must send backend hostname 'localhost', got {snis:?}"
        );
    }

    #[tokio::test]
    async fn f3_03_tls_terminate_custom_tls_alpn_and_truncated_hello_eof_do_not_mask_client_ip() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = backend.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(b"ack!").await;
                    }
                });
            }
        });

        let cert =
            rcgen::generate_simple_self_signed(vec!["mqtt.example.test".to_owned()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut srv_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"mqtt".to_vec()];

        let detector = Arc::new(crate::probe_detector::ProbeDetector::new(
            crate::probe_detector::ProbeDetectorConfig {
                enabled: true,
                mask_duration_secs: 60,
                ..Default::default()
            },
        ));
        let local_dst: SocketAddr = "127.0.0.1:28883".parse().unwrap();
        let stream_cfg = crate::config::StreamConfig {
            listen: local_dst,
            mode: StreamMode::TlsTerminate,
            tls_alpn: vec!["mqtt".to_owned()],
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("mqtt.example.test".to_owned()),
                upstreams: vec![backend_addr.to_string()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let srv_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls));
        let proxy = Arc::new(
            StreamProxy::try_new(stream_cfg)
                .unwrap()
                .with_tls_acceptor(srv_acceptor)
                .with_probe_detector(Arc::clone(&detector)),
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut cli_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![b"mqtt".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cli_tls));

        // 1) 5 valid L4 connections with custom configured `tls_alpn = ["mqtt"]` -> NEVER masked!
        let mqtt_src: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        for _ in 0..5 {
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_addr = front.local_addr().unwrap();
            let p = Arc::clone(&proxy);
            let srv = tokio::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                p.serve_socket_with_addresses(
                    sock,
                    Some(Addresses {
                        source: mqtt_src,
                        destination: local_dst,
                    }),
                )
                .await
            });
            let tcp = TcpStream::connect(front_addr).await.unwrap();
            let mut tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from("mqtt.example.test").unwrap(),
                    tcp,
                )
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"mqtt".as_slice()));
            tls.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            tls.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ack!");
            let _ = tls.shutdown().await;
            srv.await.unwrap().unwrap();
        }
        assert!(
            !detector.is_masked(mqtt_src.ip(), "/"),
            "F3-03: custom configured L4 tls_alpn 'mqtt' must not mask client IP"
        );

        // 2) 5 mid-ClientHello transport EOFs after segment #1 (120 bytes >= 43) of a 1200-byte PQ ClientHello -> NEVER masked!
        let mut partial_pq = vec![
            0x16, 0x03, 0x01, 0x04, 0xb4, // record len 1204
            0x01, 0x00, 0x04, 0xb0, // ClientHello len 1200
            0x03, 0x03,
        ];
        partial_pq.extend_from_slice(&[0x33; 32]);
        partial_pq.push(0x00);
        partial_pq.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x04, 0x87]);
        partial_pq.extend_from_slice(&[
            0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04, b'm', b'q', b't', b't',
        ]);
        partial_pq.extend_from_slice(&[0x00, 0x33, 0x04, 0x78]);
        partial_pq.resize(120, 0xbb);

        let trunc_src: SocketAddr = "198.51.100.78:52000".parse().unwrap();
        for _ in 0..5 {
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_addr = front.local_addr().unwrap();
            let p = Arc::clone(&proxy);
            let srv = tokio::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                let _ = p
                    .serve_socket_with_addresses(
                        sock,
                        Some(Addresses {
                            source: trunc_src,
                            destination: local_dst,
                        }),
                    )
                    .await;
            });
            let mut cli = TcpStream::connect(front_addr).await.unwrap();
            cli.write_all(&partial_pq).await.unwrap();
            drop(cli);
            srv.await.unwrap();
        }
        assert!(
            !detector.is_masked(trunc_src.ip(), "/"),
            "F3-03: mid-ClientHello transport EOF on >= 43-byte truncated ClientHello must not mask client IP"
        );

        backend_task.abort();
    }
}
