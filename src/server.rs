#[cfg(unix)]
use std::path::PathBuf;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{
        self, CONNECTION, HOST, LOCATION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
        SEC_WEBSOCKET_VERSION, UPGRADE,
    },
};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::{
    body::{Body as _, Frame, Incoming},
    service::service_fn,
};
use hyper_rustls::HttpsConnector;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use ring::digest::{Context as Digest, SHA1_FOR_LEGACY_USE_ONLY};
use rustls::pki_types::pem::PemObject;
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::TlsAcceptor;
use tower_service::Service;
use tracing::{info, warn};

use crate::{
    acme::CertificateStore,
    config::{
        AccessLogMode, Config, ProxyHeader, ProxyPolicy, ProxySettings, SiteConfig,
        TcpKeepaliveConfig, TlsAlpnMode, TlsMinVersion,
    },
    proxy_protocol::{self, Addresses, Version as ProxyVersion},
    routes::{HttpAction, HttpRoute, RequestMatcher, TryFilesPolicy},
    static_files::{FileLookup, StaticFiles},
};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyClient = Client<HttpsConnector<HttpConnector>, Body>;

pub enum Body {
    Empty,
    Full(Option<Bytes>),
    Upload(UploadBody),
    Upstream(UpstreamBody),
    Boxed(BoxBody<Bytes, BoxError>),
    Metered(Box<MeteredResponseBody>),
}

pub struct MeteredResponseBody {
    inner: Body,
    site_metrics: Arc<crate::metrics::SiteMetrics>,
    active_guard: Option<crate::metrics::OwnedSiteActiveGuard>,
    status: u16,
    started_at: Instant,
}

impl MeteredResponseBody {
    #[inline]
    fn new(
        inner: Body,
        site_metrics: Arc<crate::metrics::SiteMetrics>,
        active_guard: crate::metrics::OwnedSiteActiveGuard,
        status: u16,
        started_at: Instant,
    ) -> Self {
        Self {
            inner,
            site_metrics,
            active_guard: Some(active_guard),
            status,
            started_at,
        }
    }

    #[inline]
    fn finish(&mut self) {
        if let Some(guard) = self.active_guard.take() {
            self.site_metrics
                .record_request_complete(self.status, self.started_at.elapsed());
            drop(guard);
        }
    }
}

impl Drop for MeteredResponseBody {
    #[inline]
    fn drop(&mut self) {
        self.finish();
    }
}

impl hyper::body::Body for MeteredResponseBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.site_metrics.record_bytes_out(data.len() as u64);
                }
                if this.inner.is_end_stream() {
                    this.finish();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.finish();
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                this.finish();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Body {
    pub(crate) fn from_bytes(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Full(Some(bytes))
        }
    }
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(bytes) => Poll::Ready(bytes.take().map(|b| Ok(Frame::data(b)))),
            Self::Upload(upload) => Pin::new(upload).poll_frame(cx),
            Self::Upstream(upstream) => Pin::new(upstream).poll_frame(cx),
            Self::Boxed(boxed) => Pin::new(boxed).poll_frame(cx),
            Self::Metered(metered) => Pin::new(metered).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(bytes) => bytes.as_ref().is_none_or(Bytes::is_empty),
            Self::Upload(upload) => upload.is_end_stream(),
            Self::Upstream(upstream) => upstream.is_end_stream(),
            Self::Boxed(boxed) => boxed.is_end_stream(),
            Self::Metered(metered) => metered.is_end_stream(),
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Empty => hyper::body::SizeHint::with_exact(0),
            Self::Full(bytes) => {
                hyper::body::SizeHint::with_exact(bytes.as_ref().map_or(0, Bytes::len) as u64)
            }
            Self::Upload(upload) => upload.size_hint(),
            Self::Upstream(upstream) => upstream.size_hint(),
            Self::Boxed(boxed) => boxed.size_hint(),
            Self::Metered(metered) => metered.size_hint(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct HttpTlsAcceptor {
    alpn: Arc<rustls::ServerConfig>,
    no_alpn: Option<Arc<rustls::ServerConfig>>,
}

impl HttpTlsAcceptor {
    pub(crate) fn new(alpn: Arc<rustls::ServerConfig>, alpn_mode: TlsAlpnMode) -> Self {
        let no_alpn = match alpn_mode {
            // Strict and Nginx both use TlsAcceptor directly without LazyConfigAcceptor:
            // rustls sends fatal no_application_protocol (120) when the client offers only
            // unknown ALPNs, and succeeds with alpn=None when the client sends no ALPN —
            // matching nginx 1.21.4+ while keeping the handshake future zero-overhead.
            TlsAlpnMode::Strict | TlsAlpnMode::Nginx => None,
            TlsAlpnMode::Permissive => {
                let mut fallback = (*alpn).clone();
                fallback.alpn_protocols.clear();
                Some(Arc::new(fallback))
            }
        };
        Self { alpn, no_alpn }
    }

    pub(crate) async fn accept<I>(
        &self,
        stream: I,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<I>>
    where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        if let Some(no_alpn) = &self.no_alpn {
            let alpn = self.alpn.clone();
            let no_alpn = no_alpn.clone();
            Box::pin(async move {
                let start = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await?;
                let has_supported_alpn = start.client_hello().alpn().is_some_and(|mut protos| {
                    protos.any(|proto| {
                        alpn.alpn_protocols
                            .iter()
                            .any(|allowed| allowed.as_slice() == proto)
                    })
                });
                let config = if has_supported_alpn { alpn } else { no_alpn };
                start.into_stream(config).await
            })
            .await
        } else {
            TlsAcceptor::from(self.alpn.clone()).accept(stream).await
        }
    }
}

#[derive(Debug)]
struct DangerousSkipVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for DangerousSkipVerify {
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

fn shared_upstream_tls_config() -> &'static rustls::ClientConfig {
    use hyper_rustls::ConfigBuilderExt;

    static TLS: std::sync::OnceLock<rustls::ClientConfig> = std::sync::OnceLock::new();
    TLS.get_or_init(|| {
        rustls::ClientConfig::builder()
            .with_webpki_roots()
            .with_no_client_auth()
    })
}

fn build_upstream_tls_config(settings: &ProxySettings) -> Result<rustls::ClientConfig> {
    if !settings.tls_insecure_skip_verify && settings.tls_trusted_ca_certs.is_none() {
        return Ok(shared_upstream_tls_config().clone());
    }
    if settings.tls_insecure_skip_verify {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .context("TLS provider is not installed")?
            .clone();
        return Ok(
            rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(provider)))
                .with_no_client_auth(),
        );
    }
    let ca_path = settings
        .tls_trusted_ca_certs
        .as_ref()
        .expect("checked above");
    let pem = std::fs::read(ca_path)
        .with_context(|| format!("could not read tls_trusted_ca_certs {}", ca_path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| {
                format!(
                    "could not parse PEM certificates from {}",
                    ca_path.display()
                )
            })?;
    if certs.is_empty() {
        anyhow::bail!(
            "tls_trusted_ca_certs {} contains no PEM certificates",
            ca_path.display()
        );
    }
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        anyhow::bail!(
            "tls_trusted_ca_certs {} contains no valid X.509 certificates",
            ca_path.display()
        );
    }
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[derive(Clone)]
struct ProxyConnector {
    inner: HttpConnector,
    version: ProxyVersion,
    addresses: Option<Addresses>,
}

impl Service<Uri> for ProxyConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context).map_err(BoxError::from)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connect = self.inner.call(uri);
        let (version, addresses) = (self.version, self.addresses);
        Box::pin(async move {
            let mut socket = connect.await?;
            timeout(
                proxy_protocol::HEADER_TIMEOUT,
                proxy_protocol::write(socket.inner_mut(), version, addresses),
            )
            .await??;
            Ok(socket)
        })
    }
}

pub struct Server {
    config: Arc<Config>,
    sites: Arc<[Site]>,
    http_routes: HostRoutes,
    https_routes: Arc<HostRoutes>,
    all_tls_redirect_routes: Arc<HostRoutes>,
    has_static_http: bool,
    has_fast_http_proxy: bool,
    has_fast_https_proxy: bool,
    has_any_access_log_override: bool,
    trusted_proxies: Option<Arc<crate::ip_set::IpSet>>,
    client_ip_headers: Arc<[HeaderName]>,
    clients: Arc<ProxyClients>,
    handshake_log: Arc<crate::tls_log::HandshakeLog>,
    http_challenges: Arc<crate::acme::HttpChallenges>,
    xhttp_sessions: Option<Arc<crate::xhttp_session::XhttpSessionManager>>,
    shaping_policy: Option<Arc<crate::shaping::ShapingPolicy>>,
    mesh_router: Option<Arc<crate::mesh::MeshRouter>>,
    drr_scheduler: Option<Arc<crate::drr::DrrScheduler>>,
}

const MAX_SNI_CLIENTS_CACHE: usize = 128;
const SNI_CLIENTS_DYNAMIC_THRESHOLD: usize = 8;

#[derive(Default)]
struct SniClientCache {
    entries: std::collections::HashMap<
        (rustls::pki_types::ServerName<'static>, bool),
        (ProxyClient, u64),
    >,
    tick: u64,
}

impl SniClientCache {
    fn get(&mut self, key: &(rustls::pki_types::ServerName<'static>, bool)) -> Option<ProxyClient> {
        let entry = self.entries.get_mut(key)?;
        self.tick = self.tick.wrapping_add(1);
        entry.1 = self.tick;
        Some(entry.0.clone())
    }

    fn insert(
        &mut self,
        key: (rustls::pki_types::ServerName<'static>, bool),
        client: ProxyClient,
    ) -> (ProxyClient, Option<ProxyClient>) {
        if let Some(existing) = self.entries.get_mut(&key) {
            self.tick = self.tick.wrapping_add(1);
            existing.1 = self.tick;
            return (existing.0.clone(), None);
        }
        let evicted = if self.entries.len() >= MAX_SNI_CLIENTS_CACHE {
            let lru_key = self
                .entries
                .iter()
                .min_by_key(|(_, (_, last_used))| *last_used)
                .map(|(k, _)| k.clone());
            lru_key.and_then(|k| self.entries.remove(&k).map(|(c, _)| c))
        } else {
            None
        };
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        self.entries.insert(key, (client.clone(), tick));
        (client, evicted)
    }
}

struct ProxyClients {
    client: ProxyClient,
    http1_client: ProxyClient,
    websocket_client: ProxyClient,
    connector: HttpConnector,
    tls: rustls::ClientConfig,
    connect_timeout: Duration,
    h2_config: crate::h2c_pool::H2Config,
    sni_clients: std::sync::Mutex<SniClientCache>,
}

impl ProxyClients {
    fn new(
        connect_timeout: Duration,
        h2_config: crate::h2c_pool::H2Config,
        tcp_keepalive: TcpKeepaliveConfig,
        tls: rustls::ClientConfig,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(connect_timeout));
        if tcp_keepalive.enabled {
            connector.set_keepalive(Some(Duration::from_secs(tcp_keepalive.idle_secs)));
            connector
                .set_keepalive_interval(Some(Duration::from_secs(tcp_keepalive.interval_secs)));
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            connector.set_keepalive_retries(Some(tcp_keepalive.retries));
        } else {
            connector.set_keepalive(None);
        }
        let http1_connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls.clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(connector.clone());
        let websocket_connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls.clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(connector.clone());
        let proxy_connector = connector.clone();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls.clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(connector);
        let mut client_builder = Client::builder(TokioExecutor::new());
        client_builder
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(512)
            .http1_max_headers(1024)
            .http2_adaptive_window(true)
            .http2_initial_stream_window_size(h2_config.h2c_initial_stream_window_size)
            .http2_initial_connection_window_size(64 * 1024 * 1024)
            .http2_max_frame_size(Some(h2_config.max_frame_size));
        if let Some(interval) = h2_config.keepalive_interval {
            client_builder
                .http2_keep_alive_interval(interval)
                .http2_keep_alive_timeout(h2_config.keepalive_timeout);
        }
        let client = client_builder.build(connector);
        let http1_client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(512)
            .http1_max_headers(1024)
            .build(http1_connector);
        let websocket_client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .http1_max_headers(1024)
            .build(websocket_connector);
        Self {
            client,
            http1_client,
            websocket_client,
            connector: proxy_connector,
            tls,
            connect_timeout,
            h2_config,
            sni_clients: std::sync::Mutex::new(SniClientCache::default()),
        }
    }

    fn pooled_sni_client(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        force_http1_tls: bool,
    ) -> ProxyClient {
        let key = (server_name.clone(), force_http1_tls);
        let max_idle_per_host = {
            let mut guard = self
                .sni_clients
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(client) = guard.get(&key) {
                return client;
            }
            if guard.entries.len() < SNI_CLIENTS_DYNAMIC_THRESHOLD {
                512
            } else {
                32
            }
        };
        let resolver = hyper_rustls::FixedServerNameResolver::new(server_name);
        let built = if force_http1_tls {
            let connector = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(self.tls.clone())
                .https_or_http()
                .with_server_name_resolver(resolver)
                .enable_http1()
                .wrap_connector(self.connector.clone());
            Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(Duration::from_secs(90))
                .pool_max_idle_per_host(max_idle_per_host)
                .http1_max_headers(1024)
                .build(connector)
        } else {
            let connector = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(self.tls.clone())
                .https_or_http()
                .with_server_name_resolver(resolver)
                .enable_http1()
                .enable_http2()
                .wrap_connector(self.connector.clone());
            let mut client_builder = Client::builder(TokioExecutor::new());
            client_builder
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(Duration::from_secs(90))
                .pool_max_idle_per_host(max_idle_per_host)
                .http1_max_headers(1024)
                .http2_adaptive_window(true)
                .http2_initial_stream_window_size(self.h2_config.h2c_initial_stream_window_size)
                .http2_initial_connection_window_size(64 * 1024 * 1024)
                .http2_max_frame_size(Some(self.h2_config.max_frame_size));
            if let Some(interval) = self.h2_config.keepalive_interval {
                client_builder
                    .http2_keep_alive_interval(interval)
                    .http2_keep_alive_timeout(self.h2_config.keepalive_timeout);
            }
            client_builder.build(connector)
        };
        let (chosen, evicted) = {
            let mut guard = self
                .sni_clients
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.insert(key, built)
        };
        // Drop any LRU-evicted client pool outside the mutex.
        drop(evicted);
        chosen
    }

    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    async fn request_upstream_https_with_sni(
        &self,
        upstream: &Upstream,
        server_name: rustls::pki_types::ServerName<'static>,
        websocket: bool,
        force_http1_tls: bool,
        proxy_protocol: Option<ProxyVersion>,
        addresses: Option<Addresses>,
        mut request: Request<Body>,
        h2_config: crate::h2c_pool::H2Config,
    ) -> Result<Response<Incoming>, (BoxError, Option<Body>)> {
        let tcp = if let Some(version) = proxy_protocol {
            let mut connector = ProxyConnector {
                inner: self.connector.clone(),
                version,
                addresses,
            };
            match connector.call(upstream.origin_uri.clone()).await {
                Ok(io) => io.into_inner(),
                Err(e) => return Err((e, Some(request.into_body()))),
            }
        } else {
            match self
                .connector
                .clone()
                .call(upstream.origin_uri.clone())
                .await
            {
                Ok(io) => io.into_inner(),
                Err(e) => return Err((e.into(), Some(request.into_body()))),
            }
        };
        let mut tls_cfg = self.tls.clone();
        tls_cfg.alpn_protocols = if websocket || force_http1_tls {
            vec![b"http/1.1".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        let tls_connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = match timeout(
            self.connect_timeout,
            tls_connector.connect(server_name, tcp),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err((e.into(), Some(request.into_body()))),
            Err(_) => {
                return Err((
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream TLS handshake timed out",
                    )
                    .into(),
                    Some(request.into_body()),
                ));
            }
        };
        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        if is_h2 && !websocket {
            *request.version_mut() = http::Version::HTTP_2;
            if let Some(host) = request.headers_mut().remove(HOST) {
                let authority = match http::uri::Authority::try_from(host.as_bytes()) {
                    Ok(a) => a,
                    Err(e) => return Err((e.into(), Some(request.into_body()))),
                };
                if authority.as_str().contains('@') {
                    return Err(("invalid upstream Host".into(), Some(request.into_body())));
                }
                let mut parts = std::mem::take(request.uri_mut()).into_parts();
                parts.authority = Some(authority);
                *request.uri_mut() = match Uri::from_parts(parts) {
                    Ok(u) => u,
                    Err(e) => return Err((e.into(), Some(request.into_body()))),
                };
            }
            return crate::h2c_pool::request_once(
                TokioIo::new(tls_stream),
                request,
                h2_config,
                false,
            )
            .await
            .map_err(|e| (e, None));
        }
        *request.version_mut() = http::Version::HTTP_11;
        if !request.headers().contains_key(HOST) {
            request
                .headers_mut()
                .insert(HOST, upstream.host_header.clone());
        }
        if request.uri().scheme().is_some()
            || request.uri().authority().is_some()
            || request.uri().path_and_query().is_none()
        {
            *request.uri_mut() = Uri::from(
                request
                    .uri()
                    .path_and_query()
                    .cloned()
                    .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
            );
        }
        let (mut tx, conn) = match hyper::client::conn::http1::Builder::new()
            .max_headers(1024)
            .handshake(TokioIo::new(tls_stream))
            .await
        {
            Ok(pair) => pair,
            Err(e) => return Err((e.into(), Some(request.into_body()))),
        };
        if websocket {
            tokio::spawn(async move {
                if let Err(error) = conn.with_upgrades().await {
                    tracing::debug!(%error, "HTTPS SNI WebSocket upstream connection closed");
                }
            });
        } else {
            tokio::spawn(async move {
                if let Err(error) = conn.await {
                    tracing::debug!(%error, "HTTPS SNI HTTP/1.1 upstream connection closed");
                }
            });
        }
        if let Err(e) = tx.ready().await {
            return Err((e.into(), Some(request.into_body())));
        }
        match tx.try_send_request(request).await {
            Ok(resp) => Ok(resp),
            Err(mut err) => {
                let unsent = err.take_message().map(Request::into_body);
                Err((err.into_error().into(), unsent))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_upstream(
        &self,
        upstream: &Upstream,
        websocket: bool,
        force_http1_tls: bool,
        tls_server_name: Option<rustls::pki_types::ServerName<'static>>,
        proxy_protocol: Option<ProxyVersion>,
        addresses: Option<Addresses>,
        request: Request<Body>,
        h2_config: crate::h2c_pool::H2Config,
    ) -> Result<
        (
            Response<Incoming>,
            Option<Arc<crate::h2c_pool::H2StreamPermit>>,
        ),
        BoxError,
    > {
        self.request_upstream_recoverable(
            upstream,
            websocket,
            force_http1_tls,
            tls_server_name,
            proxy_protocol,
            addresses,
            request,
            h2_config,
        )
        .await
        .map_err(|(e, _)| e)
    }

    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    async fn request_upstream_recoverable(
        &self,
        upstream: &Upstream,
        websocket: bool,
        force_http1_tls: bool,
        tls_server_name: Option<rustls::pki_types::ServerName<'static>>,
        proxy_protocol: Option<ProxyVersion>,
        addresses: Option<Addresses>,
        mut request: Request<Body>,
        h2_config: crate::h2c_pool::H2Config,
    ) -> Result<
        (
            Response<Incoming>,
            Option<Arc<crate::h2c_pool::H2StreamPermit>>,
        ),
        (BoxError, Option<Body>),
    > {
        if upstream.h2c {
            if let Some(host) = request.headers_mut().remove(HOST) {
                let authority = match http::uri::Authority::try_from(host.as_bytes()) {
                    Ok(a) => a,
                    Err(e) => return Err((e.into(), Some(request.into_body()))),
                };
                if authority.as_str().contains('@') {
                    return Err(("invalid upstream Host".into(), Some(request.into_body())));
                }
                let mut parts = std::mem::take(request.uri_mut()).into_parts();
                parts.authority = Some(authority);
                *request.uri_mut() = match Uri::from_parts(parts) {
                    Ok(u) => u,
                    Err(e) => return Err((e.into(), Some(request.into_body()))),
                };
            }
            #[cfg(unix)]
            if let Some(path) = &upstream.unix_path {
                if let Some(version) = proxy_protocol {
                    return Box::pin(async move {
                        let mut sock = match timeout(
                            self.connect_timeout,
                            tokio::net::UnixStream::connect(path),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            Ok(Err(e)) => return Err((e.into(), Some(request.into_body()))),
                            Err(_) => {
                                return Err((
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "upstream Unix socket connect timed out",
                                    )
                                    .into(),
                                    Some(request.into_body()),
                                ));
                            }
                        };
                        match timeout(
                            proxy_protocol::HEADER_TIMEOUT,
                            proxy_protocol::write(&mut sock, version, addresses),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err((e.into(), Some(request.into_body()))),
                            Err(e) => return Err((e.into(), Some(request.into_body()))),
                        }
                        let response = crate::h2c_pool::request_once(
                            TokioIo::new(sock),
                            request,
                            h2_config,
                            true,
                        )
                        .await
                        .map_err(|e| (e, None))?;
                        Ok((response, None))
                    })
                    .await;
                }
                let pool = upstream.h2c_pool();
                let (response, permit) = pool
                    .request_recoverable(
                        crate::h2c_pool::H2cTarget::Unix(path, self.connect_timeout),
                        request,
                        h2_config,
                    )
                    .await?;
                return Ok((response, Some(permit)));
            }
            if let Some(version) = proxy_protocol {
                return Box::pin(async move {
                    let mut connector = ProxyConnector {
                        inner: self.connector.clone(),
                        version,
                        addresses,
                    };
                    let socket = match connector.call(upstream.origin_uri.clone()).await {
                        Ok(s) => s,
                        Err(e) => return Err((e, Some(request.into_body()))),
                    };
                    let response = crate::h2c_pool::request_once(socket, request, h2_config, false)
                        .await
                        .map_err(|e| (e, None))?;
                    Ok((response, None))
                })
                .await;
            }
            let pool = upstream.h2c_pool();
            let (response, permit) = pool
                .request_recoverable(
                    crate::h2c_pool::H2cTarget::Tcp(&self.connector, &upstream.origin_uri),
                    request,
                    h2_config,
                )
                .await?;
            return Ok((response, Some(permit)));
        }
        #[cfg(unix)]
        if let Some(path) = &upstream.unix_path {
            return Box::pin(async move {
                let mut sock = match timeout(
                    self.connect_timeout,
                    tokio::net::UnixStream::connect(path),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => return Err((e.into(), Some(request.into_body()))),
                    Err(_) => {
                        return Err((
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream Unix socket connect timed out",
                            )
                            .into(),
                            Some(request.into_body()),
                        ));
                    }
                };
                if let Some(version) = proxy_protocol {
                    match timeout(
                        proxy_protocol::HEADER_TIMEOUT,
                        proxy_protocol::write(&mut sock, version, addresses),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => return Err((e.into(), Some(request.into_body()))),
                        Err(e) => return Err((e.into(), Some(request.into_body()))),
                    }
                }
                if !request.headers().contains_key(HOST) {
                    request
                        .headers_mut()
                        .insert(HOST, HeaderValue::from_static("localhost"));
                }
                if request.uri().scheme().is_some()
                    || request.uri().authority().is_some()
                    || request.uri().path_and_query().is_none()
                {
                    *request.uri_mut() = Uri::from(
                        request
                            .uri()
                            .path_and_query()
                            .cloned()
                            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
                    );
                }
                let (mut tx, conn) = match hyper::client::conn::http1::Builder::new()
                    .max_headers(1024)
                    .handshake(TokioIo::new(sock))
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => return Err((e.into(), Some(request.into_body()))),
                };
                if websocket {
                    tokio::spawn(async move {
                        if let Err(error) = conn.with_upgrades().await {
                            tracing::debug!(%error, "Unix WebSocket upstream connection closed");
                        }
                    });
                } else {
                    tokio::spawn(async move {
                        if let Err(error) = conn.await {
                            tracing::debug!(%error, "Unix HTTP/1.1 upstream connection closed");
                        }
                    });
                }
                if let Err(e) = tx.ready().await {
                    return Err((e.into(), Some(request.into_body())));
                }
                match tx.try_send_request(request).await {
                    Ok(resp) => Ok((resp, None)),
                    Err(mut err) => {
                        let unsent = err.take_message().map(Request::into_body);
                        Err((err.into_error().into(), unsent))
                    }
                }
            })
            .await;
        }
        if upstream.scheme == http::uri::Scheme::HTTPS
            && let Some(server_name) = tls_server_name
        {
            if proxy_protocol.is_none() && !websocket {
                let sni_client = self.pooled_sni_client(server_name, force_http1_tls);
                return sni_client
                    .request(request)
                    .await
                    .map(|r| (r, None))
                    .map_err(|e| (e.into(), None));
            }
            let response = Box::pin(self.request_upstream_https_with_sni(
                upstream,
                server_name,
                websocket,
                force_http1_tls,
                proxy_protocol,
                addresses,
                request,
                h2_config,
            ))
            .await?;
            return Ok((response, None));
        }
        if let Some(version) = proxy_protocol {
            let connector = ProxyConnector {
                inner: self.connector.clone(),
                version,
                addresses,
            };
            let mut builder = Client::builder(TokioExecutor::new());
            builder.pool_max_idle_per_host(0).http1_max_headers(1024);
            if upstream.scheme == http::uri::Scheme::HTTP {
                return builder
                    .build(connector)
                    .request(request)
                    .await
                    .map(|r| (r, None))
                    .map_err(|e| (e.into(), None));
            }
            let connector = if websocket || force_http1_tls {
                hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(self.tls.clone())
                    .https_or_http()
                    .enable_http1()
                    .wrap_connector(connector)
            } else {
                builder
                    .pool_timer(TokioTimer::new())
                    .http2_adaptive_window(true)
                    .http2_initial_stream_window_size(h2_config.h2c_initial_stream_window_size)
                    .http2_initial_connection_window_size(64 * 1024 * 1024)
                    .http2_max_frame_size(Some(h2_config.max_frame_size));
                if let Some(interval) = h2_config.keepalive_interval {
                    builder
                        .http2_keep_alive_interval(interval)
                        .http2_keep_alive_timeout(h2_config.keepalive_timeout);
                }
                hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(self.tls.clone())
                    .https_or_http()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(connector)
            };
            return builder
                .build(connector)
                .request(request)
                .await
                .map(|r| (r, None))
                .map_err(|e| (e.into(), None));
        }
        let res = if websocket {
            self.websocket_client.request(request).await
        } else if force_http1_tls {
            self.http1_client.request(request).await
        } else {
            self.client.request(request).await
        };
        res.map(|r| (r, None)).map_err(|e| (e.into(), None))
    }
}

#[derive(Default)]
struct HostRoutes {
    exact: HashMap<String, usize>,
    wildcard: HashMap<String, usize>,
    fallback: Option<usize>,
}

impl HostRoutes {
    fn insert(&mut self, pattern: &str, index: usize) {
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        if pattern == "*" {
            self.fallback.get_or_insert(index);
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            if !self.wildcard.contains_key(suffix) {
                self.wildcard.insert(suffix.to_owned(), index);
            }
        } else if let Ok(std::net::IpAddr::V6(v6)) =
            pattern.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
        {
            self.exact.entry(format!("[{v6}]")).or_insert(index);
            self.exact.entry(v6.to_string()).or_insert(index);
        } else {
            self.exact.entry(pattern).or_insert(index);
        }
    }

    fn matched(&self, host: &str) -> Option<usize> {
        self.exact.get(host).copied().or_else(|| {
            let (label, suffix) = host.split_once('.')?;
            if label.is_empty()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return None;
            }
            self.wildcard.get(suffix).copied()
        })
    }
}

pub(crate) struct Site {
    config: SiteConfig,
    pub(crate) metrics: Arc<crate::metrics::SiteMetrics>,
    proxy_response_headers: HeaderMap,
    proxy_response_headers_ordered: Vec<(String, String)>,
    static_files: Option<Arc<StaticFiles>>,
    proxy: Option<Arc<ProxyHandler>>,
    responses: Vec<Respond>,
    routes: Vec<Route>,
    error_routes: Vec<(crate::routes::ErrorRoute, Vec<Route>)>,
    xhttp_sessions: Option<Arc<crate::xhttp_session::XhttpSessionManager>>,
}

pub(crate) struct ProxyHandler {
    clients: Option<Box<ProxyClients>>,
    settings: ProxySettings,
    upstreams: Vec<Upstream>,
    header_up: Vec<HeaderOperation>,
    header_down: Vec<HeaderOperation>,
    fast_http1_eligible: bool,
    next_upstream: AtomicUsize,
    core_healthy: Arc<AtomicBool>,
    core_health_probed: Arc<AtomicBool>,
}

fn header_ops_have_duplicates(ops: &[HeaderOperation]) -> bool {
    for (i, a) in ops.iter().enumerate() {
        for b in &ops[i + 1..] {
            if a.name == b.name {
                return true;
            }
        }
    }
    false
}

impl ProxyHandler {
    fn new(
        upstreams: &[String],
        settings: &ProxySettings,
        h2_config: crate::h2c_pool::H2Config,
        tcp_keepalive: TcpKeepaliveConfig,
    ) -> Result<Arc<Self>> {
        settings.validate()?;
        let compiled_upstreams: Vec<Upstream> = upstreams
            .iter()
            .map(|url| {
                Upstream::with_h2c_max_streams_per_conn(url, settings.h2c_max_streams_per_conn)
            })
            .collect::<Result<_>>()?;
        let header_up: Vec<HeaderOperation> = settings
            .header_up
            .iter()
            .map(HeaderOperation::new)
            .collect::<Result<_>>()?;
        let header_down: Vec<HeaderOperation> = settings
            .header_down
            .iter()
            .map(HeaderOperation::new)
            .collect::<Result<_>>()?;
        let fast_http1_eligible = settings.http1_pool
            && !settings.core_health.enabled
            && settings.proxy_protocol.is_none()
            && !compiled_upstreams.is_empty()
            && compiled_upstreams
                .iter()
                .all(|u| u.scheme == http::uri::Scheme::HTTP && !u.h2c)
            && !header_ops_have_duplicates(&header_up)
            && !header_ops_have_duplicates(&header_down)
            && header_up
                .iter()
                .all(HeaderOperation::is_fast_proxy_up_compatible)
            && header_down.iter().all(HeaderOperation::is_static_or_delete);
        let needs_custom_clients = settings.connect_timeout_secs.is_some_and(|s| s != 10)
            || settings.tls_insecure_skip_verify
            || settings.tls_trusted_ca_certs.is_some();
        let clients = if needs_custom_clients {
            let timeout_secs = settings.connect_timeout_secs.unwrap_or(10);
            let tls = build_upstream_tls_config(settings)?;
            Some(Box::new(ProxyClients::new(
                Duration::from_secs(timeout_secs),
                h2_config,
                tcp_keepalive,
                tls,
            )))
        } else {
            None
        };
        Ok(Arc::new(Self {
            clients,
            settings: settings.clone(),
            upstreams: compiled_upstreams,
            header_up,
            header_down,
            fast_http1_eligible,
            next_upstream: AtomicUsize::new(0),
            core_healthy: Arc::new(AtomicBool::new(true)),
            core_health_probed: Arc::new(AtomicBool::new(false)),
        }))
    }

    pub(crate) fn settings(&self) -> &ProxySettings {
        &self.settings
    }

    pub(crate) fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    pub(crate) fn header_up(&self) -> &[HeaderOperation] {
        &self.header_up
    }

    pub(crate) fn header_down(&self) -> &[HeaderOperation] {
        &self.header_down
    }

    pub(crate) fn next_upstream_index(&self) -> usize {
        self.next_upstream.fetch_add(1, Ordering::Relaxed) % self.upstreams.len()
    }
}

struct Route {
    matcher: Match,
    action: Action,
}

#[derive(PartialEq, Eq)]
struct Match {
    paths: Vec<PathMatcher>,
    methods: Vec<Method>,
    headers: Vec<(HeaderName, Vec<HeaderValue>)>,
    query: Option<std::collections::BTreeMap<String, Vec<String>>>,
    path_regexp: Option<RouteRegexp>,
    header_regexp: Vec<(HeaderName, RouteRegexp)>,
    expression: Option<crate::expression::Expression>,
    remote_ip: Option<crate::ip_set::IpSet>,
    client_ip: Option<crate::ip_set::IpSet>,
}

type CaptureGroup = Arc<HashMap<String, String>>;

#[derive(Default)]
struct RouteCaptures {
    latest: Option<CaptureGroup>,
    named: HashMap<String, CaptureGroup>,
}

impl RouteCaptures {
    fn record(&mut self, name: &str, group: CaptureGroup) {
        if !name.is_empty() {
            self.named.insert(name.to_owned(), group.clone());
        }
        self.latest = Some(group);
    }

    fn commit(&mut self, staged: Vec<(String, CaptureGroup)>) {
        for (name, group) in staged {
            self.record(&name, group);
        }
    }

    fn value(&self, name: &str) -> Option<&str> {
        let name = name
            .strip_prefix("re.")
            .or_else(|| name.strip_prefix("http.regexp."))?;
        let value = if let Some((namespace, key)) = name.rsplit_once('.') {
            self.named.get(namespace).and_then(|values| values.get(key))
        } else {
            self.latest.as_ref().and_then(|values| values.get(name))
        };
        value.map(String::as_str)
    }

    fn value_with_staged<'a>(
        &'a self,
        name: &str,
        staged: &'a [(String, CaptureGroup)],
    ) -> Option<&'a str> {
        let key = name
            .strip_prefix("re.")
            .or_else(|| name.strip_prefix("http.regexp."))?;
        if let Some((namespace, group_key)) = key.rsplit_once('.') {
            for (staged_name, values) in staged.iter().rev() {
                if staged_name == namespace {
                    return values.get(group_key).map(String::as_str);
                }
            }
            self.named
                .get(namespace)
                .and_then(|values| values.get(group_key))
                .map(String::as_str)
        } else {
            if let Some((_, values)) = staged.last()
                && let Some(v) = values.get(key)
            {
                return Some(v.as_str());
            }
            self.latest
                .as_ref()
                .and_then(|values| values.get(key))
                .map(String::as_str)
        }
    }
}

struct RouteRegexp {
    name: String,
    regex: regex::Regex,
}

impl PartialEq for RouteRegexp {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.regex.as_str() == other.regex.as_str()
    }
}

impl Eq for RouteRegexp {}

impl RouteRegexp {
    fn new(config: &crate::routes::RegexpMatcher) -> Result<Self> {
        Ok(Self {
            name: config.name.clone(),
            regex: config.compile()?,
        })
    }

    fn captures(&self, value: &str, staged: &mut Vec<(String, CaptureGroup)>) -> bool {
        let Some(captures) = self.regex.captures(value) else {
            return false;
        };
        let mut current = HashMap::with_capacity(captures.len());
        for (index, name) in self.regex.capture_names().enumerate() {
            let value = captures.get(index).map_or("", |capture| capture.as_str());
            current.insert(index.to_string(), value.to_owned());
            if let Some(name) = name {
                current.insert(name.to_owned(), value.to_owned());
            }
        }
        staged.push((self.name.clone(), Arc::new(current)));
        true
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct PathMatcher {
    pattern: String,
    mode: PathMode,
    preserve_slashes: bool,
}

#[derive(PartialEq, Eq)]
enum PathMode {
    Any,
    Exact,
    Prefix,
    Suffix,
    Contains,
    Glob(Vec<glob::Pattern>),
    Escaped(Vec<glob::Pattern>),
}

impl PathMatcher {
    pub(crate) fn new(pattern: &str) -> Result<Self> {
        let preserve_slashes = pattern.contains("//");
        let lowered = pattern.to_lowercase();
        let has_glob_meta = lowered.contains(['?', '[', '\\']);
        let stars = lowered.bytes().filter(|byte| *byte == b'*').count();
        let (pattern, mode) = if lowered == "*" {
            ("", PathMode::Any)
        } else if lowered.contains('%') {
            (
                lowered.as_str(),
                PathMode::Escaped(crate::routes::compile_path_glob(
                    &lowered.replace("%*", "*"),
                )?),
            )
        } else if !has_glob_meta
            && let Some(prefix) = lowered.strip_suffix('*').filter(|_| stars == 1)
        {
            (prefix, PathMode::Prefix)
        } else if !has_glob_meta
            && let Some(suffix) = lowered.strip_prefix('*').filter(|_| stars == 1)
        {
            (suffix, PathMode::Suffix)
        } else if !has_glob_meta && stars == 2 && lowered.starts_with('*') && lowered.ends_with('*')
        {
            (&lowered[1..lowered.len() - 1], PathMode::Contains)
        } else if has_glob_meta || stars > 0 {
            (
                lowered.as_str(),
                PathMode::Glob(crate::routes::compile_path_glob(&lowered)?),
            )
        } else {
            (lowered.as_str(), PathMode::Exact)
        };
        Ok(Self {
            pattern: pattern.to_owned(),
            mode,
            preserve_slashes,
        })
    }

    pub(crate) fn matches(&self, path: &str, raw: &str) -> bool {
        if let PathMode::Escaped(patterns) = &self.mode {
            let path = clean_path(raw, !self.preserve_slashes);
            return escaped_match(self.pattern.as_bytes(), path.as_bytes(), patterns);
        }
        let preserved;
        let path = if self.preserve_slashes {
            preserved = normalize_match_path_with(raw, false);
            preserved.as_ref()
        } else {
            path
        };
        match &self.mode {
            PathMode::Any => true,
            PathMode::Exact => path.eq_ignore_ascii_case(&self.pattern),
            PathMode::Prefix => path
                .as_bytes()
                .get(..self.pattern.len())
                .is_some_and(|part| part.eq_ignore_ascii_case(self.pattern.as_bytes())),
            PathMode::Suffix => path
                .as_bytes()
                .get(path.len().saturating_sub(self.pattern.len())..)
                .is_some_and(|part| part.eq_ignore_ascii_case(self.pattern.as_bytes())),
            PathMode::Contains => {
                self.pattern.is_empty()
                    || path
                        .as_bytes()
                        .windows(self.pattern.len())
                        .any(|part| part.eq_ignore_ascii_case(self.pattern.as_bytes()))
            }
            PathMode::Glob(patterns) => match_glob(patterns, path, false),
            PathMode::Escaped(_) => unreachable!(),
        }
    }
}

fn match_glob(patterns: &[glob::Pattern], path: &str, case_sensitive: bool) -> bool {
    let mut segments = path.split('/');
    let options = glob::MatchOptions {
        case_sensitive,
        ..glob::MatchOptions::new()
    };
    patterns.iter().all(|pattern| {
        segments
            .next()
            .is_some_and(|segment| pattern.matches_with(segment, options))
    }) && segments.next().is_none()
}

const MAX_ESCAPED_MATCH_STEPS: usize = 8192;

fn hex_byte(a: u8, b: u8) -> Option<u8> {
    let hi = char::from(a).to_digit(16)?;
    let lo = char::from(b).to_digit(16)?;
    Some((hi * 16 + lo) as u8)
}

fn escaped_match(pattern: &[u8], path: &[u8], glob_patterns: &[glob::Pattern]) -> bool {
    let mut matcher = EscapedMatcher {
        pattern,
        path,
        glob_patterns,
        memoize: !pattern.contains(&b'['),
        steps: 0,
        failed: HashSet::new(),
        output: Vec::with_capacity(path.len()),
    };
    matcher.matches(0, 0, 0)
}

struct EscapedMatcher<'a> {
    pattern: &'a [u8],
    path: &'a [u8],
    glob_patterns: &'a [glob::Pattern],
    memoize: bool,
    steps: usize,
    failed: HashSet<(usize, usize)>,
    output: Vec<u8>,
}

fn pattern_class_end(pattern: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    if matches!(pattern.get(i), Some(b'!' | b'^')) {
        i += 1;
    }
    if pattern.get(i) == Some(&b']') {
        i += 1;
    }
    while i < pattern.len() {
        if pattern[i] == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn decode_one_path_byte(path: &[u8], pos: usize) -> Option<(u8, usize)> {
    let &first = path.get(pos)?;
    if first == b'%' {
        let esc = path.get(pos + 1..pos + 3)?;
        let byte = hex_byte(esc[0], esc[1])?;
        Some((byte, pos + 3))
    } else {
        Some((first, pos + 1))
    }
}

fn decode_one_path_char(path: &[u8], pos: usize, out: &mut Vec<u8>) -> Option<(u8, usize)> {
    let (first, mut next) = decode_one_path_byte(path, pos)?;
    out.push(first);
    if first < 0x80 {
        return Some((first, next));
    }
    let width = (first.leading_ones() as usize).clamp(1, 4);
    for _ in 1..width {
        let (cont, after) = decode_one_path_byte(path, next)?;
        if (cont & 0xc0) != 0x80 {
            break;
        }
        out.push(cont);
        next = after;
    }
    Some((first, next))
}

fn literal_matches_at(path: &[u8], pos: usize, expected: u8) -> bool {
    decode_one_path_byte(path, pos).is_some_and(|(byte, _)| byte.eq_ignore_ascii_case(&expected))
}

impl EscapedMatcher<'_> {
    fn matches(&mut self, pat_idx: usize, rem_idx: usize, depth: usize) -> bool {
        if depth > 32 || self.steps >= MAX_ESCAPED_MATCH_STEPS {
            return false;
        }
        self.steps += 1;
        if self.memoize && self.failed.contains(&(pat_idx, rem_idx)) {
            return false;
        }
        if pat_idx == self.pattern.len() {
            if rem_idx != self.path.len() {
                return false;
            }
            return std::str::from_utf8(&self.output)
                .ok()
                .is_some_and(|text| match_glob(self.glob_patterns, text, false));
        }

        let next = self.pattern[pat_idx];
        if next == b'*' || (next == b'%' && self.pattern.get(pat_idx + 1) == Some(&b'*')) {
            let preserve = next == b'%';
            let mut rest_idx = if preserve { pat_idx + 2 } else { pat_idx + 1 };
            if !preserve {
                while self.pattern.get(rest_idx) == Some(&b'*') {
                    rest_idx += 1;
                }
            }
            let saved_len = self.output.len();
            if rest_idx == self.pattern.len() {
                let tail = &self.path[rem_idx..];
                let ok = if preserve {
                    if tail.contains(&b'/') {
                        false
                    } else {
                        self.output.extend_from_slice(tail);
                        self.matches(rest_idx, self.path.len(), depth + 1)
                    }
                } else {
                    self.output.extend(percent_encoding::percent_decode(tail));
                    if self.output[saved_len..].contains(&b'/') {
                        false
                    } else {
                        self.matches(rest_idx, self.path.len(), depth + 1)
                    }
                };
                self.output.truncate(saved_len);
                if !ok && self.memoize {
                    self.failed.insert((pat_idx, rem_idx));
                }
                return ok;
            }

            let delim = self.pattern[rest_idx];
            let delim_is_meta = matches!(delim, b'*' | b'?' | b'[')
                || (delim == b'%' && self.pattern.get(rest_idx + 1) == Some(&b'*'));
            let delim_escape = (delim == b'%' && rest_idx + 3 <= self.pattern.len())
                .then(|| &self.pattern[rest_idx + 1..rest_idx + 3]);
            let delim_escaped_literal = (delim == b'\\' && rest_idx + 1 < self.pattern.len())
                .then(|| self.pattern[rest_idx + 1]);

            let mut pos = rem_idx;
            loop {
                let can_match = if delim_is_meta {
                    true
                } else if pos == self.path.len() {
                    false
                } else if let Some(hex) = delim_escape {
                    self.path
                        .get(pos..pos + 3)
                        .and_then(|s| s.strip_prefix(b"%"))
                        .is_some_and(|s| s.eq_ignore_ascii_case(hex))
                } else if let Some(lit) = delim_escaped_literal {
                    literal_matches_at(self.path, pos, lit)
                } else {
                    literal_matches_at(self.path, pos, delim)
                };

                if can_match {
                    let span = &self.path[rem_idx..pos];
                    self.output.truncate(saved_len);
                    if preserve {
                        self.output.extend_from_slice(span);
                    } else {
                        self.output.extend(percent_encoding::percent_decode(span));
                    }
                    if self.matches(rest_idx, pos, depth + 1) {
                        self.output.truncate(saved_len);
                        return true;
                    }
                }

                if pos >= self.path.len() || self.path[pos] == b'/' {
                    break;
                }
                if !preserve
                    && self.path[pos] == b'%'
                    && let Some(esc) = self.path.get(pos + 1..pos + 3)
                    && let Some(byte) = hex_byte(esc[0], esc[1])
                {
                    if byte == b'/' {
                        break;
                    }
                    pos += 3;
                    continue;
                }
                pos += 1;
            }
            self.output.truncate(saved_len);
            if self.memoize {
                self.failed.insert((pat_idx, rem_idx));
            }
            return false;
        }

        if rem_idx >= self.path.len() {
            if self.memoize {
                self.failed.insert((pat_idx, rem_idx));
            }
            return false;
        }

        let saved_len = self.output.len();
        let matched = if next == b'%' {
            if pat_idx + 3 <= self.pattern.len()
                && let Some(escape) = self
                    .path
                    .get(rem_idx..rem_idx + 3)
                    .and_then(|s| s.strip_prefix(b"%"))
                && escape.iter().all(u8::is_ascii_hexdigit)
                && escape.eq_ignore_ascii_case(&self.pattern[pat_idx + 1..pat_idx + 3])
            {
                self.output.push(b'%');
                self.output
                    .extend(escape.iter().map(u8::to_ascii_lowercase));
                self.matches(pat_idx + 3, rem_idx + 3, depth)
            } else {
                false
            }
        } else if next == b'\\' {
            if let Some(&lit) = self.pattern.get(pat_idx + 1)
                && let Some((byte, next_rem)) = decode_one_path_byte(self.path, rem_idx)
                && byte.eq_ignore_ascii_case(&lit)
            {
                self.output.push(byte);
                self.matches(pat_idx + 2, next_rem, depth)
            } else {
                false
            }
        } else if next == b'?' {
            if let Some((first, next_rem)) =
                decode_one_path_char(self.path, rem_idx, &mut self.output)
                && first != b'/'
            {
                self.matches(pat_idx + 1, next_rem, depth)
            } else {
                false
            }
        } else if next == b'[' {
            if let Some(close_idx) = pattern_class_end(self.pattern, pat_idx)
                && let Some((first, next_rem)) =
                    decode_one_path_char(self.path, rem_idx, &mut self.output)
                && first != b'/'
            {
                self.matches(close_idx + 1, next_rem, depth)
            } else {
                false
            }
        } else if let Some((byte, next_rem)) = decode_one_path_byte(self.path, rem_idx)
            && byte.eq_ignore_ascii_case(&next)
        {
            self.output.push(byte);
            self.matches(pat_idx + 1, next_rem, depth)
        } else {
            false
        };
        self.output.truncate(saved_len);
        if !matched && self.memoize {
            self.failed.insert((pat_idx, rem_idx));
        }
        matched
    }
}

impl Match {
    fn new(matcher: &RequestMatcher) -> Result<Self> {
        Ok(Self {
            paths: matcher
                .paths
                .iter()
                .map(|path| PathMatcher::new(path))
                .collect::<Result<_>>()?,
            methods: matcher
                .methods
                .iter()
                .map(|method| Method::from_bytes(method.as_bytes()))
                .collect::<Result<_, _>>()?,
            headers: matcher
                .headers
                .iter()
                .map(|(name, values)| -> Result<_> {
                    Ok((
                        HeaderName::from_bytes(name.as_bytes())?,
                        values
                            .iter()
                            .map(|value| HeaderValue::from_str(value))
                            .collect::<Result<_, _>>()?,
                    ))
                })
                .collect::<Result<_>>()?,
            query: matcher.query.clone(),
            path_regexp: matcher
                .path_regexp
                .as_ref()
                .map(RouteRegexp::new)
                .transpose()?,
            header_regexp: matcher
                .header_regexp
                .iter()
                .map(|(name, regexp)| -> Result<_> {
                    Ok((
                        HeaderName::from_bytes(name.as_bytes())?,
                        RouteRegexp::new(regexp)?,
                    ))
                })
                .collect::<Result<_>>()?,
            expression: matcher
                .expression
                .as_deref()
                .map(crate::expression::Expression::new)
                .transpose()?,
            remote_ip: matcher.compile_remote_ip()?,
            client_ip: matcher.compile_client_ip()?,
        })
    }

    fn matches(
        &self,
        request: &Request<Option<Incoming>>,
        path: Option<&str>,
        ips: Option<ClientIpInfo>,
        staged: &mut Vec<(String, CaptureGroup)>,
    ) -> bool {
        if let Some(set) = &self.remote_ip
            && !ips.is_some_and(|info| set.contains(info.direct_ip))
        {
            return false;
        }
        if let Some(set) = &self.client_ip
            && !ips.is_some_and(|info| set.contains(info.client_ip))
        {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.contains(request.method()) {
            return false;
        }
        if !self.headers.iter().all(|(name, values)| {
            if name == HOST
                && let Some(host) = request.uri().authority()
            {
                return values.iter().any(|allowed| {
                    header_value_matches(allowed.as_bytes(), host.as_str().as_bytes())
                });
            }
            if values.is_empty() {
                !request.headers().contains_key(name)
            } else {
                request.headers().get_all(name).iter().any(|value| {
                    values
                        .iter()
                        .any(|allowed| header_value_matches(allowed.as_bytes(), value.as_bytes()))
                })
            }
        }) {
            return false;
        }
        if !self.paths.is_empty()
            && !path.is_some_and(|path| {
                self.paths
                    .iter()
                    .any(|pattern| pattern.matches(path, request.uri().path()))
            })
        {
            return false;
        }
        if !self
            .query
            .as_ref()
            .is_none_or(|query| query_matches(query, request.uri()))
        {
            return false;
        }
        if let Some(regexp) = &self.path_regexp {
            let decoded;
            let cleaned;
            let candidate = if let Some(path) = path.filter(|p| p.is_ascii()) {
                path
            } else {
                decoded =
                    percent_encoding::percent_decode_str(request.uri().path()).decode_utf8_lossy();
                cleaned = clean_path(&decoded, true);
                cleaned.as_ref()
            };
            if !regexp.captures(candidate, staged) {
                return false;
            }
        }
        self.header_regexp.iter().all(|(name, regexp)| {
            if name == HOST
                && let Some(host) = request.uri().authority()
            {
                return regexp.captures(host.as_str(), staged);
            }
            request
                .headers()
                .get_all(name)
                .iter()
                .any(|value| regexp.captures(&String::from_utf8_lossy(value.as_bytes()), staged))
        })
    }
}

fn header_value_matches(pattern: &[u8], value: &[u8]) -> bool {
    match pattern {
        b"*" => true,
        [b'*', needle @ .., b'*'] => {
            needle.is_empty() || value.windows(needle.len()).any(|part| part == needle)
        }
        [b'*', suffix @ ..] => value.ends_with(suffix),
        [prefix @ .., b'*'] => value.starts_with(prefix),
        pattern => pattern == value,
    }
}

fn query_matches(expected: &std::collections::BTreeMap<String, Vec<String>>, uri: &Uri) -> bool {
    let raw = uri.query().unwrap_or_default();
    if expected.is_empty() {
        return raw.split('&').all(str::is_empty);
    }
    if raw.is_empty() || !raw.split('&').all(valid_query_pair) {
        return false;
    }
    let pairs: Vec<_> = url::form_urlencoded::parse(raw.as_bytes()).collect();
    expected.iter().all(|(name, values)| {
        let name = if name.contains('{') {
            expand_request_values(name, uri)
        } else {
            Cow::Borrowed(name.as_str())
        };
        values.iter().any(|candidate| {
            let candidate = if candidate.contains('{') {
                expand_request_values(candidate, uri)
            } else {
                Cow::Borrowed(candidate.as_str())
            };
            pairs
                .iter()
                .any(|(actual, value)| actual == &name && (candidate == "*" || &candidate == value))
        })
    })
}

fn valid_query_pair(pair: &str) -> bool {
    !pair.contains(';')
        && pair
            .as_bytes()
            .split(|byte| *byte == b'%')
            .skip(1)
            .all(|tail| {
                tail.get(..2)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            })
}

struct CompiledRateLimitZone {
    name: String,
    key: crate::rate_limit::RateLimitKey,
    ipv4_prefix: Option<u8>,
    ipv6_prefix: Option<u8>,
    matcher: Option<Match>,
    limiter: crate::rate_limit::ZoneLimiter,
}

struct CompiledRateLimit {
    zones: Vec<CompiledRateLimitZone>,
    jitter: f64,
    log_key: bool,
}

enum Action {
    Handle {
        routes: Vec<Route>,
        strip_prefix: Option<String>,
    },
    Route(Vec<Route>),
    Rewrite(String),
    Error(StatusCode, String),
    Header(ResponseHeaders),
    TryFiles {
        root: Arc<FileLookup>,
        paths: Arc<[String]>,
        status: Option<u16>,
        policy: TryFilesPolicy,
    },
    Respond(Respond),
    S3Decoy(crate::s3_decoy::S3DecoyConfig),
    Proxy(Arc<ProxyHandler>),
    Files(Arc<StaticFiles>),
    RateLimit(Arc<CompiledRateLimit>),
    Waf(Arc<crate::waf::WafEngine>),
    AccessLog(bool),
}

impl Route {
    fn compile(routes: &[HttpRoute], site: &SiteConfig, global: &Config) -> Result<Vec<Self>> {
        routes
            .iter()
            .map(|route| {
                let matcher = Match::new(&route.matcher)?;
                let action = match &route.action {
                    HttpAction::Handle {
                        routes,
                        strip_prefix,
                    } => Action::Handle {
                        routes: Self::compile(routes, site, global)?,
                        strip_prefix: strip_prefix.clone(),
                    },
                    HttpAction::Route { routes } => {
                        Action::Route(Self::compile(routes, site, global)?)
                    }
                    HttpAction::Rewrite { to } => Action::Rewrite(to.clone()),
                    HttpAction::Error { status, message } => {
                        Action::Error(StatusCode::from_u16(*status)?, message.clone())
                    }
                    HttpAction::Header {
                        operations,
                        defer,
                        condition,
                    } => Action::Header(ResponseHeaders::new(
                        operations,
                        *defer,
                        condition.as_ref(),
                    )?),
                    HttpAction::TryFiles {
                        root,
                        paths,
                        status,
                        policy,
                    } => Action::TryFiles {
                        root: Arc::new(FileLookup::new(root, global).with_context(|| {
                            format!("could not open try_files root {}", root.display())
                        })?),
                        paths: paths.clone().into(),
                        status: *status,
                        policy: *policy,
                    },
                    HttpAction::Respond { response } => {
                        Action::Respond(Respond::new(response, site)?)
                    }
                    HttpAction::S3Decoy(cfg) => Action::S3Decoy(cfg.clone()),
                    HttpAction::ReverseProxy { upstreams, proxy } => {
                        Action::Proxy(ProxyHandler::new(
                            upstreams,
                            proxy,
                            h2_config_from(global),
                            global.tcp_keepalive,
                        )?)
                    }
                    HttpAction::FileServer { root, index } => Action::Files(
                        StaticFiles::with_root(
                            root,
                            index,
                            &site.ordered_response_headers(),
                            global,
                        )
                        .with_context(|| {
                            format!("could not open file_server root {}", root.display())
                        })?,
                    ),
                    HttpAction::RateLimit(limit) => {
                        limit.validate()?;
                        let zones = limit
                            .zones
                            .iter()
                            .map(|zone| -> Result<CompiledRateLimitZone> {
                                let matcher = zone.matcher.as_ref().map(Match::new).transpose()?;
                                Ok(CompiledRateLimitZone {
                                    name: zone.name.clone(),
                                    key: crate::rate_limit::parse_rate_limit_key(&zone.key),
                                    ipv4_prefix: zone.ipv4_prefix,
                                    ipv6_prefix: zone.ipv6_prefix,
                                    matcher,
                                    limiter: crate::rate_limit::ZoneLimiter::new(
                                        zone.events,
                                        Duration::from_secs(zone.window_secs),
                                        zone.ipv4_prefix,
                                        zone.ipv6_prefix,
                                    ),
                                })
                            })
                            .collect::<Result<Vec<_>>>()?;
                        Action::RateLimit(Arc::new(CompiledRateLimit {
                            zones,
                            jitter: limit.jitter,
                            log_key: limit.log_key,
                        }))
                    }
                    HttpAction::Waf(waf) => {
                        Action::Waf(Arc::new(crate::waf::WafEngine::compile(waf)?))
                    }
                    HttpAction::AccessLog { enabled } => Action::AccessLog(*enabled),
                };
                Ok(Self { matcher, action })
            })
            .collect()
    }
}

struct RouteCursor<'a> {
    remaining: &'a [Route],
    ordered: bool,
    handled: bool,
    rewrite_matcher: Option<&'a Match>,
    rewrite_chain_matched: bool,
    rewritten: bool,
}

impl<'a> RouteCursor<'a> {
    fn new(remaining: &'a [Route], ordered: bool) -> Self {
        Self {
            remaining,
            ordered,
            handled: false,
            rewrite_matcher: None,
            rewrite_chain_matched: false,
            rewritten: false,
        }
    }
}

#[derive(Clone)]
struct Peer {
    address: SocketAddr,
    forwarded_for: HeaderValue,
}

impl Peer {
    fn new(address: SocketAddr) -> Result<Self, header::InvalidHeaderValue> {
        let canonical = address.ip().to_canonical();
        Ok(Self {
            address: SocketAddr::new(canonical, address.port()),
            forwarded_for: HeaderValue::try_from(canonical.to_string())?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct ClientIpInfo {
    direct_ip: IpAddr,
    client_ip: IpAddr,
    trusted: bool,
    from_dedicated_header: bool,
}

fn trim_ascii_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn parse_client_ip_token(text: &str) -> Option<IpAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr.ip());
    }
    if let Some(inner) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<std::net::Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    None
}

/// Walks comma-separated header values right-to-left, canonicalizing valid `IpAddr`s
/// (including `IP:port`, `[IPv6]:port`, and `[IPv6]` tokens) and stopping on the first
/// malformed token so earlier spoofed tokens are never trusted.
/// Returns the rightmost valid IP not in `trusted` (or the leftmost valid IP if all hops
/// in the header were trusted).
fn extract_client_ip_from_values<'a>(
    values: impl DoubleEndedIterator<Item = &'a [u8]>,
    trusted: &crate::ip_set::IpSet,
) -> Option<IpAddr> {
    let mut leftmost_trusted: Option<IpAddr> = None;
    for value in values.rev() {
        for raw in value.rsplit(|&b| b == b',') {
            let token = trim_ascii_ows(raw);
            if token.is_empty() {
                return leftmost_trusted;
            }
            let Ok(text) = std::str::from_utf8(token) else {
                return leftmost_trusted;
            };
            let Some(ip) = parse_client_ip_token(text) else {
                return leftmost_trusted;
            };
            let canonical = ip.to_canonical();
            if !trusted.contains(canonical) {
                return Some(canonical);
            }
            leftmost_trusted = Some(canonical);
        }
    }
    leftmost_trusted
}

fn rewrite_proxy_addresses(
    ips: Option<ClientIpInfo>,
    addresses: Option<Addresses>,
) -> Option<Addresses> {
    match (ips, addresses) {
        (Some(info), Some(addrs)) if info.trusted && info.client_ip != info.direct_ip => {
            let dst_port = addrs.destination.port();
            let dst_ip = match (info.client_ip, addrs.destination.ip().to_canonical()) {
                (IpAddr::V4(_), IpAddr::V4(v4)) => IpAddr::V4(v4),
                (IpAddr::V4(_), IpAddr::V6(_)) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                (IpAddr::V6(_), IpAddr::V6(v6)) => IpAddr::V6(v6),
                (IpAddr::V6(_), IpAddr::V4(_)) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            };
            Some(Addresses {
                source: SocketAddr::new(info.client_ip, 0),
                destination: SocketAddr::new(dst_ip, dst_port),
            })
        }
        (_, addrs) => addrs,
    }
}

fn resolve_client_ip_info(
    direct_ip: IpAddr,
    trusted: Option<&crate::ip_set::IpSet>,
    headers: &HeaderMap,
    header_names: &[HeaderName],
) -> ClientIpInfo {
    let direct = direct_ip.to_canonical();
    let Some(trusted_set) = trusted else {
        return ClientIpInfo {
            direct_ip: direct,
            client_ip: direct,
            trusted: false,
            from_dedicated_header: false,
        };
    };
    if !trusted_set.contains(direct) {
        return ClientIpInfo {
            direct_ip: direct,
            client_ip: direct,
            trusted: false,
            from_dedicated_header: false,
        };
    }
    for name in header_names {
        let values = headers.get_all(name);
        if values.iter().next().is_none() {
            continue;
        }
        let collected: Vec<&[u8]> = values.iter().map(HeaderValue::as_bytes).collect();
        if let Some(ip) = extract_client_ip_from_values(collected.into_iter(), trusted_set) {
            return ClientIpInfo {
                direct_ip: direct,
                client_ip: ip,
                trusted: true,
                from_dedicated_header: *name != X_FORWARDED_FOR,
            };
        }
    }
    ClientIpInfo {
        direct_ip: direct,
        client_ip: direct,
        trusted: true,
        from_dedicated_header: false,
    }
}

#[cfg(test)]
fn resolve_client_ip(
    direct_ip: IpAddr,
    trusted: Option<&crate::ip_set::IpSet>,
    headers: &HeaderMap,
    header_names: &[HeaderName],
) -> (IpAddr, bool) {
    let info = resolve_client_ip_info(direct_ip, trusted, headers, header_names);
    (info.client_ip, info.trusted)
}

enum BufferedRequestBody {
    Complete(Bytes),
    Prefix(Bytes),
}

enum ClientReportOutcome {
    Handled(Response<Body>),
    Fallthrough(Option<BufferedRequestBody>),
}

enum XhttpDispatch {
    Handled(Response<Body>),
    PassThrough(Option<BufferedRequestBody>),
}

impl BufferedRequestBody {
    fn is_empty(&self) -> bool {
        match self {
            Self::Complete(bytes) | Self::Prefix(bytes) => bytes.is_empty(),
        }
    }
}

struct RouteRequest<'a> {
    request: &'a mut Request<Option<Incoming>>,
    buffered_body: Option<BufferedRequestBody>,
    site: &'a Site,
    peer: Option<&'a Peer>,
    ips: Option<ClientIpInfo>,
    secure: bool,
    connections: &'a crate::runtime::Connections,
    captures: RouteCaptures,
    immediate_headers: HeaderMap,
    immediate_replacements: HashSet<HeaderName>,
    ordered_immediate_headers: Vec<(String, String)>,
    immediate_suppress_server: bool,
    stripped_prefix: String,
    request_id: Option<String>,
    access_log: bool,
}

#[derive(Clone, Default)]
struct OrderedCustomHeaders(Vec<(String, String)>);

#[derive(Clone, Copy)]
struct ServerHeaderSuppressed;

fn ordered_set_in_place(list: &mut Vec<(String, String)>, raw_name: &str, value: String) {
    let mut replaced = false;
    list.retain_mut(|(existing, existing_val)| {
        if existing.eq_ignore_ascii_case(raw_name) {
            if !replaced {
                *existing = raw_name.to_owned();
                *existing_val = value.clone();
                replaced = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    if !replaced {
        list.push((raw_name.to_owned(), value));
    }
}

fn ordered_delete_pattern(list: &mut Vec<(String, String)>, pattern: &str) -> bool {
    let mut deleted_server = false;
    list.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        if let Ok(hn) = HeaderName::from_bytes(lower.as_bytes())
            && protected_response_header(&hn)
        {
            return true;
        }
        let matched = header_value_matches(pattern.as_bytes(), lower.as_bytes());
        if matched && lower == "server" {
            deleted_server = true;
        }
        !matched
    });
    if pattern == "*"
        || pattern.eq_ignore_ascii_case("server")
        || header_value_matches(pattern.as_bytes(), b"server")
    {
        deleted_server = true;
    }
    deleted_server
}

struct RouteError {
    status: StatusCode,
    message: String,
    trailing_newline: bool,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl RouteError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        let raw = message.into();
        let trailing_newline = raw.ends_with('\n');
        let message = if trailing_newline {
            raw.trim_end_matches('\n').to_owned()
        } else {
            raw
        };
        Self {
            status,
            message,
            trailing_newline,
            headers: Vec::new(),
        }
    }

    fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    fn response(&self) -> Response<Body> {
        let body = if self.trailing_newline && !self.message.is_empty() {
            Cow::Owned(format!("{}\n", self.message))
        } else {
            Cow::Borrowed(self.message.as_str())
        };
        let mut response = text_response(self.status, &body);
        for (name, value) in &self.headers {
            response.headers_mut().insert(name.clone(), value.clone());
        }
        response
    }

    fn empty_response(&self) -> Response<Body> {
        let mut response = route_empty_response();
        *response.status_mut() = self.status;
        for (name, value) in &self.headers {
            response.headers_mut().insert(name.clone(), value.clone());
        }
        response
    }
}

pub(crate) fn empty_body() -> Body {
    Body::Empty
}

fn route_empty_response() -> Response<Body> {
    Response::new(Body::Empty)
}

const REWRITE_PATH_ENCODE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'`');

fn replace_uri(uri: &mut Uri, target: &str) -> Result<()> {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (if path.is_empty() { uri.path() } else { path }, Some(query)),
        None => (target, uri.query()),
    };
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('#')
        || query.is_some_and(|query| query.contains('#'))
    {
        anyhow::bail!("rewrite must produce an origin URI");
    }
    let path = Cow::from(percent_encoding::utf8_percent_encode(
        path,
        REWRITE_PATH_ENCODE,
    ));
    let path_and_query = if let Some(query) = query.filter(|query| !query.is_empty()) {
        format!("{path}?{query}").parse::<http::uri::PathAndQuery>()?
    } else {
        path.as_ref().parse::<http::uri::PathAndQuery>()?
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query);
    *uri = Uri::from_parts(parts)?;
    Ok(())
}

fn expression_value(
    name: &str,
    request: &Request<Option<Incoming>>,
    ips: Option<ClientIpInfo>,
    secure: bool,
    error: Option<&RouteError>,
    captures: &RouteCaptures,
    staged: &[(String, CaptureGroup)],
) -> cel::Value {
    match name {
        "http.request.uri.path.escaped" => request.uri().path().into(),
        "path" | "http.request.uri.path" => {
            percent_encoding::percent_decode_str(request.uri().path())
                .decode_utf8_lossy()
                .into_owned()
                .into()
        }
        "query" | "http.request.uri.query" => request.uri().query().unwrap_or_default().into(),
        "uri" | "http.request.uri" => request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str())
            .into(),
        "method" | "http.request.method" => request.method().as_str().into(),
        "host" | "http.request.host" => request_host(request)
            .map(Cow::into_owned)
            .unwrap_or_default()
            .into(),
        "scheme" | "http.request.scheme" => (if secure { "https" } else { "http" }).into(),
        "remote_host" | "http.request.remote.host" => ips
            .map(|info| cel::Value::from(info.direct_ip.to_string()))
            .unwrap_or_else(|| cel::Value::from("")),
        "client_ip" | "http.vars.client_ip" => ips
            .map(|info| cel::Value::from(info.client_ip.to_string()))
            .unwrap_or_else(|| cel::Value::from("")),
        "err.status_code" | "http.error.status_code" => error
            .map(|error| cel::Value::Int(i64::from(error.status.as_u16())))
            .unwrap_or(cel::Value::Int(0)),
        "err.message" | "http.error.message" => error
            .map(|error| error.message.clone().into())
            .unwrap_or_else(|| cel::Value::from("")),
        name if name.starts_with("header.") || name.starts_with("http.request.header.") => {
            let field = name
                .strip_prefix("header.")
                .or_else(|| name.strip_prefix("http.request.header."))
                .expect("header prefix");
            let host = field
                .eq_ignore_ascii_case("host")
                .then(|| request.uri().authority())
                .flatten();
            host.map(|authority| authority.as_str().into())
                .or_else(|| {
                    request
                        .headers()
                        .get_all(field)
                        .iter()
                        .map(|value| String::from_utf8_lossy(value.as_bytes()))
                        .reduce(|left, right| Cow::Owned(format!("{left},{right}")))
                        .map(|value| value.into_owned().into())
                })
                .unwrap_or_else(|| cel::Value::from(""))
        }
        name => captures
            .value_with_staged(name, staged)
            .map(cel::Value::from)
            .unwrap_or_else(|| cel::Value::from("")),
    }
}

fn generate_request_id() -> String {
    static SEED: OnceLock<(u64, u64)> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let (seed_hi, seed_lo) = *SEED.get_or_init(|| {
        let mut bytes = [0u8; 16];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
        (
            u64::from_ne_bytes(bytes[..8].try_into().expect("8 bytes")),
            u64::from_ne_bytes(bytes[8..].try_into().expect("8 bytes")),
        )
    });
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let splitmix = |mut z: u64| -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let hi = splitmix(seed_hi.wrapping_add(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    let lo = splitmix(seed_lo.wrapping_add(seq.wrapping_mul(0x517c_c1b7_2722_0a95)));
    format!("{hi:016x}{lo:016x}")
}

fn request_value<'a>(name: &str, uri: &'a Uri) -> Option<&'a str> {
    match name {
        "path" | "http.request.uri.path" | "http.request.uri.path.escaped" => Some(uri.path()),
        "query" | "http.request.uri.query" => Some(uri.query().unwrap_or_default()),
        "uri" | "http.request.uri" => Some(uri.path_and_query().map_or("/", |path| path.as_str())),
        _ => None,
    }
}

fn expand_request_values<'a>(template: &'a str, uri: &Uri) -> Cow<'a, str> {
    expand_values(template, uri, None, None, None)
}

fn expand_values<'a>(
    template: &'a str,
    uri: &Uri,
    error: Option<&RouteError>,
    captures: Option<&RouteCaptures>,
    ips: Option<ClientIpInfo>,
) -> Cow<'a, str> {
    let mut request_id = None;
    expand_values_full(
        template,
        uri,
        None,
        None,
        error,
        captures,
        ips,
        &mut request_id,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_values_full<'a>(
    template: &'a str,
    uri: &Uri,
    host: Option<&str>,
    method: Option<&str>,
    error: Option<&RouteError>,
    captures: Option<&RouteCaptures>,
    ips: Option<ClientIpInfo>,
    request_id: &mut Option<String>,
    file_pattern: bool,
) -> Cow<'a, str> {
    expand_values_full_ctx(
        template,
        uri,
        host,
        method,
        None,
        None,
        error,
        captures,
        ips,
        request_id,
        file_pattern,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_values_full_ctx<'a>(
    template: &'a str,
    uri: &Uri,
    host: Option<&str>,
    method: Option<&str>,
    headers: Option<&HeaderMap>,
    secure: Option<bool>,
    error: Option<&RouteError>,
    captures: Option<&RouteCaptures>,
    ips: Option<ClientIpInfo>,
    request_id: &mut Option<String>,
    file_pattern: bool,
    uri_target: bool,
) -> Cow<'a, str> {
    const GLOB_LITERAL: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
        .add(b'*')
        .add(b'?')
        .add(b'[')
        .add(b']')
        .add(b'\\')
        .add(b'#');

    #[inline]
    fn push_expanded(output: &mut String, value: &str, file_pattern: bool) {
        if file_pattern {
            output.extend(percent_encoding::utf8_percent_encode(value, GLOB_LITERAL));
        } else {
            output.push_str(value);
        }
    }

    let Some((first, mut rest)) = template.split_once('{') else {
        return Cow::Borrowed(template);
    };
    let mut output = String::with_capacity(template.len());
    output.push_str(first);
    loop {
        if let Some((name, tail)) = rest.split_once('}') {
            if matches!(name, "err.status_code" | "http.error.status_code") {
                if let Some(error) = error {
                    output.push_str(error.status.as_str());
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(name, "err.status_text" | "http.error.status_text") {
                if let Some(error) = error {
                    output.push_str(error.status.canonical_reason().unwrap_or(""));
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(name, "err.message" | "http.error.message") {
                if let Some(error) = error {
                    push_expanded(&mut output, &error.message, file_pattern);
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(name, "request_id" | "http.request.uuid") {
                let id = request_id.get_or_insert_with(generate_request_id);
                output.push_str(id);
            } else if matches!(name, "host" | "http.request.host") {
                if let Some(host) = host {
                    push_expanded(&mut output, host, file_pattern);
                } else if headers.is_none() && !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(name, "method" | "http.request.method") {
                if let Some(method) = method {
                    output.push_str(method);
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(name, "scheme" | "http.request.scheme") {
                if let Some(sec) = secure {
                    output.push_str(if sec { "https" } else { "http" });
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(name, "client_ip" | "http.vars.client_ip") {
                if let Some(info) = ips {
                    output.push_str(&info.client_ip.to_string());
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if matches!(
                name,
                "remote_host" | "http.request.remote.host" | "remote_ip" | "http.request.remote.ip"
            ) {
                if let Some(info) = ips {
                    output.push_str(&info.direct_ip.to_string());
                } else if !uri_target {
                    output.push('{');
                    output.push_str(name);
                    output.push('}');
                }
            } else if let Some(field) = name
                .strip_prefix("header.")
                .or_else(|| name.strip_prefix("http.request.header."))
                .filter(|f| !f.is_empty())
                && (headers.is_some()
                    || uri_target
                    || (field.eq_ignore_ascii_case("host") && uri.authority().is_some()))
            {
                if field.eq_ignore_ascii_case("host")
                    && let Some(authority) = uri.authority()
                {
                    push_expanded(&mut output, authority.as_str(), file_pattern);
                } else if let Some(hdrs) = headers {
                    let mut first_val = true;
                    for value in hdrs.get_all(field) {
                        if !first_val {
                            output.push(',');
                        }
                        first_val = false;
                        let s = String::from_utf8_lossy(value.as_bytes());
                        push_expanded(&mut output, &s, file_pattern);
                    }
                }
            } else if file_pattern && matches!(name, "uri" | "http.request.uri") {
                push_expanded(&mut output, uri.path(), true);
            } else if let Some(value) = request_value(name, uri)
                .or_else(|| captures.and_then(|captures| captures.value(name)))
            {
                push_expanded(&mut output, value, file_pattern);
            } else if uri_target && (name.starts_with("re.") || name.starts_with("http.regexp.")) {
                // Unmatched optional regexp capture in a validated URI target expands to "".
            } else {
                output.push('{');
                output.push_str(name);
                output.push('}');
            }
            rest = tail;
        } else {
            output.push('{');
            output.push_str(rest);
            break;
        }
        if let Some((literal, tail)) = rest.split_once('{') {
            output.push_str(literal);
            rest = tail;
        } else {
            output.push_str(rest);
            break;
        }
    }
    Cow::Owned(output)
}

fn select_try_file(
    root: &FileLookup,
    candidates: Vec<(String, Option<String>)>,
    policy: TryFilesPolicy,
) -> Option<String> {
    let first_match = matches!(
        policy,
        TryFilesPolicy::FirstExist | TryFilesPolicy::FirstExistFallback
    );
    let mut selected: Option<((String, Option<String>), std::fs::Metadata)> = None;
    let mut candidates = candidates.into_iter().peekable();
    while let Some((path, query)) = candidates.next() {
        let end_of_group =
            query.is_some() || candidates.peek().is_none_or(|(_, query)| query.is_some());
        for (path, metadata) in root.candidates(
            &path,
            first_match && !(policy == TryFilesPolicy::FirstExistFallback && end_of_group),
        ) {
            if first_match {
                return Some(try_file_target(path, query));
            }
            let preferable = match (policy, &selected) {
                (_, None) => true,
                (TryFilesPolicy::LargestSize, Some((_, info))) => metadata.len() > info.len(),
                (TryFilesPolicy::SmallestSize, Some((_, info))) => metadata.len() < info.len(),
                (TryFilesPolicy::MostRecentlyModified, Some((_, info))) => {
                    metadata.modified().ok() > info.modified().ok()
                }
                _ => false,
            };
            if preferable {
                selected = Some(((path, query.clone()), metadata));
            }
        }
        if end_of_group && let Some(((path, query), _)) = selected.take() {
            return Some(try_file_target(path, query));
        }
    }
    None
}

fn try_file_target(path: String, query: Option<String>) -> String {
    match query {
        Some(query) => format!("{path}?{query}"),
        None => path,
    }
}

fn strip_prefix_from_path<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let raw = path.as_bytes();
    let mut offset = 0;
    for expected in prefix.bytes() {
        let &first = raw.get(offset)?;
        let decoded = if first == b'%' {
            let bytes = raw.get(offset + 1..offset + 3)?;
            let byte = hex_byte(bytes[0], bytes[1])?;
            offset += 3;
            byte
        } else {
            offset += 1;
            first
        };
        if !decoded.eq_ignore_ascii_case(&expected) {
            return None;
        }
    }
    path.get(offset..)
}

const HANDLE_PATH_ENCODE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'\\')
    .add(b'^')
    .add(b'|');

fn trim_leading_slashes(mut s: &str) -> &str {
    loop {
        if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else if s.len() >= 3
            && s.as_bytes()[0] == b'%'
            && s.as_bytes()[1..3].eq_ignore_ascii_case(b"2f")
        {
            s = &s[3..];
        } else {
            return s;
        }
    }
}

fn path_needs_cleaning_for_strip(path: &str) -> bool {
    if path.contains("//") || path.contains('\\') {
        return true;
    }
    if path.as_bytes().windows(3).any(|w| {
        w[0] == b'%'
            && w[1] == b'2'
            && (w[2] == b'e' || w[2] == b'E' || w[2] == b'f' || w[2] == b'F')
    }) {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

fn strip_route_prefix(uri: &mut Uri, prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }
    let target = if !path_needs_cleaning_for_strip(uri.path())
        && let Some(suffix) = strip_prefix_from_path(uri.path(), prefix)
    {
        let trimmed = trim_leading_slashes(suffix);
        format!("/{trimmed}")
    } else {
        let decoded = percent_encoding::percent_decode_str(uri.path()).decode_utf8_lossy();
        let cleaned = clean_path(&decoded, true);
        let c_bytes = cleaned.as_bytes();
        let p_bytes = prefix.as_bytes();
        let Some(suffix) = (c_bytes.len() >= p_bytes.len()
            && c_bytes[..p_bytes.len()].eq_ignore_ascii_case(p_bytes))
        .then(|| &cleaned[p_bytes.len()..]) else {
            anyhow::bail!("path did not match handle_path prefix");
        };
        let trimmed = suffix.trim_start_matches('/');
        let encoded = percent_encoding::utf8_percent_encode(trimmed, HANDLE_PATH_ENCODE);
        format!("/{encoded}")
    };
    replace_uri(uri, &target)
}

fn h2_config_from(config: &Config) -> crate::h2c_pool::H2Config {
    crate::h2c_pool::H2Config {
        keepalive_interval: config.h2_keepalive_interval(),
        keepalive_timeout: Duration::from_secs(config.h2_keepalive_timeout_secs),
        max_frame_size: config.effective_h2_max_frame_size(),
        max_concurrent_streams: config.effective_h2_max_concurrent_streams(),
        initial_stream_window_size: config.effective_h2_initial_stream_window_size(),
        initial_connection_window_size: config.effective_h2_initial_connection_window_size(),
        stream_window_limit: config.effective_h2_stream_window_limit(),
        h2c_initial_stream_window_size: config.h2c_initial_stream_window_size,
        h2c_initial_connection_window_size: config.h2c_initial_connection_window_size,
        profile: config.effective_h2_profile(),
        retry_stale_get: config.h2c_retry_stale_get,
    }
}

pub(crate) fn monotonic_ms() -> u64 {
    static EPOCH: OnceLock<std::time::Instant> = OnceLock::new();
    let elapsed = EPOCH.get_or_init(std::time::Instant::now).elapsed();
    elapsed.as_millis().min((u64::MAX - 1) as u128) as u64 + 1
}

pub(crate) struct Upstream {
    scheme: http::uri::Scheme,
    authority: http::uri::Authority,
    display: String,
    origin_uri: Uri,
    fast_target: crate::http1_proxy_fast::UpstreamTarget,
    #[cfg(unix)]
    unix_path: Option<PathBuf>,
    host_header: HeaderValue,
    h2c: bool,
    h2c_max_streams_per_conn: usize,
    healthy: AtomicBool,
    unhealthy_until_ms: AtomicU64,
    h2c_pool: std::sync::OnceLock<crate::h2c_pool::Pool>,
    http1_pool: std::sync::OnceLock<Arc<crate::http1_pool::Pool>>,
    raw_pool: std::sync::OnceLock<Arc<crate::http1_proxy_fast::RawTcpPool>>,
}

impl Upstream {
    #[cfg(test)]
    fn new(raw: &str) -> Result<Self> {
        Self::with_h2c_max_streams_per_conn(raw, crate::h2c_pool::DEFAULT_MAX_STREAMS_PER_CONN)
    }

    fn with_h2c_max_streams_per_conn(raw: &str, h2c_max_streams_per_conn: usize) -> Result<Self> {
        #[cfg(unix)]
        if let Some((h2c, path)) = crate::config::parse_http_unix_upstream(raw) {
            let path_buf = PathBuf::from(path);
            let scheme = http::uri::Scheme::HTTP;
            let authority = http::uri::Authority::from_static("localhost");
            let origin_uri = Uri::builder()
                .scheme(scheme.clone())
                .authority(authority.clone())
                .path_and_query(http::uri::PathAndQuery::from_static("/"))
                .build()?;
            return Ok(Self {
                scheme,
                authority,
                display: raw.to_owned(),
                origin_uri,
                fast_target: crate::http1_proxy_fast::UpstreamTarget::from_unix(path_buf.clone()),
                unix_path: Some(path_buf),
                host_header: HeaderValue::from_static("localhost"),
                h2c,
                h2c_max_streams_per_conn,
                healthy: AtomicBool::new(true),
                unhealthy_until_ms: AtomicU64::new(0),
                h2c_pool: Default::default(),
                http1_pool: Default::default(),
                raw_pool: Default::default(),
            });
        }
        let url = url::Url::parse(raw)?;
        let h2c = url.scheme() == "h2c";
        let authority_str = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let scheme: http::uri::Scheme = if h2c { "http" } else { url.scheme() }.parse()?;
        let authority: http::uri::Authority = authority_str.parse()?;
        let default_port = if scheme == http::uri::Scheme::HTTPS {
            443
        } else {
            80
        };
        let fast_target =
            crate::http1_proxy_fast::UpstreamTarget::from_authority(&authority, default_port);
        let origin_uri = Uri::builder()
            .scheme(scheme.clone())
            .authority(authority.clone())
            .path_and_query(http::uri::PathAndQuery::from_static("/"))
            .build()?;
        Ok(Self {
            scheme,
            authority,
            display: authority_str.to_owned(),
            origin_uri,
            fast_target,
            #[cfg(unix)]
            unix_path: None,
            host_header: HeaderValue::from_str(authority_str)?,
            h2c,
            h2c_max_streams_per_conn,
            healthy: AtomicBool::new(true),
            unhealthy_until_ms: AtomicU64::new(0),
            h2c_pool: Default::default(),
            http1_pool: Default::default(),
            raw_pool: Default::default(),
        })
    }

    fn h2c_pool(&self) -> &crate::h2c_pool::Pool {
        self.h2c_pool.get_or_init(|| {
            crate::h2c_pool::Pool::with_max_streams_per_conn(self.h2c_max_streams_per_conn)
        })
    }

    pub(crate) fn fast_target(&self) -> &crate::http1_proxy_fast::UpstreamTarget {
        &self.fast_target
    }

    pub(crate) fn raw_pool(&self) -> &Arc<crate::http1_proxy_fast::RawTcpPool> {
        self.raw_pool.get_or_init(Default::default)
    }

    pub(crate) fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub(crate) fn is_in_cooldown(&self, now_ms: u64) -> bool {
        let until = self.unhealthy_until_ms.load(Ordering::Relaxed);
        until != 0 && now_ms < until
    }

    pub(crate) fn mark_passive_unhealthy(&self, duration: Duration) {
        if duration.is_zero() {
            return;
        }
        let until =
            monotonic_ms().saturating_add(duration.as_millis().min(u64::MAX as u128) as u64);
        self.unhealthy_until_ms.store(until, Ordering::Relaxed);
    }

    pub(crate) fn clear_passive_unhealthy(&self) {
        if self.unhealthy_until_ms.load(Ordering::Relaxed) != 0 {
            self.unhealthy_until_ms.store(0, Ordering::Relaxed);
        }
    }

    pub(crate) fn authority_str(&self) -> &str {
        &self.display
    }

    fn http1_target<'a>(
        &'a self,
        connector: &'a HttpConnector,
        connect_timeout: Duration,
    ) -> crate::http1_pool::Http1Target<'a> {
        #[cfg(unix)]
        if let Some(path) = &self.unix_path {
            return crate::http1_pool::Http1Target::Unix(path, connect_timeout);
        }
        let _ = connect_timeout;
        crate::http1_pool::Http1Target::Tcp(connector, &self.origin_uri)
    }

    fn apply_host(&self, headers: &mut HeaderMap) {
        if self.scheme == http::uri::Scheme::HTTPS || !headers.contains_key(HOST) {
            headers.insert(HOST, self.host_header.clone());
        }
    }

    fn uri(&self, path: http::uri::PathAndQuery) -> Result<Uri, http::Error> {
        Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
    }
}

pub(crate) enum HeaderOpValue {
    Static(HeaderValue),
    Dynamic(String),
}

pub(crate) struct HeaderOperation {
    name: HeaderName,
    raw_name: String,
    value: Option<HeaderOpValue>,
    append: bool,
}

struct ProxyPlaceholderCtx<'a> {
    method: &'a Method,
    uri: &'a Uri,
    headers: Option<&'a HeaderMap>,
    ips: Option<ClientIpInfo>,
    secure: bool,
    upstream_hostport: &'a str,
}

fn template_uses_only_ip_placeholders(template: &str) -> bool {
    let mut rest = template;
    while let Some((_, after_open)) = rest.split_once('{') {
        let Some((name, tail)) = after_open.split_once('}') else {
            return false;
        };
        if !matches!(
            name,
            "client_ip"
                | "http.vars.client_ip"
                | "remote_ip"
                | "remote_host"
                | "http.request.remote.ip"
                | "http.request.remote.host"
        ) {
            return false;
        }
        rest = tail;
    }
    true
}

fn expand_proxy_header_template<'a>(
    template: &'a str,
    ctx: &ProxyPlaceholderCtx<'_>,
) -> Cow<'a, str> {
    let Some((first, mut rest)) = template.split_once('{') else {
        return Cow::Borrowed(template);
    };
    let mut out = String::with_capacity(template.len() + 16);
    out.push_str(first);
    loop {
        if let Some((name, tail)) = rest.split_once('}') {
            match name {
                "client_ip" | "http.vars.client_ip" => {
                    if let Some(info) = ctx.ips {
                        use std::fmt::Write as _;
                        let _ = write!(out, "{}", info.client_ip);
                    }
                }
                "remote_ip"
                | "remote_host"
                | "http.request.remote.ip"
                | "http.request.remote.host" => {
                    if let Some(info) = ctx.ips {
                        use std::fmt::Write as _;
                        let _ = write!(out, "{}", info.direct_ip);
                    }
                }
                "host" | "http.request.host" => {
                    if let Some(authority) = ctx.uri.authority().map_or_else(
                        || {
                            ctx.headers
                                .and_then(|h| h.get(HOST))
                                .and_then(|v| v.to_str().ok())
                        },
                        |a| Some(a.as_str()),
                    ) && let Some(host) = parse_authority_host(authority)
                    {
                        out.push_str(&host);
                    }
                }
                "scheme" | "http.request.scheme" => {
                    out.push_str(if ctx.secure { "https" } else { "http" });
                }
                "method" | "http.request.method" => {
                    out.push_str(ctx.method.as_str());
                }
                "path" | "http.request.uri.path" => {
                    out.push_str(ctx.uri.path());
                }
                "query" | "http.request.uri.query" => {
                    out.push_str(ctx.uri.query().unwrap_or_default());
                }
                "uri" | "http.request.uri" => {
                    out.push_str(ctx.uri.path_and_query().map_or("/", |pq| pq.as_str()));
                }
                "upstream_hostport" | "http.reverse_proxy.upstream.hostport" => {
                    out.push_str(ctx.upstream_hostport);
                }
                _ if name.starts_with("http.request.header.") => {
                    let field = &name["http.request.header.".len()..];
                    if field.eq_ignore_ascii_case("host")
                        && let Some(authority) = ctx.uri.authority()
                    {
                        out.push_str(authority.as_str());
                    } else if let Some(headers) = ctx.headers {
                        let mut first_val = true;
                        for value in headers.get_all(field) {
                            if !first_val {
                                out.push(',');
                            }
                            first_val = false;
                            out.push_str(&String::from_utf8_lossy(value.as_bytes()));
                        }
                    }
                }
                _ => {
                    out.push('{');
                    out.push_str(name);
                    out.push('}');
                }
            }
            rest = tail;
        } else {
            out.push('{');
            out.push_str(rest);
            break;
        }
        if let Some((literal, tail)) = rest.split_once('{') {
            out.push_str(literal);
            rest = tail;
        } else {
            out.push_str(rest);
            break;
        }
    }
    Cow::Owned(out)
}

impl HeaderOperation {
    pub(crate) fn name(&self) -> &HeaderName {
        &self.name
    }

    pub(crate) fn raw_name(&self) -> &str {
        &self.raw_name
    }

    pub(crate) fn value(&self) -> Option<&HeaderOpValue> {
        self.value.as_ref()
    }

    pub(crate) fn append(&self) -> bool {
        self.append
    }

    pub(crate) fn is_dynamic(&self) -> bool {
        matches!(self.value, Some(HeaderOpValue::Dynamic(_)))
    }

    fn is_static_or_delete(&self) -> bool {
        !self.is_dynamic()
    }

    fn is_fast_proxy_up_compatible(&self) -> bool {
        match &self.value {
            None | Some(HeaderOpValue::Static(_)) => true,
            Some(HeaderOpValue::Dynamic(tpl)) => template_uses_only_ip_placeholders(tpl),
        }
    }

    pub(crate) fn new(header: &ProxyHeader) -> Result<Self> {
        let name = header.name.strip_prefix(['+', '-']).unwrap_or(&header.name);
        let value = match header.value.as_deref() {
            Some(raw) if raw.contains('{') => {
                HeaderValue::from_str(raw)?;
                crate::config::validate_proxy_header_placeholders(raw)?;
                Some(HeaderOpValue::Dynamic(raw.to_owned()))
            }
            Some(raw) => Some(HeaderOpValue::Static(HeaderValue::from_str(raw)?)),
            None => None,
        };
        Ok(Self {
            name: HeaderName::from_bytes(name.as_bytes())?,
            raw_name: name.to_owned(),
            value,
            append: header.name.starts_with('+'),
        })
    }

    fn apply_all_with(
        operations: &[Self],
        headers: &mut HeaderMap,
        ctx: Option<&ProxyPlaceholderCtx<'_>>,
    ) {
        Self::apply_all_with_ordered(operations, headers, ctx, None, None);
    }

    fn apply_all_with_ordered(
        operations: &[Self],
        headers: &mut HeaderMap,
        ctx: Option<&ProxyPlaceholderCtx<'_>>,
        mut ordered: Option<&mut Vec<(String, String)>>,
        mut suppress_server: Option<&mut bool>,
    ) {
        if operations.is_empty() {
            return;
        }
        for operation in operations {
            match &operation.value {
                None => {
                    operation.apply(headers, None);
                    if let Some(list) = ordered.as_deref_mut() {
                        list.retain(|(n, _)| !n.eq_ignore_ascii_case(&operation.raw_name));
                    }
                    if operation.name == header::SERVER
                        && let Some(sup) = suppress_server.as_deref_mut()
                    {
                        *sup = true;
                    }
                }
                Some(HeaderOpValue::Static(value)) => {
                    operation.apply(headers, Some(value.clone()));
                    if let Some(list) = ordered.as_deref_mut()
                        && let Ok(s) = value.to_str()
                    {
                        if operation.append {
                            list.push((operation.raw_name.clone(), s.to_owned()));
                        } else {
                            ordered_set_in_place(list, &operation.raw_name, s.to_owned());
                        }
                    }
                    if operation.name == header::SERVER
                        && let Some(sup) = suppress_server.as_deref_mut()
                    {
                        *sup = false;
                    }
                }
                Some(HeaderOpValue::Dynamic(template)) => {
                    if let Some(ctx) = ctx {
                        let expanded = expand_proxy_header_template(template, ctx);
                        if let Ok(value) = HeaderValue::from_bytes(expanded.as_bytes()) {
                            operation.apply(headers, Some(value));
                            if let Some(list) = ordered.as_deref_mut() {
                                if operation.append {
                                    list.push((operation.raw_name.clone(), expanded.into_owned()));
                                } else {
                                    ordered_set_in_place(
                                        list,
                                        &operation.raw_name,
                                        expanded.into_owned(),
                                    );
                                }
                            }
                            if operation.name == header::SERVER
                                && let Some(sup) = suppress_server.as_deref_mut()
                            {
                                *sup = false;
                            }
                        }
                    }
                }
            }
        }
    }

    fn apply(&self, headers: &mut HeaderMap, value: Option<HeaderValue>) {
        match value {
            Some(value) if self.append => {
                headers.append(&self.name, value);
            }
            Some(value) => {
                headers.insert(&self.name, value);
            }
            None => {
                headers.remove(&self.name);
            }
        }
    }
}

enum HeaderTemplate {
    Static(HeaderValue),
    Dynamic(String),
}

impl HeaderTemplate {
    fn new(value: String) -> Self {
        if !value.contains('{')
            && let Ok(parsed) = HeaderValue::from_bytes(value.as_bytes())
        {
            Self::Static(parsed)
        } else {
            Self::Dynamic(value)
        }
    }

    fn resolve(&self, expand: &mut impl FnMut(&str) -> String) -> Option<HeaderValue> {
        match self {
            Self::Static(value) => Some(value.clone()),
            Self::Dynamic(template) => HeaderValue::from_bytes(expand(template).as_bytes()).ok(),
        }
    }

    fn resolve_string<'a>(&'a self, expand: &mut impl FnMut(&str) -> String) -> Cow<'a, str> {
        match self {
            Self::Static(value) => Cow::Borrowed(value.to_str().unwrap_or("")),
            Self::Dynamic(template) => Cow::Owned(expand(template)),
        }
    }
}

struct ResponseHeaders {
    operations: Vec<ResponseHeaderOp>,
    fast_static: bool,
    defer: bool,
    statuses: Vec<u16>,
    conditions: Vec<(HeaderName, Vec<String>)>,
}

enum ResponseHeaderOp {
    Set(HeaderName, String, HeaderTemplate, bool),
    Add(HeaderName, String, HeaderTemplate),
    Delete(String),
    Replace(Option<HeaderName>, regex::Regex, String),
}

impl ResponseHeaders {
    fn new(
        operations: &[crate::routes::ResponseHeader],
        defer: bool,
        condition: Option<&crate::routes::ResponseCondition>,
    ) -> Result<Self> {
        let mut any_implicit_defer = false;
        let ops = operations
            .iter()
            .map(|op| {
                let (explicit_defer, kind, field) = op.parse_op();
                if explicit_defer || op.replacement.is_some() || matches!(kind, Some('-' | '?')) {
                    any_implicit_defer = true;
                }
                if kind == Some('-') {
                    return Ok(ResponseHeaderOp::Delete(field.to_ascii_lowercase()));
                }
                let value = op.value.clone().unwrap_or_default();
                if let Some(replacement) = &op.replacement {
                    let target = (field != "*")
                        .then(|| HeaderName::from_bytes(field.as_bytes()))
                        .transpose()?;
                    let regex = crate::routes::RegexpMatcher {
                        name: String::new(),
                        pattern: value,
                    }
                    .compile()?;
                    return Ok(ResponseHeaderOp::Replace(
                        target,
                        regex,
                        replacement.clone(),
                    ));
                }
                let name = HeaderName::from_bytes(field.as_bytes())?;
                let raw_name = field.to_owned();
                let template = HeaderTemplate::new(value);
                Ok(match kind {
                    Some('+') => ResponseHeaderOp::Add(name, raw_name, template),
                    Some('?') => ResponseHeaderOp::Set(name, raw_name, template, true),
                    _ => ResponseHeaderOp::Set(name, raw_name, template, false),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // Fast path when all ops are static Set or Add operations with at most one Set per header.
        let mut seen_sets = HashSet::new();
        let fast_static = ops.iter().all(|op| match op {
            ResponseHeaderOp::Set(name, _, HeaderTemplate::Static(_), false) => {
                seen_sets.insert(name)
            }
            ResponseHeaderOp::Add(_, _, HeaderTemplate::Static(_)) => true,
            _ => false,
        });
        let mut compiled = Self {
            operations: ops,
            fast_static,
            defer: defer || condition.is_some() || any_implicit_defer,
            statuses: Vec::new(),
            conditions: Vec::new(),
        };
        if let Some(condition) = condition {
            compiled.statuses.clone_from(&condition.statuses);
            compiled.conditions = condition
                .headers
                .iter()
                .map(|(name, values)| {
                    Ok((HeaderName::from_bytes(name.as_bytes())?, values.clone()))
                })
                .collect::<Result<_>>()?;
        }
        Ok(compiled)
    }

    fn applies(&self, response: &Response<Body>) -> bool {
        let status = response.status().as_u16();
        (self.statuses.is_empty()
            || self
                .statuses
                .iter()
                .any(|code| *code == status || *code == status / 100))
            && self.conditions.iter().all(|(name, values)| {
                if values.is_empty() {
                    return !response.headers().contains_key(name);
                }
                response.headers().get_all(name).iter().any(|value| {
                    values
                        .iter()
                        .any(|pattern| header_value_matches(pattern.as_bytes(), value.as_bytes()))
                })
            })
    }

    #[cfg(test)]
    fn apply(&self, headers: &mut HeaderMap, expand: impl FnMut(&str) -> String) {
        self.apply_with_ordered(headers, None, None, None, expand);
    }

    fn apply_with_ordered(
        &self,
        headers: &mut HeaderMap,
        mut replacements: Option<&mut HashSet<HeaderName>>,
        mut ordered: Option<&mut Vec<(String, String)>>,
        mut suppress_server: Option<&mut bool>,
        mut expand: impl FnMut(&str) -> String,
    ) {
        if self.fast_static {
            for operation in &self.operations {
                match operation {
                    ResponseHeaderOp::Add(name, raw_name, HeaderTemplate::Static(value)) => {
                        headers.append(name, value.clone());
                        if let Some(list) = ordered.as_deref_mut()
                            && let Ok(s) = value.to_str()
                        {
                            list.push((raw_name.clone(), s.to_owned()));
                        }
                        if *name == header::SERVER
                            && let Some(sup) = suppress_server.as_deref_mut()
                        {
                            *sup = false;
                        }
                    }
                    ResponseHeaderOp::Set(name, raw_name, HeaderTemplate::Static(value), false) => {
                        if let Some(replacements) = &mut replacements {
                            replacements.insert(name.clone());
                        }
                        headers.insert(name, value.clone());
                        if let Some(list) = ordered.as_deref_mut()
                            && let Ok(s) = value.to_str()
                        {
                            ordered_set_in_place(list, raw_name, s.to_owned());
                        }
                        if *name == header::SERVER
                            && let Some(sup) = suppress_server.as_deref_mut()
                        {
                            *sup = false;
                        }
                    }
                    _ => {}
                }
            }
            return;
        }
        if self
            .operations
            .iter()
            .any(|operation| matches!(operation, ResponseHeaderOp::Delete(name) if name == "*"))
        {
            remove_response_headers(headers, "*");
            if let Some(list) = ordered.as_deref_mut() {
                let del_srv = ordered_delete_pattern(list, "*");
                if del_srv && let Some(sup) = suppress_server.as_deref_mut() {
                    *sup = true;
                }
            } else if let Some(sup) = suppress_server.as_deref_mut() {
                *sup = true;
            }
        }
        let mut set_in_block = HashMap::<&HeaderName, String>::new();
        for operation in &self.operations {
            match operation {
                ResponseHeaderOp::Add(name, raw_name, template) => {
                    set_in_block.remove(name);
                    if let Some(value) = template.resolve(&mut expand) {
                        if let Some(list) = ordered.as_deref_mut()
                            && let Ok(s) = value.to_str()
                        {
                            list.push((raw_name.clone(), s.to_owned()));
                        }
                        headers.append(name, value);
                        if *name == header::SERVER
                            && let Some(sup) = suppress_server.as_deref_mut()
                        {
                            *sup = false;
                        }
                    }
                }
                ResponseHeaderOp::Set(name, raw_name, template, false) => {
                    let resolved = template.resolve_string(&mut expand).into_owned();
                    let combined = match set_in_block.remove(name) {
                        Some(prev) => format!("{prev},{resolved}"),
                        None => resolved,
                    };
                    if let Ok(value) = HeaderValue::from_bytes(combined.as_bytes()) {
                        if let Some(replacements) = &mut replacements {
                            replacements.insert(name.clone());
                        }
                        headers.insert(name, value);
                        if let Some(list) = ordered.as_deref_mut() {
                            ordered_set_in_place(list, raw_name, combined.clone());
                        }
                        if *name == header::SERVER
                            && let Some(sup) = suppress_server.as_deref_mut()
                        {
                            *sup = false;
                        }
                        set_in_block.insert(name, combined);
                    }
                }
                _ => {}
            }
        }
        for operation in &self.operations {
            match operation {
                ResponseHeaderOp::Delete(pattern) if pattern != "*" => {
                    remove_response_headers(headers, pattern);
                    let del_srv = if let Some(list) = ordered.as_deref_mut() {
                        ordered_delete_pattern(list, pattern)
                    } else {
                        header_value_matches(pattern.as_bytes(), b"server")
                    };
                    if del_srv && let Some(sup) = suppress_server.as_deref_mut() {
                        *sup = true;
                    }
                }
                ResponseHeaderOp::Replace(field, regex, template) => {
                    let replacement = expand(template);
                    for (name, value) in headers.iter_mut() {
                        if protected_response_header(name)
                            || field.as_ref().is_some_and(|field| field != name)
                        {
                            continue;
                        }
                        if let Ok(text) = value.to_str()
                            && let Cow::Owned(replaced) =
                                regex.replace_all(text, replacement.as_str())
                            && let Ok(replaced) = HeaderValue::from_bytes(replaced.as_bytes())
                        {
                            *value = replaced;
                        }
                    }
                    if let Some(list) = ordered.as_deref_mut() {
                        for (name, val) in list.iter_mut() {
                            if let Ok(hn) = HeaderName::from_bytes(name.as_bytes())
                                && (protected_response_header(&hn)
                                    || field.as_ref().is_some_and(|f| *f != hn))
                            {
                                continue;
                            }
                            if let Cow::Owned(replaced) =
                                regex.replace_all(val, replacement.as_str())
                            {
                                *val = replaced;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        for operation in &self.operations {
            if let ResponseHeaderOp::Set(name, raw_name, template, true) = operation
                && !headers.contains_key(name)
                && let Some(value) = template.resolve(&mut expand)
            {
                if let Some(list) = ordered.as_deref_mut()
                    && let Ok(s) = value.to_str()
                {
                    list.push((raw_name.clone(), s.to_owned()));
                }
                headers.insert(name, value);
                if *name == header::SERVER
                    && let Some(sup) = suppress_server.as_deref_mut()
                {
                    *sup = false;
                }
            }
        }
    }
}

fn remove_response_headers(headers: &mut HeaderMap, pattern: &str) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| {
            !protected_response_header(name)
                && header_value_matches(pattern.as_bytes(), name.as_str().as_bytes())
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

fn protected_response_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "content-length"
            | "transfer-encoding"
            | "trailer"
            | "connection"
            | "keep-alive"
            | "te"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "upgrade"
            | "sec-websocket-accept"
    )
}

struct Respond {
    path: Option<PathMatcher>,
    status: StatusCode,
    implicit_status: bool,
    template: Option<String>,
    headers: HeaderMap,
    dynamic_headers: Vec<(HeaderName, String)>,
    ordered_headers: Vec<(String, String)>,
    body: Bytes,
    close: bool,
}

impl Respond {
    fn new(rule: &crate::config::RespondConfig, site: &SiteConfig) -> Result<Self> {
        rule.validate()?;
        let status = StatusCode::from_u16(rule.status)?;
        let body = if matches!(status.as_u16(), 204 | 205 | 304) {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(rule.body.as_bytes())
        };
        let mut headers = HeaderMap::new();
        if !body.is_empty() {
            let content = rule.body.trim_start();
            let content_type = if content.starts_with(['{', '['])
                && serde_json::from_str::<serde_json::Value>(content).is_ok()
            {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            };
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        add_configured_headers(&mut headers, site);
        let mut ordered_headers = Vec::new();
        for (raw_name, raw_value) in site.ordered_response_headers() {
            if !raw_name.eq_ignore_ascii_case("content-length")
                && !raw_name.eq_ignore_ascii_case("transfer-encoding")
                && !raw_name.eq_ignore_ascii_case("trailer")
            {
                ordered_set_in_place(&mut ordered_headers, &raw_name, raw_value);
            }
        }
        let mut dynamic_headers = Vec::new();
        for (raw_name, raw_value) in rule.ordered_headers() {
            let name = HeaderName::from_bytes(raw_name.as_bytes())
                .with_context(|| format!("invalid respond header name `{raw_name}`"))?;
            if raw_value.contains('{') {
                dynamic_headers.push((name, raw_value.clone()));
            } else {
                let value = HeaderValue::from_str(&raw_value)
                    .with_context(|| format!("invalid respond header value for `{raw_name}`"))?;
                headers.insert(name, value);
            }
            if !raw_name.eq_ignore_ascii_case("content-length")
                && !raw_name.eq_ignore_ascii_case("transfer-encoding")
                && !raw_name.eq_ignore_ascii_case("trailer")
            {
                ordered_set_in_place(&mut ordered_headers, &raw_name, raw_value);
            }
        }
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::TRANSFER_ENCODING);
        headers.remove(header::TRAILER);
        let path = rule.path.as_deref().map(PathMatcher::new).transpose()?;
        Ok(Self {
            path,
            status,
            implicit_status: rule.implicit_status,
            template: rule.body.contains('{').then(|| rule.body.clone()),
            headers,
            dynamic_headers,
            ordered_headers,
            body,
            close: rule.close,
        })
    }

    fn response(
        &self,
        request: &Request<Option<Incoming>>,
        error: Option<&RouteError>,
        captures: Option<&RouteCaptures>,
        ips: Option<ClientIpInfo>,
        request_id: &mut Option<String>,
    ) -> Response<Body> {
        let status = if self.implicit_status {
            error.map_or(self.status, |error| error.status)
        } else {
            self.status
        };
        let host = if self.template.is_some() || !self.dynamic_headers.is_empty() {
            request_host(request)
        } else {
            None
        };
        let method = Some(request.method().as_str());
        let content = if matches!(status.as_u16(), 204 | 205 | 304) {
            Bytes::new()
        } else if let Some(template) = &self.template {
            Bytes::from(
                expand_values_full(
                    template,
                    request.uri(),
                    host.as_deref(),
                    method,
                    error,
                    captures,
                    ips,
                    request_id,
                    false,
                )
                .into_owned(),
            )
        } else {
            self.body.clone()
        };
        let head = request.method() == Method::HEAD;
        let mut headers = self.headers.clone();
        for (name, template) in &self.dynamic_headers {
            let expanded = expand_values_full(
                template,
                request.uri(),
                host.as_deref(),
                method,
                error,
                captures,
                ips,
                request_id,
                false,
            );
            if !protected_response_header(name)
                && let Ok(value) = HeaderValue::from_str(&expanded)
            {
                headers.insert(name.clone(), value);
            }
        }
        let mut ordered_headers = Vec::with_capacity(self.ordered_headers.len());
        for (raw_name, raw_val) in &self.ordered_headers {
            let val = if raw_val.contains('{') {
                expand_values_full(
                    raw_val,
                    request.uri(),
                    host.as_deref(),
                    method,
                    error,
                    captures,
                    ips,
                    request_id,
                    false,
                )
                .into_owned()
            } else {
                raw_val.clone()
            };
            ordered_headers.push((raw_name.clone(), val));
        }
        if head && !matches!(status.as_u16(), 204 | 304) {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(content.len()));
        }
        if self.close
            && matches!(
                request.version(),
                http::Version::HTTP_10 | http::Version::HTTP_11
            )
        {
            headers.insert(CONNECTION, HeaderValue::from_static("close"));
        }
        let body = if head {
            Body::Empty
        } else {
            Body::from_bytes(content)
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        if !ordered_headers.is_empty() {
            response
                .extensions_mut()
                .insert(OrderedCustomHeaders(ordered_headers));
        }
        response
    }
}

impl Site {
    #[inline]
    pub(crate) fn metrics(&self) -> &crate::metrics::SiteMetrics {
        &self.metrics
    }

    pub(crate) fn proxy_response_headers_ordered(&self) -> &[(String, String)] {
        &self.proxy_response_headers_ordered
    }

    fn apply_proxy_response_headers(&self, headers: &mut HeaderMap) {
        for (name, value) in &self.proxy_response_headers {
            headers.insert(name, value.clone());
        }
    }

    fn respond(&self, path: &str) -> Option<&Respond> {
        let first = self.responses.first()?;
        if first.path.is_none() {
            return Some(first);
        }
        let raw = path;
        let path = normalize_match_path(path);
        self.responses.iter().find(|rule| {
            rule.path
                .as_ref()
                .is_none_or(|pattern| pattern.matches(&path, raw))
        })
    }
}

pub(crate) fn normalize_match_path(path: &str) -> Cow<'_, str> {
    normalize_match_path_with(path, true)
}

fn normalize_match_path_with(path: &str, merge_slashes: bool) -> Cow<'_, str> {
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let path = match clean_path(&decoded, merge_slashes) {
        Cow::Owned(path) => Cow::Owned(path),
        Cow::Borrowed(_) => decoded,
    };
    if path.is_ascii() {
        path
    } else {
        Cow::Owned(path.to_lowercase())
    }
}

pub(crate) fn clean_path(path: &str, merge_slashes: bool) -> Cow<'_, str> {
    if merge_slashes && path.contains("//")
        || path.split('/').any(|part| matches!(part, "." | ".."))
    {
        Cow::Owned(normalize_response_path(path, merge_slashes))
    } else {
        Cow::Borrowed(path)
    }
}

fn normalize_response_path(path: &str, merge_slashes: bool) -> String {
    let mut segments = Vec::new();
    let mut input = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
    while let Some(segment) = input.next() {
        match segment {
            "" if merge_slashes && input.peek().is_some() => {}
            "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    format!("/{}", segments.join("/"))
}

#[cfg(unix)]
pub(crate) type PreparedUnixEndpoint = (
    crate::config::UnixSiteListenerSpec,
    Arc<Server>,
    Option<HttpTlsAcceptor>,
);

impl Server {
    pub fn new(config: Config) -> Result<Self> {
        let h2_config = h2_config_from(&config);
        let trusted_proxies = config.compile_trusted_proxies()?.map(Arc::new);
        let client_ip_headers: Arc<[HeaderName]> = config.resolved_client_ip_headers()?.into();
        let site_labels = canonical_site_labels(&config);
        let mut seen_site_metrics: Vec<(Option<PathBuf>, Arc<crate::metrics::SiteMetrics>)> =
            Vec::with_capacity(config.sites.len());
        let sites =
            config
                .sites
                .iter()
                .zip(site_labels)
                .map(|(site, site_label)| {
                    let site_unix_canon = site
                        .unix_listen
                        .as_deref()
                        .map(crate::config::canonicalize_unix_socket_path);
                    let site_metrics = if let Some((_, existing)) =
                        seen_site_metrics.iter().find(|(unix_canon, m)| {
                            *unix_canon == site_unix_canon
                                && m.site == site_label
                                && m.tls == site.tls
                        }) {
                        Arc::clone(existing)
                    } else {
                        let created = crate::metrics::global()
                            .adopt_or_create_site_metrics(site_label, site.tls);
                        seen_site_metrics.push((site_unix_canon, Arc::clone(&created)));
                        created
                    };
                    let mut responses = site
                        .responses
                        .iter()
                        .map(|rule| Respond::new(rule, site))
                        .collect::<Result<Vec<_>>>()?;
                    responses.sort_by_key(|rule| {
                        std::cmp::Reverse(rule.path.as_ref().map(|path| {
                            (path.pattern.len(), !matches!(path.mode, PathMode::Prefix))
                        }))
                    });
                    crate::routes::validate_routes(&site.routes, 0)?;
                    let mut proxy_response_headers = HeaderMap::new();
                    add_configured_headers(&mut proxy_response_headers, site);
                    let proxy_response_headers_ordered = site.ordered_response_headers();
                    Ok(Site {
                        proxy_response_headers,
                        proxy_response_headers_ordered,
                        routes: Route::compile(&site.routes, site, &config)?,
                        error_routes: site
                            .error_routes
                            .iter()
                            .map(|route| -> Result<_> {
                                route.validate()?;
                                Ok((route.clone(), Route::compile(&route.routes, site, &config)?))
                            })
                            .collect::<Result<_>>()?,
                        proxy: (!site.upstreams.is_empty())
                            .then(|| {
                                ProxyHandler::new(
                                    &site.upstreams,
                                    &site.proxy,
                                    h2_config,
                                    config.tcp_keepalive,
                                )
                            })
                            .transpose()?,
                        static_files: StaticFiles::new_with_metrics(
                            site,
                            &config,
                            Some(Arc::clone(&site_metrics)),
                        )?,
                        metrics: site_metrics,
                        config: site.clone(),
                        responses,
                        xhttp_sessions: site.xhttp_resumption.as_ref().filter(|x| x.enabled).map(
                            |x| Arc::new(crate::xhttp_session::XhttpSessionManager::new(x.clone())),
                        ),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        let mut http_routes = HostRoutes::default();
        let mut https_routes = HostRoutes::default();
        let mut all_tls_redirect_routes = HostRoutes::default();
        let global_access_log = config.access_log != AccessLogMode::Off;
        let has_any_access_log_override = sites.iter().any(site_has_access_log_override);
        let mut has_static_http = false;
        let mut has_fast_http_proxy = false;
        let mut has_fast_https_proxy = false;
        for (index, site) in sites.iter().enumerate() {
            if site.config.unix_listen.is_some() {
                continue;
            }
            let site_static_fast = !site.config.access_log.unwrap_or(global_access_log);
            let site_proxy_fast = site_can_fast_proxy(site, &config, global_access_log);
            if site.config.tls {
                for host in &site.config.hosts {
                    all_tls_redirect_routes.insert(host, index);
                }
            }
            let routes = if site.config.tls {
                if site.config.listen.unwrap_or(config.https_addr) != config.https_addr {
                    continue;
                }
                if site_proxy_fast && site_has_fast_proxy(site) {
                    has_fast_https_proxy = true;
                }
                &mut https_routes
            } else {
                if site_static_fast
                    && site.static_files.is_some()
                    && site.routes.is_empty()
                    && !config.blocking_telemetry.enabled
                    && !site.config.has_b6_to_b15_active(&config)
                    && config.effective_http1_profile() != crate::config::Http1Profile::Nginx
                    && config.effective_server_header().is_none()
                {
                    has_static_http = true;
                }
                if site_proxy_fast && site_has_fast_proxy(site) {
                    has_fast_http_proxy = true;
                }
                &mut http_routes
            };
            for host in &site.config.hosts {
                routes.insert(host, index);
            }
        }
        let xhttp_sessions = config.xhttp_resumption.enabled.then(|| {
            Arc::new(crate::xhttp_session::XhttpSessionManager::new(
                config.xhttp_resumption.clone(),
            ))
        });
        let shaping_policy = config
            .packet_shaping
            .enabled
            .then(|| config.packet_shaping.compile().map(Arc::new))
            .transpose()?;
        let mesh_router = config
            .mesh
            .enabled
            .then(|| {
                crate::mesh::MeshRouter::with_global_metrics(config.mesh.clone()).map(Arc::new)
            })
            .transpose()?;
        let drr_scheduler = config
            .drr
            .enabled
            .then(|| Arc::new(crate::drr::DrrScheduler::new(config.drr.clone())));
        let tcp_keepalive = config.tcp_keepalive;
        Ok(Self {
            config: Arc::new(config),
            sites: sites.into(),
            http_routes,
            https_routes: Arc::new(https_routes),
            all_tls_redirect_routes: Arc::new(all_tls_redirect_routes),
            has_static_http,
            has_fast_http_proxy,
            has_fast_https_proxy,
            has_any_access_log_override,
            trusted_proxies,
            client_ip_headers,
            clients: Arc::new(ProxyClients::new(
                Duration::from_secs(10),
                h2_config,
                tcp_keepalive,
                shared_upstream_tls_config().clone(),
            )),
            handshake_log: Arc::default(),
            http_challenges: Arc::default(),
            xhttp_sessions,
            shaping_policy,
            mesh_router,
            drr_scheduler,
        })
    }

    fn h2_config(&self) -> crate::h2c_pool::H2Config {
        h2_config_from(&self.config)
    }

    pub(crate) fn tcp_keepalive(&self) -> TcpKeepaliveConfig {
        self.config.tcp_keepalive
    }

    pub(crate) fn trusted_proxies(&self) -> Option<Arc<crate::ip_set::IpSet>> {
        self.trusted_proxies.clone()
    }

    pub(crate) fn untrusted_strip_headers(&self) -> &[HeaderName] {
        if self.trusted_proxies.is_some() {
            &self.client_ip_headers
        } else {
            &[]
        }
    }

    pub(crate) fn resolve_client_ip_from_spans(
        &self,
        direct_ip: IpAddr,
        buf: &[u8],
        header_spans: &[crate::http1_proxy_fast::HeaderSpan],
    ) -> (IpAddr, bool, bool) {
        let direct = direct_ip.to_canonical();
        let Some(trusted_set) = self.trusted_proxies.as_deref() else {
            return (direct, false, false);
        };
        if !trusted_set.contains(direct) {
            return (direct, false, false);
        }
        for target_name in self.client_ip_headers.iter() {
            let target_bytes = target_name.as_str().as_bytes();
            let values: Vec<&[u8]> = header_spans
                .iter()
                .filter_map(|&(name_span, val_span)| {
                    let name = &buf[name_span.0 as usize..name_span.1 as usize];
                    name.eq_ignore_ascii_case(target_bytes)
                        .then_some(&buf[val_span.0 as usize..val_span.1 as usize])
                })
                .collect();
            if values.is_empty() {
                continue;
            }
            if let Some(ip) = extract_client_ip_from_values(values.into_iter(), trusted_set) {
                return (ip, true, *target_name != X_FORWARDED_FOR);
            }
        }
        (direct, true, false)
    }

    pub(crate) fn spawn_health_checks(
        self: &Arc<Self>,
        stop: &tokio_util::sync::CancellationToken,
    ) {
        let mut proxies = Vec::new();
        for site in self.sites.iter() {
            proxies.extend(site.proxy.iter().cloned());
            let mut routes: Vec<_> = site
                .routes
                .iter()
                .chain(site.error_routes.iter().flat_map(|(_, routes)| routes))
                .collect();
            while let Some(route) = routes.pop() {
                match &route.action {
                    Action::Proxy(proxy) => proxies.push(proxy.clone()),
                    Action::Route(nested) | Action::Handle { routes: nested, .. } => {
                        routes.extend(nested)
                    }
                    _ => {}
                }
            }
        }
        for proxy in proxies {
            let Some(path) = &proxy.settings.health_uri else {
                continue;
            };
            let interval = Duration::from_secs(proxy.settings.health_interval_secs.unwrap_or(30));
            let deadline = Duration::from_secs(proxy.settings.health_timeout_secs.unwrap_or(5));
            for (j, upstream) in proxy.upstreams.iter().enumerate() {
                let Ok(path) = path.parse() else {
                    continue;
                };
                let Ok(uri) = upstream.uri(path) else {
                    continue;
                };
                let server = self.clone();
                let proxy = proxy.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    let upstream = &proxy.upstreams[j];
                    loop {
                        let healthy = tokio::select! {
                            biased;
                            _ = stop.cancelled() => return,
                            result = timeout(deadline, async {
                                let request = Request::get(uri.clone())
                                    .header(HOST, upstream.authority.as_str())
                                    .version(if upstream.h2c { http::Version::HTTP_2 } else { http::Version::HTTP_11 })
                                    .body(empty_body())?;
                                let health_sni = resolve_tls_server_name(
                                    proxy.settings.tls_server_name.as_deref(),
                                    None,
                                );
                                let (response, h2_permit) = proxy
                                    .clients
                                    .as_deref()
                                    .unwrap_or(&server.clients)
                                    .request_upstream(
                                        upstream,
                                        false,
                                        false,
                                        health_sni,
                                        proxy.settings.proxy_protocol,
                                        None,
                                        request,
                                        server.h2_config(),
                                    )
                                    .await?;
                                struct HealthPermitGuard(
                                    Option<Arc<crate::h2c_pool::H2StreamPermit>>,
                                    bool,
                                );
                                impl Drop for HealthPermitGuard {
                                    fn drop(&mut self) {
                                        if self.1
                                            && let Some(p) = self.0.take()
                                        {
                                            p.mark_discard();
                                        }
                                    }
                                }
                                let mut permit_guard = HealthPermitGuard(h2_permit, true);
                                let ok = response.status().is_success();
                                // Drain a small response body so HTTP/1.1 keep-alive connections
                                // can be reused and HTTP/2 streams close cleanly without RST_STREAM.
                                let mut body = response.into_body();
                                let mut drained = 0usize;
                                let mut reached_eof = body.is_end_stream();
                                while !reached_eof && drained < 64 * 1024 {
                                    match body.frame().await {
                                        Some(Ok(frame)) => {
                                            if let Some(data) = frame.data_ref() {
                                                drained += data.len();
                                            }
                                            if body.is_end_stream() {
                                                reached_eof = true;
                                                break;
                                            }
                                        }
                                        None => {
                                            reached_eof = true;
                                            break;
                                        }
                                        Some(Err(_)) => break,
                                    }
                                }
                                drop(body);
                                if reached_eof {
                                    permit_guard.1 = false;
                                }
                                drop(permit_guard);
                                Ok::<_, BoxError>(ok)
                            }) => matches!(result, Ok(Ok(true))),
                        };
                        if upstream.healthy.swap(healthy, Ordering::Relaxed) != healthy {
                            info!(upstream = %upstream.display, healthy, "upstream health changed");
                        }
                        tokio::select! {
                            _ = stop.cancelled() => return,
                            _ = tokio::time::sleep(interval) => {},
                        }
                    }
                });
            }
        }
    }

    pub(crate) fn spawn_b6_to_b15_tasks(
        self: &Arc<Self>,
        stop: &tokio_util::sync::CancellationToken,
    ) {
        if let Some(mgr) = &self.xhttp_sessions {
            drop(Arc::clone(mgr).spawn_reaper(stop.clone()));
        }
        for site in self.sites.iter() {
            if let Some(mgr) = &site.xhttp_sessions {
                drop(Arc::clone(mgr).spawn_reaper(stop.clone()));
            }
        }

        let mut proxies = Vec::new();
        for site in self.sites.iter() {
            if let Some(proxy) = &site.proxy {
                proxies.push((site.xhttp_sessions.clone(), Arc::clone(proxy)));
            }
            let mut routes: Vec<_> = site
                .routes
                .iter()
                .chain(site.error_routes.iter().flat_map(|(_, routes)| routes))
                .collect();
            while let Some(route) = routes.pop() {
                match &route.action {
                    Action::Proxy(proxy) => {
                        proxies.push((site.xhttp_sessions.clone(), Arc::clone(proxy)));
                    }
                    Action::Route(nested) | Action::Handle { routes: nested, .. } => {
                        routes.extend(nested);
                    }
                    _ => {}
                }
            }
        }

        for (site_xhttp, proxy) in proxies {
            if !proxy.settings.core_health.enabled || proxy.upstreams.is_empty() {
                continue;
            }
            let server = Arc::clone(self);
            let cfg = proxy.settings.core_health.clone();
            let ping_interval = Duration::from_secs(cfg.ping_interval_secs.max(1));
            let ping_timeout = Duration::from_secs(cfg.ping_timeout_secs.max(1));
            let fall = cfg.fall.max(1);
            let rise = cfg.rise.max(1);
            let grace = Duration::from_secs(cfg.restart_grace_secs);
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut consecutive_fails = 0u32;
                let mut consecutive_passes = 0u32;
                loop {
                    let mut any_alive = false;
                    for upstream in &proxy.upstreams {
                        if probe_h2c_ping(upstream, ping_timeout).await {
                            any_alive = true;
                            break;
                        }
                    }
                    if any_alive {
                        consecutive_fails = 0;
                        consecutive_passes = consecutive_passes.saturating_add(1);
                        if consecutive_passes >= rise
                            && !proxy.core_healthy.swap(true, Ordering::Release)
                        {
                            info!("core_health marked upstream healthy");
                            if let Some(mgr) =
                                site_xhttp.as_ref().or(server.xhttp_sessions.as_ref())
                            {
                                mgr.set_all_hold_for_restart(false, Duration::ZERO);
                            }
                        }
                    } else {
                        consecutive_passes = 0;
                        consecutive_fails = consecutive_fails.saturating_add(1);
                        if consecutive_fails >= fall
                            && proxy.core_healthy.swap(false, Ordering::Release)
                        {
                            warn!("core_health marked upstream unhealthy");
                            if let Some(mgr) =
                                site_xhttp.as_ref().or(server.xhttp_sessions.as_ref())
                            {
                                mgr.set_all_hold_for_restart(true, grace);
                            }
                        }
                    }
                    proxy.core_health_probed.store(true, Ordering::Release);
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(ping_interval) => {},
                    }
                }
            });
        }
    }

    pub(crate) fn register_runtime_metrics(&self) {
        let active_sites: Vec<Arc<crate::metrics::SiteMetrics>> =
            self.sites.iter().map(|s| Arc::clone(&s.metrics)).collect();
        crate::metrics::global().set_active_sites(active_sites);

        let mut core_states = Vec::new();
        let mut proxies = Vec::new();
        for site in self.sites.iter() {
            if let Some(proxy) = &site.proxy {
                proxies.push(Arc::clone(proxy));
            }
            let mut routes: Vec<_> = site
                .routes
                .iter()
                .chain(site.error_routes.iter().flat_map(|(_, routes)| routes))
                .collect();
            while let Some(route) = routes.pop() {
                match &route.action {
                    Action::Proxy(proxy) => proxies.push(Arc::clone(proxy)),
                    Action::Route(nested) | Action::Handle { routes: nested, .. } => {
                        routes.extend(nested);
                    }
                    _ => {}
                }
            }
        }
        for proxy in proxies {
            if proxy.settings.core_health.enabled {
                for upstream in &proxy.upstreams {
                    core_states.push((upstream.display.clone(), Arc::clone(&proxy.core_healthy)));
                }
            }
        }
        crate::metrics::global().set_core_health_states(core_states);

        let mut renderers: Vec<crate::metrics::ExtraMetricsRenderer> = Vec::new();
        let mut seen_xhttp: Vec<Arc<crate::xhttp_session::XhttpSessionManager>> = Vec::new();
        if let Some(mgr) = &self.xhttp_sessions {
            seen_xhttp.push(Arc::clone(mgr));
        }
        for site in self.sites.iter() {
            if let Some(mgr) = &site.xhttp_sessions
                && !seen_xhttp.iter().any(|existing| Arc::ptr_eq(existing, mgr))
            {
                seen_xhttp.push(Arc::clone(mgr));
            }
        }
        if !seen_xhttp.is_empty() {
            renderers.push(Arc::new(move |out: &mut String| {
                let mut total = crate::xhttp_session::XhttpMetricsSnapshot::zero();
                for mgr in &seen_xhttp {
                    total.accumulate(&mgr.metrics_snapshot());
                }
                crate::xhttp_session::render_prometheus_snapshot(&total, out);
            }));
        }
        if let Some(drr) = &self.drr_scheduler {
            let drr = Arc::clone(drr);
            renderers.push(Arc::new(move |out: &mut String| drr.render_prometheus(out)));
        }
        crate::metrics::global().set_extra_prom_renderers(renderers);
    }

    pub(crate) fn needs_conn_monitor(&self) -> bool {
        crate::blocking_telemetry::is_enabled()
            || self.xhttp_sessions.is_some()
            || self.sites.iter().any(|s| s.xhttp_sessions.is_some())
            || self.shaping_policy.is_some()
    }

    fn effective_xhttp_manager<'a>(
        &'a self,
        site: &'a Site,
    ) -> Option<&'a Arc<crate::xhttp_session::XhttpSessionManager>> {
        match site.config.xhttp_resumption.as_ref() {
            Some(cfg) if !cfg.enabled => None,
            Some(_) => site.xhttp_sessions.as_ref(),
            None => self.xhttp_sessions.as_ref(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_mesh_forward(
        &self,
        mesh: &Arc<crate::mesh::MeshRouter>,
        target_node_id: &str,
        request: Request<Option<Incoming>>,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        connections: &crate::runtime::Connections,
        default_log: bool,
        site_metrics: Arc<crate::metrics::SiteMetrics>,
    ) -> (Response<Body>, bool) {
        let peer_port = peer.map_or(0, |p| p.address.port());
        let client_addr = ips
            .map(|info| SocketAddr::new(info.client_ip, peer_port))
            .or_else(|| peer.map(|p| p.address))
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let local_addr = connections
            .addresses
            .map(|a| a.destination)
            .unwrap_or(self.config.https_addr);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (parts, opt_body) = request.into_parts();
        let boxed_body: BoxBody<Bytes, BoxError> = match opt_body {
            Some(inc) => BoxBody::new(
                inc.map_frame(move |frame| {
                    if let Some(data) = frame.data_ref() {
                        site_metrics.record_bytes_in(data.len() as u64);
                    }
                    frame
                })
                .map_err(|e| Box::new(e) as BoxError),
            ),
            None => http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed(),
        };
        let req = Request::from_parts(parts, Body::Boxed(boxed_body));
        match mesh
            .forward_request(target_node_id, req, client_addr, local_addr, now_unix)
            .await
        {
            Ok(resp) => (resp, default_log),
            Err(err) => {
                let status = err.status_code();
                warn!(%err, target = %target_node_id, "mesh forward failed");
                (
                    text_response(status, "mesh transit unavailable\n"),
                    default_log,
                )
            }
        }
    }

    async fn try_handle_client_report(
        &self,
        request: &mut Request<Option<Incoming>>,
        peer: Option<&Peer>,
        precomputed_ips: Option<Option<ClientIpInfo>>,
        site_metrics: &crate::metrics::SiteMetrics,
    ) -> ClientReportOutcome {
        const CLIENT_REPORT_BODY_TIMEOUT: Duration = Duration::from_secs(5);
        let Some(ts_header) = request
            .headers()
            .get(crate::client_reports::HEADER_REPORT_TS)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| s.parse::<u64>().is_ok())
            .map(str::to_owned)
        else {
            return ClientReportOutcome::Fallthrough(None);
        };
        let Some(sig_header) = request
            .headers()
            .get(crate::client_reports::HEADER_REPORT_SIG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_owned)
        else {
            return ClientReportOutcome::Fallthrough(None);
        };
        let declared_too_large = request.headers().get(header::TRANSFER_ENCODING).is_none()
            && request
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .is_some_and(|len| len > crate::client_reports::MAX_REPORT_BODY_BYTES);
        if declared_too_large {
            return ClientReportOutcome::Fallthrough(None);
        }

        let mut raw = Vec::new();
        let mut exceeded = false;
        let deadline = Instant::now() + CLIENT_REPORT_BODY_TIMEOUT;
        if let Some(incoming) = request.body_mut().as_mut() {
            if incoming.is_end_stream() {
                let _ = request.body_mut().take();
            } else {
                loop {
                    match timeout_at(deadline, incoming.frame()).await {
                        Ok(Some(Ok(frame))) => {
                            if let Some(data) = frame.data_ref()
                                && !data.is_empty()
                            {
                                site_metrics.record_bytes_in(data.len() as u64);
                                raw.extend_from_slice(data);
                                if raw.len() > crate::client_reports::MAX_REPORT_BODY_BYTES {
                                    exceeded = true;
                                    break;
                                }
                            }
                        }
                        Ok(Some(Err(_))) => {
                            let _ = request.body_mut().take();
                            return ClientReportOutcome::Handled(text_response(
                                StatusCode::BAD_REQUEST,
                                "invalid request body\n",
                            ));
                        }
                        Ok(None) => {
                            let _ = request.body_mut().take();
                            break;
                        }
                        Err(_) => {
                            let _ = request.body_mut().take();
                            return ClientReportOutcome::Handled(text_response(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body read timed out\n",
                            ));
                        }
                    }
                }
            }
        }
        if exceeded {
            return ClientReportOutcome::Fallthrough(Some(BufferedRequestBody::Prefix(
                Bytes::from(raw),
            )));
        }

        let resolved_ips = precomputed_ips.unwrap_or_else(|| {
            peer.map(|p| {
                resolve_client_ip_info(
                    p.address.ip().to_canonical(),
                    self.trusted_proxies.as_deref(),
                    request.headers(),
                    &self.client_ip_headers,
                )
            })
        });
        let client_ip = resolved_ips
            .map(|info| info.client_ip)
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let mmdb = crate::blocking_telemetry::global().asn_reader();
        if matches!(
            crate::client_reports::global().submit_with_mmdb(
                Some(&ts_header),
                Some(&sig_header),
                &raw,
                Some(client_ip),
                mmdb.as_deref(),
            ),
            crate::client_reports::ReportVerifyResult::Accepted(_)
        ) {
            return ClientReportOutcome::Handled(
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Body::Empty)
                    .unwrap(),
            );
        }
        ClientReportOutcome::Fallthrough(Some(BufferedRequestBody::Complete(Bytes::from(raw))))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_xhttp_response_headers(
        &self,
        response: &mut Response<Body>,
        site: &Site,
        proxy: &ProxyHandler,
        method: &Method,
        uri: &Uri,
        req_headers: &HeaderMap,
        ips: Option<ClientIpInfo>,
        secure: bool,
    ) {
        site.apply_proxy_response_headers(response.headers_mut());
        let mut ordered = site.proxy_response_headers_ordered.clone();
        let mut suppress_server = false;
        let upstream_hostport = proxy.upstreams.first().map_or("", |u| u.authority.as_str());
        let down_ctx = ProxyPlaceholderCtx {
            method,
            uri,
            headers: Some(req_headers),
            ips,
            secure,
            upstream_hostport,
        };
        HeaderOperation::apply_all_with_ordered(
            &proxy.header_down,
            response.headers_mut(),
            Some(&down_ctx),
            Some(&mut ordered),
            Some(&mut suppress_server),
        );
        if !ordered.is_empty() {
            response
                .extensions_mut()
                .insert(OrderedCustomHeaders(ordered));
        }
        if suppress_server {
            response.extensions_mut().insert(ServerHeaderSuppressed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_handle_xhttp_proxy(
        &self,
        site: &Site,
        mgr: &Arc<crate::xhttp_session::XhttpSessionManager>,
        proxy: &Arc<ProxyHandler>,
        request: &mut Request<Option<Incoming>>,
        mut buffered_body: Option<BufferedRequestBody>,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
    ) -> XhttpDispatch {
        let path_and_query = request
            .uri()
            .path_and_query()
            .map_or(request.uri().path(), |pq| pq.as_str());
        let target = match mgr.extract_session(request.headers(), path_and_query) {
            Ok(Some(t)) => t,
            Ok(None) | Err(crate::xhttp_session::XhttpError::MissingSessionId) => {
                return XhttpDispatch::PassThrough(buffered_body);
            }
            Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
        };

        let req_method = request.method().clone();
        let req_uri = request.uri().clone();
        let req_headers_snapshot = request.headers().clone();
        let client_host = request_host(request).map(Cow::into_owned);

        let is_existing = mgr.get_session(&target.session_id).is_some();
        if !is_existing
            && proxy.settings.core_health.enabled
            && proxy
                .settings
                .core_health
                .matches_secret_path(request.uri().path())
        {
            let mut is_down = !proxy.core_healthy.load(Ordering::Acquire);
            if !is_down
                && !proxy.core_health_probed.load(Ordering::Acquire)
                && !proxy.upstreams.is_empty()
            {
                let connect_timeout =
                    Duration::from_secs(proxy.settings.core_health.ping_timeout_secs.max(1));
                let mut any_reachable = false;
                for upstream in &proxy.upstreams {
                    if can_connect_upstream(upstream, connect_timeout).await {
                        any_reachable = true;
                        break;
                    }
                }
                if !any_reachable {
                    is_down = true;
                }
            }
            if is_down {
                return XhttpDispatch::Handled(core_down_decoy_response(
                    site,
                    &proxy.settings.core_health,
                    request,
                ));
            }
        }

        if *request.method() == Method::HEAD
            || (*request.method() == Method::GET && target.is_control)
        {
            let Some(sess) = mgr.get_session(&target.session_id) else {
                return XhttpDispatch::Handled(xhttp_error_http_response(
                    &crate::xhttp_session::XhttpError::SessionExpired { base_offset: 0 },
                ));
            };
            let mut builder = Response::builder().status(StatusCode::OK);
            builder = builder
                .header(crate::xhttp_session::HEADER_SESSION, &sess.id)
                .header(
                    crate::xhttp_session::HEADER_ACK,
                    sess.upload_acked_bytes().to_string(),
                )
                .header(
                    crate::xhttp_session::HEADER_OFFSET,
                    sess.downlink_offsets().1.to_string(),
                );
            if sess.is_stalled() {
                builder = builder.header(crate::xhttp_session::HEADER_RECONNECT, "1");
            }
            let mut resp = builder.body(Body::Empty).unwrap();
            self.apply_xhttp_response_headers(
                &mut resp,
                site,
                proxy,
                &req_method,
                &req_uri,
                &req_headers_snapshot,
                ips,
                secure,
            );
            return XhttpDispatch::Handled(resp);
        }

        if *request.method() == Method::GET {
            let resume = match crate::xhttp_session::parse_resume_offset(request.headers()) {
                Ok(r) => r,
                Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
            };
            let sess = if !is_existing {
                if resume.as_ref().is_some_and(|r| r.offset > 0) {
                    return XhttpDispatch::Handled(xhttp_error_http_response(
                        &crate::xhttp_session::XhttpError::SessionExpired { base_offset: 0 },
                    ));
                }
                match mgr.get_or_create_session(&target.session_id) {
                    Ok((sess, opt_rx)) => {
                        if let Some(rx) = opt_rx {
                            // Stash `rx` until a sequence-less `stream-up` POST actually arrives
                            // so `packet-up` backends never receive a premature sequence-less POST.
                            sess.stash_uplink_receiver(rx);
                        }
                        sess
                    }
                    Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
                }
            } else {
                match mgr.get_session(&target.session_id) {
                    Some(s) => s,
                    None => {
                        return XhttpDispatch::Handled(xhttp_error_http_response(
                            &crate::xhttp_session::XhttpError::SessionExpired { base_offset: 0 },
                        ));
                    }
                }
            };
            if sess.try_claim_downlink_start() {
                self.spawn_xhttp_upstream_downlink(
                    Arc::clone(mgr),
                    Arc::clone(&sess),
                    Arc::clone(proxy),
                    request,
                    peer,
                    ips,
                    secure,
                    connections.addresses,
                );
            }
            let (start_offset, is_range) = match resume {
                Some(r) => (r.offset, r.is_range),
                None => (0, false),
            };
            match mgr.open_downlink_with_monitor(
                &target.session_id,
                start_offset,
                connections.monitor.clone(),
            ) {
                Ok(mut downlink) => {
                    if is_range {
                        downlink.status = StatusCode::PARTIAL_CONTENT;
                    }
                    if let Some(mon) = &connections.monitor
                        && mgr.config().stall_reconnect_secs > 0
                    {
                        let mgr_weak = Arc::downgrade(mgr);
                        let sid = target.session_id.clone();
                        let dl_gen = downlink.body.generation();
                        mon.add_xhttp_stall_hook(
                            Duration::from_secs(mgr.config().stall_reconnect_secs),
                            dl_gen,
                            Arc::new(move |gen_id| {
                                if let Some(m) = mgr_weak.upgrade() {
                                    m.mark_stalled_if_gen(&sid, gen_id);
                                }
                            }),
                        );
                    }
                    let mut builder = Response::builder().status(downlink.status);
                    for (k, v) in &downlink.headers {
                        builder = builder.header(k, v);
                    }
                    if mgr
                        .get_session(&target.session_id)
                        .is_some_and(|s| s.is_stalled())
                    {
                        builder = builder.header(crate::xhttp_session::HEADER_RECONNECT, "1");
                    }
                    let resp_body = if let Some(mon) = &connections.monitor {
                        let mut g = mon.begin_stream();
                        g.set_has_download();
                        Body::Boxed(
                            TelemetryGuardedBody {
                                inner: downlink.body,
                                guard: Some(Box::new(g)),
                                done: false,
                                errored: false,
                            }
                            .boxed(),
                        )
                    } else {
                        Body::Boxed(downlink.body.boxed())
                    };
                    let mut resp = builder.body(resp_body).unwrap();
                    self.apply_xhttp_response_headers(
                        &mut resp,
                        site,
                        proxy,
                        &req_method,
                        &req_uri,
                        &req_headers_snapshot,
                        ips,
                        secure,
                    );
                    return XhttpDispatch::Handled(resp);
                }
                Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
            }
        }

        if *request.method() == Method::POST {
            if let Some(seq) = target.seq {
                let sess = if !is_existing {
                    match mgr.get_or_create_session(&target.session_id) {
                        Ok((sess, opt_rx)) => {
                            if let Some(rx) = opt_rx {
                                sess.stash_uplink_receiver(rx);
                            }
                            sess
                        }
                        Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
                    }
                } else {
                    match mgr.get_session(&target.session_id) {
                        Some(s) => s,
                        None => {
                            return XhttpDispatch::Handled(xhttp_error_http_response(
                                &crate::xhttp_session::XhttpError::SessionExpired {
                                    base_offset: 0,
                                },
                            ));
                        }
                    }
                };
                let max_pkt = mgr.config().per_session_ring_bytes.min(16 * 1024 * 1024);
                let mut payload = Vec::new();
                let mut body_complete = false;
                if let Some(buffered) = buffered_body.take() {
                    let (bytes, complete) = match buffered {
                        BufferedRequestBody::Complete(b) => (b, true),
                        BufferedRequestBody::Prefix(b) => (b, false),
                    };
                    if bytes.len() > max_pkt {
                        return XhttpDispatch::Handled(text_response(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "packet-up payload too large\n",
                        ));
                    }
                    payload.extend_from_slice(&bytes);
                    body_complete = complete;
                }
                if !body_complete && let Some(mut body) = request.body_mut().take() {
                    let deadline = Instant::now() + self.config.request_timeout();
                    loop {
                        match timeout_at(deadline, body.frame()).await {
                            Ok(Some(Ok(frame))) => {
                                if let Some(data) = frame.data_ref() {
                                    site.metrics.record_bytes_in(data.len() as u64);
                                    if payload.len().saturating_add(data.len()) > max_pkt {
                                        return XhttpDispatch::Handled(text_response(
                                            StatusCode::PAYLOAD_TOO_LARGE,
                                            "packet-up payload too large\n",
                                        ));
                                    }
                                    payload.extend_from_slice(data);
                                }
                            }
                            Ok(Some(Err(_))) => {
                                return XhttpDispatch::Handled(text_response(
                                    StatusCode::BAD_REQUEST,
                                    "invalid request body\n",
                                ));
                            }
                            Ok(None) => break,
                            Err(_) => {
                                return XhttpDispatch::Handled(text_response(
                                    StatusCode::REQUEST_TIMEOUT,
                                    "request body read timed out\n",
                                ));
                            }
                        }
                    }
                }
                let orig_query = req_uri.query();
                let norm_prefix = mgr.config().normalized_prefix();
                return match sess
                    .forward_packet_up_ordered(
                        seq,
                        Bytes::from(payload),
                        mgr.config().per_session_ring_bytes,
                        |pkt_seq, pkt_bytes| {
                            self.forward_xhttp_packet_up(
                                &sess,
                                proxy,
                                norm_prefix,
                                &target.session_id,
                                pkt_seq,
                                pkt_bytes,
                                orig_query,
                                &req_headers_snapshot,
                                client_host.as_deref(),
                                peer,
                                ips,
                                secure,
                                connections.addresses,
                            )
                        },
                    )
                    .await
                {
                    Ok(outcome) => {
                        if outcome.duplicate {
                            mgr.record_resumed_up();
                        }
                        let mut builder = Response::builder().status(StatusCode::OK);
                        builder = builder
                            .header(crate::xhttp_session::HEADER_SESSION, &target.session_id)
                            .header(
                                crate::xhttp_session::HEADER_ACK,
                                outcome.ack_bytes.to_string(),
                            );
                        if outcome.stalled {
                            builder = builder.header(crate::xhttp_session::HEADER_RECONNECT, "1");
                        }
                        let mut resp = builder.body(Body::Empty).unwrap();
                        self.apply_xhttp_response_headers(
                            &mut resp,
                            site,
                            proxy,
                            &req_method,
                            &req_uri,
                            &req_headers_snapshot,
                            ips,
                            secure,
                        );
                        XhttpDispatch::Handled(resp)
                    }
                    Err(err) => XhttpDispatch::Handled(xhttp_error_http_response(&err)),
                };
            }

            let upload_offset = match request.headers().get(crate::xhttp_session::HEADER_OFFSET) {
                Some(v) => match v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
                    Some(off) => Some(off),
                    None => {
                        return XhttpDispatch::Handled(xhttp_error_http_response(
                            &crate::xhttp_session::XhttpError::InvalidOffsetHeader,
                        ));
                    }
                },
                None => None,
            };
            let (sess_for_stream_up, rx_to_spawn) = if !is_existing {
                if upload_offset.is_some_and(|o| o > 0) {
                    return XhttpDispatch::Handled(xhttp_error_http_response(
                        &crate::xhttp_session::XhttpError::SessionExpired { base_offset: 0 },
                    ));
                }
                match mgr.get_or_create_session(&target.session_id) {
                    Ok((sess, opt_rx)) => {
                        let rx = opt_rx.or_else(|| sess.take_stashed_uplink_receiver());
                        (sess, rx)
                    }
                    Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
                }
            } else {
                match mgr.get_session(&target.session_id) {
                    Some(sess) => {
                        let rx = sess.take_stashed_uplink_receiver();
                        (sess, rx)
                    }
                    None => {
                        return XhttpDispatch::Handled(xhttp_error_http_response(
                            &crate::xhttp_session::XhttpError::SessionExpired { base_offset: 0 },
                        ));
                    }
                }
            };
            if let Some(rx) = rx_to_spawn {
                let up_path = crate::xhttp_session::build_upstream_session_path(
                    mgr.config().normalized_prefix(),
                    &target.session_id,
                    None,
                    request.uri().query(),
                );
                self.spawn_xhttp_upstream_uplink(
                    Arc::clone(mgr),
                    sess_for_stream_up,
                    Arc::clone(proxy),
                    rx,
                    up_path,
                    request.headers().clone(),
                    client_host.clone(),
                    peer,
                    ips,
                    secure,
                    connections.addresses,
                );
            }
            let mut guard = match mgr.open_stream_up(&target.session_id, upload_offset) {
                Ok(g) => g,
                Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
            };
            let mut body_complete = false;
            if let Some(buffered) = buffered_body.take() {
                let (bytes, complete) = match buffered {
                    BufferedRequestBody::Complete(b) => (b, true),
                    BufferedRequestBody::Prefix(b) => (b, false),
                };
                if !bytes.is_empty() {
                    match guard.write_chunk(bytes).await {
                        Ok(true) => {}
                        Ok(false) => {
                            let mut builder = Response::builder().status(StatusCode::OK);
                            for (k, v) in &guard.ack_headers() {
                                builder = builder.header(k, v);
                            }
                            let mut resp = builder.body(Body::Empty).unwrap();
                            self.apply_xhttp_response_headers(
                                &mut resp,
                                site,
                                proxy,
                                &req_method,
                                &req_uri,
                                &req_headers_snapshot,
                                ips,
                                secure,
                            );
                            return XhttpDispatch::Handled(resp);
                        }
                        Err(err) => return XhttpDispatch::Handled(xhttp_error_http_response(&err)),
                    }
                }
                body_complete = complete;
            }
            if !body_complete && let Some(mut body) = request.body_mut().take() {
                let idle_timeout = proxy
                    .settings
                    .effective_stream_idle_timeout()
                    .unwrap_or_else(|| {
                        Duration::from_secs(mgr.config().session_idle_timeout_secs.max(1))
                    });
                loop {
                    match timeout(idle_timeout, body.frame()).await {
                        Ok(Some(Ok(frame))) => {
                            if let Some(data) = frame.data_ref() {
                                site.metrics.record_bytes_in(data.len() as u64);
                                match guard.write_chunk(data.clone()).await {
                                    Ok(true) => {}
                                    Ok(false) => {
                                        let mut builder =
                                            Response::builder().status(StatusCode::OK);
                                        for (k, v) in &guard.ack_headers() {
                                            builder = builder.header(k, v);
                                        }
                                        let mut resp = builder.body(Body::Empty).unwrap();
                                        self.apply_xhttp_response_headers(
                                            &mut resp,
                                            site,
                                            proxy,
                                            &req_method,
                                            &req_uri,
                                            &req_headers_snapshot,
                                            ips,
                                            secure,
                                        );
                                        return XhttpDispatch::Handled(resp);
                                    }
                                    Err(err) => {
                                        return XhttpDispatch::Handled(xhttp_error_http_response(
                                            &err,
                                        ));
                                    }
                                }
                            }
                        }
                        Ok(Some(Err(_))) => {
                            let mut builder = Response::builder().status(StatusCode::OK);
                            for (k, v) in &guard.ack_headers() {
                                builder = builder.header(k, v);
                            }
                            let mut resp = builder.body(Body::Empty).unwrap();
                            self.apply_xhttp_response_headers(
                                &mut resp,
                                site,
                                proxy,
                                &req_method,
                                &req_uri,
                                &req_headers_snapshot,
                                ips,
                                secure,
                            );
                            return XhttpDispatch::Handled(resp);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            let mut builder =
                                Response::builder().status(StatusCode::REQUEST_TIMEOUT);
                            for (k, v) in &guard.ack_headers() {
                                builder = builder.header(k, v);
                            }
                            let mut resp = builder.body(Body::Empty).unwrap();
                            self.apply_xhttp_response_headers(
                                &mut resp,
                                site,
                                proxy,
                                &req_method,
                                &req_uri,
                                &req_headers_snapshot,
                                ips,
                                secure,
                            );
                            return XhttpDispatch::Handled(resp);
                        }
                    }
                }
            }
            let mut builder = Response::builder().status(StatusCode::OK);
            for (k, v) in &guard.ack_headers() {
                builder = builder.header(k, v);
            }
            let mut resp = builder.body(Body::Empty).unwrap();
            self.apply_xhttp_response_headers(
                &mut resp,
                site,
                proxy,
                &req_method,
                &req_uri,
                &req_headers_snapshot,
                ips,
                secure,
            );
            return XhttpDispatch::Handled(resp);
        }

        XhttpDispatch::Handled(text_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed\n",
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_xhttp_upstream_downlink(
        &self,
        mgr: Arc<crate::xhttp_session::XhttpSessionManager>,
        sess: Arc<crate::xhttp_session::XhttpSession>,
        proxy: Arc<ProxyHandler>,
        request: &Request<Option<Incoming>>,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        addresses: Option<Addresses>,
    ) {
        let clients = Arc::clone(&self.clients);
        let h2_config = self.h2_config();
        let trusted = self.trusted_proxies.is_some();
        let ip_headers = self.client_ip_headers.clone();
        let peer_owned = peer.cloned();
        let up_path = crate::xhttp_session::build_upstream_session_path(
            mgr.config().normalized_prefix(),
            &sess.id,
            None,
            request.uri().query(),
        );
        let pq = up_path
            .parse::<http::uri::PathAndQuery>()
            .unwrap_or_else(|_| http::uri::PathAndQuery::from_static("/"));
        let mut req_headers = request.headers().clone();
        let req_uri = up_path
            .parse::<Uri>()
            .unwrap_or_else(|_| request.uri().clone());
        let _ = prepare_proxy_headers(
            &mut req_headers,
            &req_uri,
            peer_owned.as_ref(),
            ips,
            trusted,
            &ip_headers,
            secure,
        );
        let proxy_addresses = rewrite_proxy_addresses(ips, addresses);
        let tls_sni = resolve_tls_server_name(
            proxy.settings.tls_server_name.as_deref(),
            request_host(request).as_deref(),
        );
        let sid = sess.id.clone();
        tokio::spawn(async move {
            if proxy.upstreams.is_empty() {
                sess.finish_downlink();
                return;
            }
            let start = sess.choose_or_get_pinned_upstream(proxy.upstreams.len(), || {
                match proxy.settings.lb_policy {
                    ProxyPolicy::RoundRobin if proxy.upstreams.len() > 1 => {
                        proxy.next_upstream.fetch_add(1, Ordering::Relaxed) % proxy.upstreams.len()
                    }
                    _ => 0,
                }
            });
            let grace = Duration::from_secs(proxy.settings.core_health.restart_grace_secs);
            let deadline = tokio::time::Instant::now() + grace;
            let fail_duration = proxy
                .settings
                .effective_fail_duration(proxy.upstreams.len());
            'outer: loop {
                let now_ms = monotonic_ms();
                let mut tried_any = false;
                for offset in 0..proxy.upstreams.len() {
                    let idx = (start + offset) % proxy.upstreams.len();
                    let upstream = &proxy.upstreams[idx];
                    if (!upstream.is_healthy() || upstream.is_in_cooldown(now_ms))
                        && proxy.upstreams.len() > 1
                    {
                        continue;
                    }
                    tried_any = true;
                    let Ok(uri) = upstream.uri(pq.clone()) else {
                        continue;
                    };
                    let mut headers = req_headers.clone();
                    let orig_headers = headers.clone();
                    upstream.apply_host(&mut headers);
                    let up_ctx = ProxyPlaceholderCtx {
                        method: &Method::GET,
                        uri: &req_uri,
                        headers: Some(&orig_headers),
                        ips,
                        secure,
                        upstream_hostport: upstream.authority.as_str(),
                    };
                    HeaderOperation::apply_all_with(&proxy.header_up, &mut headers, Some(&up_ctx));
                    let force_http1_tls = upstream.scheme == http::uri::Scheme::HTTPS
                        && !upstream.h2c
                        && (tls_sni.is_none() || proxy.settings.proxy_protocol.is_none())
                        && headers
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|h| !authorities_match(h, upstream.authority.as_str()));
                    if force_http1_tls {
                        headers.remove(header::TE);
                    } else if upstream.scheme == http::uri::Scheme::HTTPS
                        && !upstream.h2c
                        && headers
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|h| authorities_match(h, upstream.authority.as_str()))
                    {
                        headers.remove(HOST);
                    }
                    let mut builder = Request::get(uri).version(if upstream.h2c {
                        http::Version::HTTP_2
                    } else {
                        http::Version::HTTP_11
                    });
                    if let Some(h) = builder.headers_mut() {
                        *h = headers;
                    }
                    let Ok(req) = builder.body(empty_body()) else {
                        continue;
                    };
                    let pc = proxy.clients.as_deref().unwrap_or(&clients);
                    match pc
                        .request_upstream(
                            upstream,
                            false,
                            force_http1_tls,
                            tls_sni.clone(),
                            proxy.settings.proxy_protocol,
                            proxy_addresses,
                            req,
                            h2_config,
                        )
                        .await
                    {
                        Ok((resp, permit)) => {
                            if !resp.status().is_success() {
                                if let Some(p) = &permit {
                                    p.mark_discard();
                                }
                                crate::metrics::global()
                                    .total_upstream_errors
                                    .fetch_add(1, Ordering::Relaxed);
                                if let Some(dur) = fail_duration {
                                    upstream.mark_passive_unhealthy(dur);
                                }
                                continue;
                            }
                            if fail_duration.is_some() {
                                upstream.clear_passive_unhealthy();
                            }
                            sess.set_pinned_upstream(idx);
                            let mut body = resp.into_body();
                            let mut completed = false;
                            loop {
                                match body.frame().await {
                                    Some(Ok(frame)) => {
                                        if let Some(data) = frame.data_ref() {
                                            if !mgr.wait_for_ring_space(&sid, data.len()).await {
                                                break;
                                            }
                                            if !mgr.push_downlink_chunk(&sid, data.clone()) {
                                                break;
                                            }
                                        }
                                    }
                                    Some(Err(_)) => break,
                                    None => {
                                        completed = true;
                                        break;
                                    }
                                }
                            }
                            if !completed && let Some(p) = &permit {
                                p.mark_discard();
                            }
                            break 'outer;
                        }
                        Err(_) => {
                            crate::metrics::global()
                                .total_upstream_errors
                                .fetch_add(1, Ordering::Relaxed);
                            if let Some(dur) = fail_duration {
                                upstream.mark_passive_unhealthy(dur);
                            }
                            continue;
                        }
                    }
                }
                if !tried_any {
                    // All upstreams passively unhealthy; try the primary once before giving up.
                    if let Some(upstream) = proxy.upstreams.first()
                        && let Ok(uri) = upstream.uri(pq.clone())
                    {
                        let mut headers = req_headers.clone();
                        let orig_headers = headers.clone();
                        upstream.apply_host(&mut headers);
                        let up_ctx = ProxyPlaceholderCtx {
                            method: &Method::GET,
                            uri: &req_uri,
                            headers: Some(&orig_headers),
                            ips,
                            secure,
                            upstream_hostport: upstream.authority.as_str(),
                        };
                        HeaderOperation::apply_all_with(
                            &proxy.header_up,
                            &mut headers,
                            Some(&up_ctx),
                        );
                        let force_http1_tls =
                            upstream.scheme == http::uri::Scheme::HTTPS
                                && !upstream.h2c
                                && (tls_sni.is_none() || proxy.settings.proxy_protocol.is_none())
                                && headers.get(HOST).and_then(|v| v.to_str().ok()).is_some_and(
                                    |h| !authorities_match(h, upstream.authority.as_str()),
                                );
                        if force_http1_tls {
                            headers.remove(header::TE);
                        } else if upstream.scheme == http::uri::Scheme::HTTPS
                            && !upstream.h2c
                            && headers
                                .get(HOST)
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|h| authorities_match(h, upstream.authority.as_str()))
                        {
                            headers.remove(HOST);
                        }
                        let mut builder = Request::get(uri).version(if upstream.h2c {
                            http::Version::HTTP_2
                        } else {
                            http::Version::HTTP_11
                        });
                        if let Some(h) = builder.headers_mut() {
                            *h = headers;
                        }
                        if let Ok(req) = builder.body(empty_body()) {
                            let pc = proxy.clients.as_deref().unwrap_or(&clients);
                            if let Ok((resp, permit)) = pc
                                .request_upstream(
                                    upstream,
                                    false,
                                    force_http1_tls,
                                    tls_sni.clone(),
                                    proxy.settings.proxy_protocol,
                                    proxy_addresses,
                                    req,
                                    h2_config,
                                )
                                .await
                            {
                                if resp.status().is_success() {
                                    if fail_duration.is_some() {
                                        upstream.clear_passive_unhealthy();
                                    }
                                    sess.set_pinned_upstream(0);
                                    let mut body = resp.into_body();
                                    let mut completed = false;
                                    loop {
                                        match body.frame().await {
                                            Some(Ok(frame)) => {
                                                if let Some(data) = frame.data_ref() {
                                                    if !mgr
                                                        .wait_for_ring_space(&sid, data.len())
                                                        .await
                                                    {
                                                        break;
                                                    }
                                                    if !mgr.push_downlink_chunk(&sid, data.clone())
                                                    {
                                                        break;
                                                    }
                                                }
                                            }
                                            Some(Err(_)) => break,
                                            None => {
                                                completed = true;
                                                break;
                                            }
                                        }
                                    }
                                    if !completed && let Some(p) = &permit {
                                        p.mark_discard();
                                    }
                                    break 'outer;
                                }
                                if let Some(p) = &permit {
                                    p.mark_discard();
                                }
                            }
                        }
                    }
                }
                if proxy.settings.core_health.enabled
                    && !proxy.core_healthy.load(Ordering::Acquire)
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                break;
            }
            sess.finish_downlink();
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_xhttp_upstream_uplink(
        &self,
        mgr: Arc<crate::xhttp_session::XhttpSessionManager>,
        sess: Arc<crate::xhttp_session::XhttpSession>,
        proxy: Arc<ProxyHandler>,
        rx: tokio::sync::mpsc::Receiver<Bytes>,
        path: String,
        mut req_headers: HeaderMap,
        client_host: Option<String>,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        addresses: Option<Addresses>,
    ) {
        let clients = Arc::clone(&self.clients);
        let h2_config = self.h2_config();
        let trusted = self.trusted_proxies.is_some();
        let ip_headers = self.client_ip_headers.clone();
        let peer_owned = peer.cloned();
        let req_uri = path
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let _ = prepare_proxy_headers(
            &mut req_headers,
            &req_uri,
            peer_owned.as_ref(),
            ips,
            trusted,
            &ip_headers,
            secure,
        );
        // Strip framing headers from the initial client request so the long-lived
        // streaming StreamBody POST is never truncated or rejected by hyper/upstream.
        req_headers.remove(header::CONTENT_LENGTH);
        req_headers.remove(header::TRANSFER_ENCODING);
        let proxy_addresses = rewrite_proxy_addresses(ips, addresses);
        let tls_sni = resolve_tls_server_name(
            proxy.settings.tls_server_name.as_deref(),
            client_host.as_deref(),
        );
        tokio::spawn(async move {
            let now_ms = monotonic_ms();
            let start = sess.choose_or_get_pinned_upstream(proxy.upstreams.len(), || {
                match proxy.settings.lb_policy {
                    ProxyPolicy::RoundRobin if proxy.upstreams.len() > 1 => {
                        proxy.next_upstream.fetch_add(1, Ordering::Relaxed) % proxy.upstreams.len()
                    }
                    _ => 0,
                }
            });
            let chosen = (0..proxy.upstreams.len())
                .map(|offset| {
                    let idx = (start + offset) % proxy.upstreams.len();
                    (idx, &proxy.upstreams[idx])
                })
                .find(|(_, u)| u.is_healthy() && !u.is_in_cooldown(now_ms))
                .or_else(|| proxy.upstreams.first().map(|u| (0, u)));
            let Some((chosen_idx, upstream)) = chosen else {
                sess.close_uplink_sender();
                return;
            };
            sess.set_pinned_upstream(chosen_idx);
            let Ok(pq) = path.parse::<http::uri::PathAndQuery>() else {
                sess.close_uplink_sender();
                return;
            };
            let Ok(uri) = upstream.uri(pq) else {
                sess.close_uplink_sender();
                return;
            };
            if proxy.settings.core_health.enabled && !proxy.core_healthy.load(Ordering::Acquire) {
                let deadline = tokio::time::Instant::now()
                    + Duration::from_secs(proxy.settings.core_health.restart_grace_secs);
                while !proxy.core_healthy.load(Ordering::Acquire)
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let orig_headers = req_headers.clone();
            upstream.apply_host(&mut req_headers);
            let up_ctx = ProxyPlaceholderCtx {
                method: &Method::POST,
                uri: &req_uri,
                headers: Some(&orig_headers),
                ips,
                secure,
                upstream_hostport: upstream.authority.as_str(),
            };
            HeaderOperation::apply_all_with(&proxy.header_up, &mut req_headers, Some(&up_ctx));
            req_headers.remove(header::CONTENT_LENGTH);
            req_headers.remove(header::TRANSFER_ENCODING);
            let force_http1_tls = upstream.scheme == http::uri::Scheme::HTTPS
                && !upstream.h2c
                && (tls_sni.is_none() || proxy.settings.proxy_protocol.is_none())
                && req_headers
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|h| !authorities_match(h, upstream.authority.as_str()));
            if force_http1_tls {
                req_headers.remove(header::TE);
            } else if upstream.scheme == http::uri::Scheme::HTTPS
                && !upstream.h2c
                && req_headers
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|h| authorities_match(h, upstream.authority.as_str()))
            {
                req_headers.remove(HOST);
            }
            struct UplinkBodyState {
                rx: tokio::sync::mpsc::Receiver<Bytes>,
                _done: tokio::sync::oneshot::Sender<()>,
            }
            let (body_done_tx, mut body_done_rx) = tokio::sync::oneshot::channel::<()>();
            let stream = futures_util::stream::unfold(
                UplinkBodyState {
                    rx,
                    _done: body_done_tx,
                },
                |mut state| async move {
                    state
                        .rx
                        .recv()
                        .await
                        .map(|bytes| (Ok::<_, BoxError>(Frame::data(bytes)), state))
                },
            );
            let body = Body::Boxed(http_body_util::BodyExt::boxed(StreamBody::new(stream)));
            let mut builder = Request::post(uri).version(if upstream.h2c {
                http::Version::HTTP_2
            } else {
                http::Version::HTTP_11
            });
            if let Some(h) = builder.headers_mut() {
                *h = req_headers;
            }
            if let Ok(req) = builder.body(body) {
                let pc = proxy.clients.as_deref().unwrap_or(&clients);
                // Real Xray / Ferrum XHTTP `stream-up` backends flush `200 OK` headers immediately
                // while continuing to read our streaming request body. Hold `permit` and drain any
                // response frames until `StreamBody` completes/drops or the upstream stream errors.
                if let Ok((resp, permit)) = pc
                    .request_upstream(
                        upstream,
                        false,
                        force_http1_tls,
                        tls_sni,
                        proxy.settings.proxy_protocol,
                        proxy_addresses,
                        req,
                        h2_config,
                    )
                    .await
                {
                    if resp.status().is_success() {
                        let mut resp_body = resp.into_body();
                        let mut resp_eof = false;
                        while !resp_eof {
                            tokio::select! {
                                frame = resp_body.frame() => {
                                    match frame {
                                        Some(Ok(_)) => {}
                                        Some(Err(_)) => {
                                            if let Some(p) = &permit {
                                                p.mark_discard();
                                            }
                                            break;
                                        }
                                        None => {
                                            // Half-closed remote: upstream ended its 0-byte 200 OK
                                            // response body while still reading our uplink DATA.
                                            resp_eof = true;
                                            let _ = (&mut body_done_rx).await;
                                        }
                                    }
                                }
                                _ = &mut body_done_rx => {
                                    if !resp_body.is_end_stream()
                                        && let Some(p) = &permit
                                    {
                                        p.mark_discard();
                                    }
                                    break;
                                }
                            }
                        }
                    } else if let Some(p) = &permit {
                        p.mark_discard();
                    }
                }
            }
            let _ = &mgr;
            sess.close_uplink_sender();
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_xhttp_packet_up(
        &self,
        sess: &crate::xhttp_session::XhttpSession,
        proxy: &ProxyHandler,
        norm_prefix: &str,
        session_id: &str,
        pkt_seq: u64,
        pkt_bytes: Bytes,
        orig_query: Option<&str>,
        orig_req_headers: &HeaderMap,
        client_host: Option<&str>,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        addresses: Option<Addresses>,
    ) -> std::result::Result<(), crate::xhttp_session::XhttpError> {
        if proxy.upstreams.is_empty() {
            return Err(crate::xhttp_session::XhttpError::UpstreamClosed);
        }
        let pkt_path = crate::xhttp_session::build_upstream_session_path(
            norm_prefix,
            session_id,
            Some(pkt_seq),
            orig_query,
        );
        let Ok(pq) = pkt_path.parse::<http::uri::PathAndQuery>() else {
            return Err(crate::xhttp_session::XhttpError::InvalidSessionPath);
        };
        let req_uri = pkt_path
            .parse::<Uri>()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let mut base_headers = orig_req_headers.clone();
        let _ = prepare_proxy_headers(
            &mut base_headers,
            &req_uri,
            peer,
            ips,
            self.trusted_proxies.is_some(),
            &self.client_ip_headers,
            secure,
        );
        let proxy_addresses = rewrite_proxy_addresses(ips, addresses);
        let tls_sni =
            resolve_tls_server_name(proxy.settings.tls_server_name.as_deref(), client_host);
        let h2_config = self.h2_config();
        let pc = proxy.clients.as_deref().unwrap_or(&self.clients);

        if proxy.settings.core_health.enabled && !proxy.core_healthy.load(Ordering::Acquire) {
            let deadline = tokio::time::Instant::now()
                + Duration::from_secs(proxy.settings.core_health.restart_grace_secs);
            while !proxy.core_healthy.load(Ordering::Acquire)
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        let start = sess.choose_or_get_pinned_upstream(proxy.upstreams.len(), || {
            match proxy.settings.lb_policy {
                ProxyPolicy::RoundRobin if proxy.upstreams.len() > 1 => {
                    proxy.next_upstream.fetch_add(1, Ordering::Relaxed) % proxy.upstreams.len()
                }
                _ => 0,
            }
        });
        let now_ms = monotonic_ms();
        let mut tried_any = false;
        for pass_ignore_health in [false, true] {
            if pass_ignore_health && tried_any {
                break;
            }
            for offset in 0..proxy.upstreams.len() {
                let idx = (start + offset) % proxy.upstreams.len();
                let upstream = &proxy.upstreams[idx];
                if !pass_ignore_health
                    && (!upstream.is_healthy() || upstream.is_in_cooldown(now_ms))
                    && proxy.upstreams.len() > 1
                {
                    continue;
                }
                tried_any = true;
                let Ok(uri) = upstream.uri(pq.clone()) else {
                    continue;
                };
                let mut headers = base_headers.clone();
                let orig_headers = headers.clone();
                upstream.apply_host(&mut headers);
                let up_ctx = ProxyPlaceholderCtx {
                    method: &Method::POST,
                    uri: &req_uri,
                    headers: Some(&orig_headers),
                    ips,
                    secure,
                    upstream_hostport: upstream.authority.as_str(),
                };
                HeaderOperation::apply_all_with(&proxy.header_up, &mut headers, Some(&up_ctx));
                headers.remove(header::TRANSFER_ENCODING);
                let body = if upstream.h2c {
                    // Omit `Content-Length` on HTTP/2 `packet-up` requests and use `StreamBody`
                    // (`SizeHint::default()`) so hyper frames `DATA(..., END_STREAM)` without
                    // synthesizing a `content-length` header.
                    headers.remove(header::CONTENT_LENGTH);
                    let chunk = pkt_bytes.clone();
                    let frames: Vec<Result<Frame<Bytes>, BoxError>> = if chunk.is_empty() {
                        Vec::new()
                    } else {
                        vec![Ok(Frame::data(chunk))]
                    };
                    Body::Boxed(http_body_util::BodyExt::boxed(StreamBody::new(
                        futures_util::stream::iter(frames),
                    )))
                } else {
                    if let Ok(cl) = HeaderValue::from_str(&pkt_bytes.len().to_string()) {
                        headers.insert(header::CONTENT_LENGTH, cl);
                    }
                    Body::from_bytes(pkt_bytes.clone())
                };
                let force_http1_tls = upstream.scheme == http::uri::Scheme::HTTPS
                    && !upstream.h2c
                    && (tls_sni.is_none() || proxy.settings.proxy_protocol.is_none())
                    && headers
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|h| !authorities_match(h, upstream.authority.as_str()));
                if force_http1_tls {
                    headers.remove(header::TE);
                } else if upstream.scheme == http::uri::Scheme::HTTPS
                    && !upstream.h2c
                    && headers
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|h| authorities_match(h, upstream.authority.as_str()))
                {
                    headers.remove(HOST);
                }
                let mut builder = Request::post(uri).version(if upstream.h2c {
                    http::Version::HTTP_2
                } else {
                    http::Version::HTTP_11
                });
                if let Some(h) = builder.headers_mut() {
                    *h = headers;
                }
                let Ok(req) = builder.body(body) else {
                    continue;
                };
                match pc
                    .request_upstream(
                        upstream,
                        false,
                        force_http1_tls,
                        tls_sni.clone(),
                        proxy.settings.proxy_protocol,
                        proxy_addresses,
                        req,
                        h2_config,
                    )
                    .await
                {
                    Ok((resp, permit)) => {
                        let ok = resp.status().is_success();
                        let mut resp_body = resp.into_body();
                        let mut clean_eof = true;
                        while let Some(frame) = resp_body.frame().await {
                            if frame.is_err() {
                                clean_eof = false;
                                break;
                            }
                        }
                        if !clean_eof && let Some(p) = &permit {
                            p.mark_discard();
                        }
                        if ok {
                            sess.set_pinned_upstream(idx);
                            return Ok(());
                        }
                        return Err(crate::xhttp_session::XhttpError::UpstreamClosed);
                    }
                    Err(_) => continue,
                }
            }
        }
        Err(crate::xhttp_session::XhttpError::UpstreamClosed)
    }

    pub async fn run(self, cloudflare: Option<Arc<crate::cloudflare::Cloudflare>>) -> Result<()> {
        let server = Arc::new(self);
        let stop = tokio_util::sync::CancellationToken::new();
        let _stop = stop.clone().drop_guard();
        let mut tasks = tokio::task::JoinSet::new();
        if server.config.needs_http_listener() {
            let http = TcpListener::bind(server.config.http_addr)
                .await
                .with_context(|| {
                    format!(
                        "could not bind HTTP listener on {}",
                        server.config.http_addr
                    )
                })?;
            tasks.spawn(accept_loop(http, server.clone(), None));
        }
        let (listeners, cert_store) = server.prepare_tls_endpoints(cloudflare, &stop).await?;
        for (address, view, acceptor) in listeners {
            let socket = TcpListener::bind(address)
                .await
                .with_context(|| format!("could not bind HTTPS listener on {address}"))?;
            tasks.spawn(accept_loop(socket, view, Some(acceptor)));
        }
        #[cfg(unix)]
        let mut unix_cleanup_guards = Vec::new();
        #[cfg(unix)]
        {
            struct UnixRunCleanup(PathBuf, crate::metrics::UnixSocketIdentity);
            impl Drop for UnixRunCleanup {
                fn drop(&mut self) {
                    crate::metrics::cleanup_unix_metrics_socket(&self.0, Some(self.1));
                }
            }
            for (spec, view, acceptor) in
                server.build_unix_endpoints_with_store(cert_store.as_ref(), &stop)?
            {
                let (listener, socket_id) = crate::metrics::bind_unix_listener_with_mode(
                    &spec.bind_path,
                    spec.mode,
                    "site unix_listen",
                    "Unix site socket",
                )?;
                unix_cleanup_guards.push(UnixRunCleanup(spec.bind_path.clone(), socket_id));
                tasks.spawn(unix_accept_loop(
                    listener,
                    spec.proxy_protocol,
                    view,
                    acceptor,
                ));
            }
        }
        if tasks.is_empty() {
            anyhow::bail!("no listeners configured");
        }
        server.spawn_health_checks(&stop);
        server.spawn_b6_to_b15_tasks(&stop);
        server.register_runtime_metrics();
        if let Some(store) = cert_store {
            store.spawn_renewals(stop.clone());
        }
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        #[cfg(unix)]
        drop(unix_cleanup_guards);
        Ok(())
    }

    pub(crate) async fn prepare_tls_endpoints(
        self: &Arc<Self>,
        cloudflare: Option<Arc<crate::cloudflare::Cloudflare>>,
        stop: &tokio_util::sync::CancellationToken,
    ) -> Result<(
        Vec<(SocketAddr, Arc<Self>, HttpTlsAcceptor)>,
        Option<Arc<CertificateStore>>,
    )> {
        self.prepare_tls_endpoints_with_pki(cloudflare, None, stop)
            .await
    }

    pub(crate) async fn prepare_tls_endpoints_with_pki(
        self: &Arc<Self>,
        cloudflare: Option<Arc<crate::cloudflare::Cloudflare>>,
        local_pki: Option<Arc<crate::local_pki::LocalPki>>,
        stop: &tokio_util::sync::CancellationToken,
    ) -> Result<(
        Vec<(SocketAddr, Arc<Self>, HttpTlsAcceptor)>,
        Option<Arc<CertificateStore>>,
    )> {
        let addresses = self.config.https_listeners();
        if addresses.is_empty() && !self.config.has_unix_https() {
            return Ok((Vec::new(), None));
        }
        let local_pki = if local_pki.is_none() && self.config.has_tls_internal() {
            Some(crate::local_pki::LocalPki::load_or_init(&self.config).await?)
        } else {
            local_pki
        };
        let store = CertificateStore::with_challenges_and_pki(
            self.config.clone(),
            cloudflare,
            self.http_challenges.clone(),
            local_pki,
        );
        store.provision(Some(stop)).await?;
        let endpoints = self.build_tls_endpoints_with_store(&store, stop)?;
        Ok((endpoints, Some(store)))
    }

    pub(crate) fn config(&self) -> &Arc<Config> {
        &self.config
    }

    pub(crate) fn http_challenges(&self) -> &Arc<crate::acme::HttpChallenges> {
        &self.http_challenges
    }

    fn build_http_tls_acceptor(
        &self,
        resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    ) -> Result<HttpTlsAcceptor> {
        let mut provider = rustls::crypto::CryptoProvider::get_default()
            .context("TLS provider is not installed")?
            .as_ref()
            .clone();
        configure_tls_cipher_suites(&mut provider, &self.config);
        let builder = match self.config.tls_min_version {
            TlsMinVersion::Tls13 => rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?,
            TlsMinVersion::Tls12 => rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()?,
        };
        let mut tls = builder.with_no_client_auth().with_cert_resolver(resolver);
        tls.ignore_client_order = self.config.effective_tls_prefer_server_ciphers();
        let alpn_mode = self.config.effective_tls_alpn_mode();
        tls.alpn_protocols = match alpn_mode {
            TlsAlpnMode::Nginx => vec![
                b"h2".to_vec(),
                b"http/1.1".to_vec(),
                b"http/1.0".to_vec(),
                b"http/0.9".to_vec(),
            ],
            TlsAlpnMode::Strict | TlsAlpnMode::Permissive => {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            }
        };
        if self.config.tls_session_tickets {
            tls.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
        } else {
            tls.send_tls13_tickets = 0;
            tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        }
        Ok(HttpTlsAcceptor::new(Arc::new(tls), alpn_mode))
    }

    pub(crate) fn build_tls_endpoints_with_store(
        self: &Arc<Self>,
        store: &Arc<CertificateStore>,
        stop: &tokio_util::sync::CancellationToken,
    ) -> Result<Vec<(SocketAddr, Arc<Self>, HttpTlsAcceptor)>> {
        let addresses = self.config.https_listeners();
        if addresses.is_empty() {
            return Ok(Vec::new());
        }
        let mut endpoints = Vec::with_capacity(addresses.len());
        let global_access_log = self.config.access_log != AccessLogMode::Off;
        for address in addresses {
            let view = if address == self.config.https_addr {
                self.clone()
            } else {
                let mut routes = HostRoutes::default();
                let mut view_fast_https = false;
                for (index, site) in self.sites.iter().enumerate().filter(|(_, site)| {
                    site.config.tls
                        && site.config.unix_listen.is_none()
                        && site.config.listen.unwrap_or(self.config.https_addr) == address
                }) {
                    if site_can_fast_proxy(site, &self.config, global_access_log)
                        && site_has_fast_proxy(site)
                    {
                        view_fast_https = true;
                    }
                    for host in &site.config.hosts {
                        routes.insert(host, index);
                    }
                }
                Arc::new(Self {
                    config: self.config.clone(),
                    sites: self.sites.clone(),
                    http_routes: HostRoutes::default(),
                    https_routes: Arc::new(routes),
                    all_tls_redirect_routes: self.all_tls_redirect_routes.clone(),
                    has_static_http: false,
                    has_fast_http_proxy: false,
                    has_fast_https_proxy: view_fast_https,
                    has_any_access_log_override: self.has_any_access_log_override,
                    trusted_proxies: self.trusted_proxies.clone(),
                    client_ip_headers: self.client_ip_headers.clone(),
                    clients: self.clients.clone(),
                    handshake_log: Arc::default(),
                    http_challenges: self.http_challenges.clone(),
                    xhttp_sessions: self.xhttp_sessions.clone(),
                    shaping_policy: self.shaping_policy.clone(),
                    mesh_router: self.mesh_router.clone(),
                    drr_scheduler: self.drr_scheduler.clone(),
                })
            };
            let acceptor = self.build_http_tls_acceptor(store.resolver_for(address))?;
            endpoints.push((address, view, acceptor));
        }
        for (address, view, _) in &endpoints {
            view.handshake_log.start(*address, stop.clone());
        }
        Ok(endpoints)
    }

    #[cfg(unix)]
    pub(crate) fn build_unix_endpoints(
        self: &Arc<Self>,
        store: Option<&Arc<CertificateStore>>,
    ) -> Result<Vec<PreparedUnixEndpoint>> {
        let specs = self.config.unix_site_listeners();
        if specs.is_empty() {
            return Ok(Vec::new());
        }
        let global_access_log = self.config.access_log != AccessLogMode::Off;
        let mut out = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut routes = HostRoutes::default();
            let mut view_fast_http = false;
            let mut view_fast_https = false;
            for (index, site) in self.sites.iter().enumerate().filter(|(_, site)| {
                site.config.unix_listen.as_deref().is_some_and(|p| {
                    crate::config::canonicalize_unix_socket_path(p) == spec.canonical_path
                })
            }) {
                if site_can_fast_proxy(site, &self.config, global_access_log)
                    && site_has_fast_proxy(site)
                {
                    if spec.tls {
                        view_fast_https = true;
                    } else {
                        view_fast_http = true;
                    }
                }
                for host in &site.config.hosts {
                    routes.insert(host, index);
                }
            }
            let (http_routes, https_routes) = if spec.tls {
                (HostRoutes::default(), Arc::new(routes))
            } else {
                (routes, Arc::default())
            };
            let view = Arc::new(Self {
                config: self.config.clone(),
                sites: self.sites.clone(),
                http_routes,
                https_routes,
                all_tls_redirect_routes: Arc::default(),
                has_static_http: false,
                has_fast_http_proxy: view_fast_http,
                has_fast_https_proxy: view_fast_https,
                has_any_access_log_override: self.has_any_access_log_override,
                trusted_proxies: self.trusted_proxies.clone(),
                client_ip_headers: self.client_ip_headers.clone(),
                clients: self.clients.clone(),
                handshake_log: Arc::default(),
                http_challenges: self.http_challenges.clone(),
                xhttp_sessions: self.xhttp_sessions.clone(),
                shaping_policy: self.shaping_policy.clone(),
                mesh_router: self.mesh_router.clone(),
                drr_scheduler: self.drr_scheduler.clone(),
            });
            let acceptor = if spec.tls {
                let store = store.context("CertificateStore not initialized for Unix TLS site")?;
                Some(self.build_http_tls_acceptor(store.resolver_for_unix(&spec.canonical_path))?)
            } else {
                None
            };
            out.push((spec, view, acceptor));
        }
        Ok(out)
    }

    #[cfg(unix)]
    pub(crate) fn build_unix_endpoints_with_store(
        self: &Arc<Self>,
        store: Option<&Arc<CertificateStore>>,
        stop: &tokio_util::sync::CancellationToken,
    ) -> Result<Vec<PreparedUnixEndpoint>> {
        let out = self.build_unix_endpoints(store)?;
        for (spec, view, acceptor) in &out {
            if spec.tls || acceptor.is_some() {
                view.handshake_log.start(
                    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
                    stop.clone(),
                );
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn handshake_log_strong_count(&self) -> usize {
        Arc::strong_count(&self.handshake_log)
    }

    pub(crate) fn tls_sni_specificity(&self, sni: &str) -> Option<u8> {
        if self.https_routes.exact.contains_key(sni) {
            Some(2)
        } else if self.https_routes.matched(sni).is_some() {
            Some(1)
        } else {
            self.https_routes.fallback.map(|_| 0)
        }
    }

    fn fallback_site(&self, secure: bool) -> Option<&Site> {
        let index = if secure {
            self.https_routes.fallback
        } else {
            self.http_routes.fallback
        }?;
        self.sites.get(index)
    }

    fn site(&self, host: &str, secure: bool) -> Option<&Site> {
        let index = if secure {
            self.https_routes
                .matched(host)
                .or(self.https_routes.fallback)
        } else {
            self.http_routes
                .matched(host)
                .or_else(|| {
                    self.config
                        .redirect_http
                        .then(|| {
                            self.https_routes
                                .matched(host)
                                .or_else(|| self.all_tls_redirect_routes.matched(host))
                        })
                        .flatten()
                })
                .or(self.http_routes.fallback)
        }?;
        self.sites.get(index)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn static_site(
        &self,
        host: &str,
        path: &str,
    ) -> Option<&Arc<crate::static_files::StaticFiles>> {
        if path.starts_with(crate::acme::HTTP01_PREFIX)
            || self.config.blocking_telemetry.enabled
            || self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx
            || self.config.effective_server_header().is_some()
        {
            return None;
        }
        let site = self.site(host, false)?;
        if site.config.has_b6_to_b15_active(&self.config) {
            return None;
        }
        let global_access_log = self.config.access_log != AccessLogMode::Off;
        if site.config.access_log.unwrap_or(global_access_log) {
            return None;
        }
        if site.config.tls && self.config.redirect_http
            || !site.error_routes.is_empty()
            || !site.routes.is_empty()
        {
            return None;
        }
        let files = site.static_files.as_ref()?;
        site.respond(path).is_none().then_some(files)
    }

    pub(crate) fn max_header_size(&self) -> usize {
        self.config.max_header_size
    }

    pub(crate) fn max_request_line_size(&self) -> Option<usize> {
        self.config.effective_max_request_line_size()
    }

    pub(crate) fn server_header_for_apply(&self) -> Option<&str> {
        self.config.effective_server_header_for_apply()
    }

    pub(crate) fn request_timeout(&self) -> Duration {
        self.config.request_timeout()
    }

    pub(crate) fn http1_profile(&self) -> crate::config::Http1Profile {
        self.config.effective_http1_profile()
    }

    pub(crate) fn server_header(&self) -> Option<&str> {
        self.config.effective_server_header()
    }

    pub(crate) fn client_header_timeout(&self) -> Option<Duration> {
        let d = self.config.effective_client_header_timeout();
        (!d.is_zero()).then_some(d)
    }

    pub(crate) fn keepalive_timeout(&self) -> Option<Duration> {
        let d = self.config.effective_keepalive_timeout();
        (!d.is_zero()).then_some(d)
    }

    pub(crate) fn resolve_fast_proxy(
        &self,
        host: &str,
        method: &str,
        raw_path: &str,
        secure: bool,
        direct_ip: IpAddr,
        client_ip: IpAddr,
    ) -> Option<(&Site, &Arc<ProxyHandler>)> {
        if !secure && raw_path.starts_with(crate::acme::HTTP01_PREFIX) {
            return None;
        }
        let site = self.site(host, secure)?;
        if site.config.has_b6_to_b15_active(&self.config) {
            return None;
        }
        if !secure && site.config.tls && self.config.redirect_http {
            return None;
        }
        if !site.error_routes.is_empty() {
            return None;
        }
        let site_log = site
            .config
            .access_log
            .unwrap_or(self.config.access_log != AccessLogMode::Off);
        if site.routes.is_empty() {
            if site_log || site.respond(raw_path).is_some() {
                return None;
            }
            let proxy = site.proxy.as_ref()?;
            return proxy.fast_http1_eligible.then_some((site, proxy));
        }
        resolve_fast_proxy_routes(
            &site.routes,
            method,
            raw_path,
            direct_ip,
            client_ip,
            site_log,
        )
        .map(|proxy| (site, proxy))
    }

    fn reorder_nginx_h2_response_headers(response: &mut Response<Body>) {
        let content_len = match response.body() {
            Body::Full(Some(bytes)) if !bytes.is_empty() => Some(bytes.len()),
            _ => None,
        };
        let ordered_custom = response
            .extensions_mut()
            .remove::<OrderedCustomHeaders>()
            .map(|o| o.0);
        let old = std::mem::take(response.headers_mut());
        let mut out = HeaderMap::with_capacity(old.len() + 2);
        for v in old.get_all(header::SERVER) {
            out.append(header::SERVER, v.clone());
        }
        let mut has_date = false;
        for v in old.get_all(header::DATE) {
            out.append(header::DATE, v.clone());
            has_date = true;
        }
        if !has_date
            && let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now()))
        {
            out.insert(header::DATE, v);
        }
        for v in old.get_all(header::CONTENT_TYPE) {
            out.append(header::CONTENT_TYPE, v.clone());
        }
        let mut has_cl = false;
        for v in old.get_all(header::CONTENT_LENGTH) {
            out.append(header::CONTENT_LENGTH, v.clone());
            has_cl = true;
        }
        if !has_cl
            && let Some(len) = content_len
            && let Ok(v) = HeaderValue::from_str(&len.to_string())
        {
            out.insert(header::CONTENT_LENGTH, v);
        }
        let skip = |name: &HeaderName| {
            *name == header::SERVER
                || *name == header::DATE
                || *name == header::CONTENT_TYPE
                || *name == header::CONTENT_LENGTH
                || *name == header::CONNECTION
                || *name == header::TRANSFER_ENCODING
                || *name == header::UPGRADE
                || name.as_str().eq_ignore_ascii_case("keep-alive")
                || name.as_str().eq_ignore_ascii_case("proxy-connection")
        };
        let mut remaining_old: Vec<Option<(HeaderName, HeaderValue)>> = old
            .iter()
            .filter(|(name, _)| !skip(name))
            .map(|(n, v)| Some((n.clone(), v.clone())))
            .collect();

        // Standard nginx rank < 100 slots (`last-modified`, `etag`) come before custom headers
        // and consume their slot from `remaining_old` so they are never duplicated if also
        // present in `OrderedCustomHeaders`.
        for std_hdr in [header::LAST_MODIFIED, header::ETAG] {
            for slot in &mut remaining_old {
                if slot.as_ref().is_some_and(|(n, _)| *n == std_hdr)
                    && let Some((n, v)) = slot.take()
                {
                    out.append(n, v);
                }
            }
        }

        if let Some(custom) = ordered_custom {
            let parsed_custom: Vec<(HeaderName, Option<HeaderValue>)> = custom
                .into_iter()
                .filter_map(|(raw_name, raw_val)| {
                    let name = HeaderName::from_bytes(raw_name.as_bytes()).ok()?;
                    if skip(&name) {
                        return None;
                    }
                    let val = HeaderValue::from_str(&raw_val).ok();
                    Some((name, val))
                })
                .collect();

            // Emit non-custom response headers (e.g. `location`, `accept-ranges`, upstream headers)
            // before custom headers, matching `NginxHttp1Stream`.
            for slot in &mut remaining_old {
                let is_custom = slot
                    .as_ref()
                    .is_some_and(|(n, _)| parsed_custom.iter().any(|(cn, _)| cn == n));
                if !is_custom && let Some((n, v)) = slot.take() {
                    out.append(n, v);
                }
            }

            // Emit only custom headers that are actually present in `old`, in configured order.
            for (cname, cval_opt) in &parsed_custom {
                let matched_idx = cval_opt
                    .as_ref()
                    .and_then(|cval| {
                        remaining_old.iter().position(|slot| {
                            slot.as_ref().is_some_and(|(n, v)| n == cname && v == cval)
                        })
                    })
                    .or_else(|| {
                        remaining_old
                            .iter()
                            .position(|slot| slot.as_ref().is_some_and(|(n, _)| n == cname))
                    });
                if let Some(idx) = matched_idx
                    && let Some((n, v)) = remaining_old[idx].take()
                {
                    out.append(n, v);
                }
            }
        }

        for (n, v) in remaining_old.into_iter().flatten() {
            out.append(n, v);
        }
        *response.headers_mut() = out;
    }

    fn resolve_and_verify_request_ips(
        &self,
        request: &mut Request<Option<Incoming>>,
        peer: Option<&Peer>,
    ) -> Option<ClientIpInfo> {
        let mut ips = peer.map(|p| {
            let direct_ip = p.address.ip().to_canonical();
            resolve_client_ip_info(
                direct_ip,
                self.trusted_proxies.as_deref(),
                request.headers(),
                &self.client_ip_headers,
            )
        });
        if let Some(mesh) = &self.mesh_router {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if let Some(mesh_ip) = mesh.verify_client_ip(request.headers(), now_unix) {
                if let Some(info) = &mut ips {
                    info.client_ip = mesh_ip;
                    info.trusted = true;
                    info.from_dedicated_header = true;
                } else {
                    ips = Some(ClientIpInfo {
                        direct_ip: mesh_ip,
                        client_ip: mesh_ip,
                        trusted: true,
                        from_dedicated_header: true,
                    });
                }
            }
            request
                .headers_mut()
                .remove(crate::mesh::MESH_CLIENT_IP_HEADER);
            request
                .headers_mut()
                .remove(crate::mesh::MESH_CLIENT_SIG_HEADER);
        }
        ips
    }

    async fn handle(
        &self,
        mut request: Request<Option<Incoming>>,
        peer: Option<&Peer>,
        secure: bool,
        connections: &crate::runtime::Connections,
    ) -> Result<Response<Body>, Infallible> {
        let log_mode = self.config.access_log;
        let skip_log_meta = if log_mode == AccessLogMode::Off && !self.has_any_access_log_override {
            true
        } else if let Some(host) = request_host(&request)
            && let Some(site) = self.site(&host, secure)
        {
            !site
                .config
                .access_log
                .unwrap_or(log_mode != AccessLogMode::Off)
                && !routes_have_access_log_override(&site.routes)
                && !site
                    .error_routes
                    .iter()
                    .any(|(_, routes)| routes_have_access_log_override(routes))
        } else {
            false
        };
        let req_started = Instant::now();
        let req_header_bytes = estimate_http_request_header_bytes(&request);
        let ips = self.resolve_and_verify_request_ips(&mut request, peer);
        let log_meta = if skip_log_meta {
            None
        } else {
            let start = req_started;
            let method = request.method().as_str().to_owned();
            let host = request_host_parts(&request)
                .map(Cow::into_owned)
                .unwrap_or_default();
            let path = request.uri().path().to_owned();
            let proto = match request.version() {
                http::Version::HTTP_2 => "HTTP/2.0",
                http::Version::HTTP_10 => "HTTP/1.0",
                _ => "HTTP/1.1",
            };
            let client_ip = ips
                .map(|info| info.client_ip.to_string())
                .unwrap_or_else(|| "-".to_owned());
            Some(Box::new((start, method, host, path, proto, client_ip)))
        };
        let probe_enabled = crate::probe_detector::ProbeDetector::global().is_enabled();
        let probe_meta = if probe_enabled && let Some(info) = ips {
            let host = log_meta.as_ref().map(|m| m.2.clone()).unwrap_or_else(|| {
                request_host_parts(&request)
                    .map(Cow::into_owned)
                    .unwrap_or_default()
            });
            let path = log_meta
                .as_ref()
                .map(|m| m.3.clone())
                .unwrap_or_else(|| request.uri().path().to_owned());
            Some(Box::new((host, path, info.client_ip)))
        } else {
            None
        };
        let is_h2_req = request.version() == http::Version::HTTP_2;
        let is_head_req = *request.method() == Method::HEAD;
        let drr_client_ip = self
            .drr_scheduler
            .is_some()
            .then(|| ips.map(|info| info.client_ip))
            .flatten();
        let (mut response, should_log, site_metrics, site_active) = self
            .handle_inner_with_metrics(
                request,
                peer,
                secure,
                connections,
                Some(ips),
                req_header_bytes,
            )
            .await;
        if !response.headers().contains_key(header::SERVER)
            && response
                .extensions()
                .get::<ServerHeaderSuppressed>()
                .is_none()
        {
            crate::nginx_parity::apply_server_header(
                response.headers_mut(),
                self.config.effective_server_header(),
            );
        }
        if let Some(pmeta) = probe_meta
            && response
                .extensions()
                .get::<SyntheticDecoyResponse>()
                .is_none()
        {
            let (host, req_path, eff_ip) = *pmeta;
            let local_sock = connections
                .addresses
                .map(|a| a.destination)
                .unwrap_or_else(|| {
                    if secure {
                        self.config.https_addr
                    } else {
                        self.config.http_addr
                    }
                });
            let sni_val = (!host.is_empty()).then_some(host.as_str());
            let is_malformed = response
                .extensions()
                .get::<MalformedHttpRequest>()
                .is_some();
            crate::probe_detector::ProbeDetector::global().record_http_probe(
                eff_ip,
                local_sock,
                sni_val,
                &req_path,
                response.status().as_u16(),
                is_malformed,
            );
        }
        if let Some(drr) = &self.drr_scheduler
            && !matches!(response.body(), Body::Empty)
        {
            let user_key = response
                .headers()
                .get(crate::xhttp_session::HEADER_SESSION)
                .and_then(|v| v.to_str().ok())
                .map(|s| crate::drr::UserKey::Session(s.to_owned()))
                .unwrap_or_else(|| {
                    let ip = drr_client_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                    crate::drr::UserKey::ClientIp(ip)
                });
            let orig_body = std::mem::replace(response.body_mut(), Body::Empty);
            *response.body_mut() = Body::Boxed(drr.pace_body(user_key, orig_body).boxed());
        }
        if is_h2_req && self.config.effective_h2_profile() == crate::config::H2Profile::Nginx {
            if matches!(
                response.status().as_u16(),
                400 | 404 | 413 | 414 | 502 | 503
            ) && matches!(response.body(), Body::Empty)
                && !response.headers().contains_key(header::CONTENT_TYPE)
            {
                let label = self.config.effective_server_header().unwrap_or("");
                let (_, _, html) =
                    crate::nginx_parity::nginx_error_page(response.status().as_u16(), label);
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
                if is_head_req {
                    if let Ok(cl) = HeaderValue::from_str(&html.len().to_string()) {
                        response.headers_mut().insert(header::CONTENT_LENGTH, cl);
                    }
                } else {
                    *response.body_mut() = Body::from_bytes(Bytes::from(html));
                }
            }
            Self::reorder_nginx_h2_response_headers(&mut response);
        }
        let status = response.status().as_u16();
        crate::metrics::global().record_http_status(status);
        let resp_header_bytes = estimate_http_response_header_bytes(&response, is_h2_req);
        match response.body() {
            Body::Empty => {
                site_metrics.record_bytes_out(resp_header_bytes);
                site_metrics.record_request_complete(status, req_started.elapsed());
                drop(site_active);
            }
            Body::Full(opt) => {
                let body_len = opt.as_ref().map_or(0, |b| b.len() as u64);
                site_metrics.record_bytes_out(resp_header_bytes.saturating_add(body_len));
                site_metrics.record_request_complete(status, req_started.elapsed());
                drop(site_active);
            }
            Body::Upload(_) | Body::Upstream(_) | Body::Boxed(_) | Body::Metered(_) => {
                site_metrics.record_bytes_out(resp_header_bytes);
                let orig_body = std::mem::replace(response.body_mut(), Body::Empty);
                *response.body_mut() = Body::Metered(Box::new(MeteredResponseBody::new(
                    orig_body,
                    site_metrics,
                    site_active,
                    status,
                    req_started,
                )));
            }
        }
        if should_log && let Some(meta) = log_meta {
            let (start, method, host, path, proto, client_ip) = *meta;
            let effective_mode = if log_mode == AccessLogMode::Off {
                AccessLogMode::Stdout
            } else {
                log_mode
            };
            let ts_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            let line = format_access_log_line(
                ts_secs,
                &client_ip,
                &method,
                &host,
                &path,
                status,
                duration_ms,
                proto,
            );
            emit_access_log(effective_mode, line);
        }
        Ok(response)
    }

    #[allow(dead_code)]
    async fn handle_inner(
        &self,
        request: Request<Option<Incoming>>,
        peer: Option<&Peer>,
        secure: bool,
        connections: &crate::runtime::Connections,
        precomputed_ips: Option<Option<ClientIpInfo>>,
    ) -> (Response<Body>, bool) {
        let req_header_bytes = estimate_http_request_header_bytes(&request);
        let (resp, should_log, _site_metrics, _site_active) = self
            .handle_inner_with_metrics(
                request,
                peer,
                secure,
                connections,
                precomputed_ips,
                req_header_bytes,
            )
            .await;
        (resp, should_log)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_inner_with_metrics(
        &self,
        mut request: Request<Option<Incoming>>,
        peer: Option<&Peer>,
        secure: bool,
        connections: &crate::runtime::Connections,
        precomputed_ips: Option<Option<ClientIpInfo>>,
        req_header_bytes: u64,
    ) -> (
        Response<Body>,
        bool,
        Arc<crate::metrics::SiteMetrics>,
        crate::metrics::OwnedSiteActiveGuard,
    ) {
        let default_log = self.config.access_log != AccessLogMode::Off;
        let ips = match precomputed_ips {
            Some(resolved) => resolved,
            None => self.resolve_and_verify_request_ips(&mut request, peer),
        };
        if let Some(limit) = self.config.effective_max_request_line_size() {
            let uri_len = request
                .uri()
                .path_and_query()
                .map_or_else(|| request.uri().to_string().len(), |pq| pq.as_str().len());
            let req_line_len = if request.version() == http::Version::HTTP_2 {
                uri_len
            } else {
                request.method().as_str().len() + 1 + request.uri().to_string().len() + 1 + 8 + 2
            };
            if uri_len > limit || req_line_len > limit {
                let sm = crate::metrics::global().unmatched_site_arc();
                let active = sm.track_active_owned();
                sm.record_bytes_in(req_header_bytes);
                let close = request.version() != http::Version::HTTP_2;
                if self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx {
                    let label = self.config.effective_server_header().unwrap_or("");
                    return (
                        crate::nginx_parity::nginx_error_http_response(414, label, close),
                        default_log,
                        sm,
                        active,
                    );
                }
                let mut resp = text_response(StatusCode::URI_TOO_LONG, "request URI too large\n");
                if close {
                    resp.headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                }
                return (resp, default_log, sm, active);
            }
        }
        // Validate Host / authority BEFORE mesh forwarding or client report handling
        // so malformed HTTP/1.1 Host headers cannot smuggle HTTP/2 `:path` values or
        // bypass host validation.
        let host = match validate_request_host(&request) {
            Ok(host) => host.into_owned(),
            Err(message) => {
                if let Some(site) = self.fallback_site(secure)
                    && !site.error_routes.is_empty()
                {
                    let sm = Arc::clone(&site.metrics);
                    let active = sm.track_active_owned();
                    sm.record_bytes_in(req_header_bytes);
                    let error = RouteError::new(StatusCode::BAD_REQUEST, message);
                    let (mut resp, should_log) = Box::pin(self.dispatch_error_routes(
                        &mut request,
                        site,
                        peer,
                        ips,
                        secure,
                        connections,
                        error,
                        site.config.access_log.unwrap_or(default_log),
                    ))
                    .await;
                    resp.extensions_mut().insert(MalformedHttpRequest);
                    return (resp, should_log, sm, active);
                }
                let sm = crate::metrics::global().unmatched_site_arc();
                let active = sm.track_active_owned();
                sm.record_bytes_in(req_header_bytes);
                let close = request.version() != http::Version::HTTP_2;
                let mut resp = if self.config.effective_http1_profile()
                    == crate::config::Http1Profile::Nginx
                {
                    let label = self.config.effective_server_header().unwrap_or("");
                    crate::nginx_parity::nginx_error_http_response(400, label, close)
                } else {
                    text_response(StatusCode::BAD_REQUEST, message)
                };
                resp.extensions_mut().insert(MalformedHttpRequest);
                return (resp, default_log, sm, active);
            }
        };
        if let Some(mesh) = &self.mesh_router {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if let crate::mesh::MeshRouteDecision::Forward { target_node_id } =
                mesh.resolve_route(request.headers(), now_unix)
            {
                let sm = self.site(&host, secure).map_or_else(
                    || crate::metrics::global().unmatched_site_arc(),
                    |s| Arc::clone(&s.metrics),
                );
                let active = sm.track_active_owned();
                sm.record_bytes_in(req_header_bytes);
                let (resp, should_log) = Box::pin(self.handle_mesh_forward(
                    mesh,
                    &target_node_id,
                    request,
                    peer,
                    ips,
                    connections,
                    default_log,
                    Arc::clone(&sm),
                ))
                .await;
                return (resp, should_log, sm, active);
            }
        }
        let pre_matched_site = self.site(&host, secure);
        let site_metrics = pre_matched_site.map_or_else(
            || crate::metrics::global().unmatched_site_arc(),
            |s| Arc::clone(&s.metrics),
        );
        let site_active = site_metrics.track_active_owned();
        site_metrics.record_bytes_in(req_header_bytes);
        let mut initial_buffered_body: Option<BufferedRequestBody> = None;
        if crate::client_reports::is_enabled()
            && *request.method() == Method::POST
            && crate::client_reports::global().matches_path(request.uri().path())
            && request
                .headers()
                .contains_key(crate::client_reports::HEADER_REPORT_TS)
            && request
                .headers()
                .contains_key(crate::client_reports::HEADER_REPORT_SIG)
        {
            match Box::pin(self.try_handle_client_report(
                &mut request,
                peer,
                Some(ips),
                &site_metrics,
            ))
            .await
            {
                ClientReportOutcome::Handled(resp) => {
                    return (resp, false, site_metrics, site_active);
                }
                ClientReportOutcome::Fallthrough(buffered) => {
                    initial_buffered_body = buffered;
                }
            }
        }
        if !secure
            && request.method() == Method::GET
            && let Some(token) = request
                .uri()
                .path()
                .strip_prefix(crate::acme::HTTP01_PREFIX)
            && let Some(value) = self.http_challenges.get(&host, token)
        {
            return (
                text_response(StatusCode::OK, &value),
                default_log,
                site_metrics,
                site_active,
            );
        }
        let Some(site) = pre_matched_site else {
            if self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx {
                let label = self.config.effective_server_header().unwrap_or("");
                return (
                    crate::nginx_parity::nginx_error_http_response(404, label, false),
                    default_log,
                    site_metrics,
                    site_active,
                );
            }
            return (
                text_response(
                    StatusCode::NOT_FOUND,
                    "no site is configured for this host\n",
                ),
                default_log,
                site_metrics,
                site_active,
            );
        };
        let site_log = site.config.access_log.unwrap_or(default_log);
        if !secure && site.config.tls && self.config.redirect_http {
            if host.is_empty() {
                let close = request.version() != http::Version::HTTP_2;
                let mut resp = if self.config.effective_http1_profile()
                    == crate::config::Http1Profile::Nginx
                {
                    let label = self.config.effective_server_header().unwrap_or("");
                    crate::nginx_parity::nginx_error_http_response(400, label, close)
                } else {
                    text_response(StatusCode::BAD_REQUEST, "missing Host\n")
                };
                resp.extensions_mut().insert(MalformedHttpRequest);
                return (resp, site_log, site_metrics, site_active);
            }
            let target_port = site.config.listen.unwrap_or(self.config.https_addr).port();
            let mut target = if target_port == 443 {
                format!("https://{host}")
            } else {
                format!("https://{host}:{target_port}")
            };
            match request.uri().path_and_query().map(|pq| pq.as_str()) {
                Some("*") | None => target.push('/'),
                Some(path) if path.starts_with('/') => target.push_str(path),
                Some(path) => {
                    target.push('/');
                    target.push_str(path);
                }
            }
            let mut response = text_response(StatusCode::PERMANENT_REDIRECT, "");
            if let Ok(location) = HeaderValue::from_str(&target) {
                response.headers_mut().insert(LOCATION, location);
            }
            return (response, site_log, site_metrics, site_active);
        }
        drop(host);
        if crate::probe_detector::ProbeDetector::global().is_enabled()
            && let Some(info) = ips
            && crate::probe_detector::ProbeDetector::global()
                .is_masked(info.client_ip, request.uri().path())
        {
            let decoy_cfg = if site.config.s3_decoy.enabled {
                site.config.s3_decoy.clone()
            } else {
                crate::s3_decoy::S3DecoyConfig {
                    enabled: true,
                    ..Default::default()
                }
            };
            let mut resp = s3_decoy_http_response(&request, &decoy_cfg);
            resp.extensions_mut().insert(SyntheticDecoyResponse);
            return (resp, site_log, site_metrics, site_active);
        }
        if !site.routes.is_empty() || !site.error_routes.is_empty() {
            let (resp, should_log) = Box::pin(self.route_request(
                request,
                initial_buffered_body,
                site,
                peer,
                ips,
                secure,
                connections,
                site_log,
            ))
            .await;
            return (resp, should_log, site_metrics, site_active);
        }
        if let Some(rule) = site.respond(request.uri().path()) {
            let mut request_id = None;
            return (
                rule.response(&request, None, None, ips, &mut request_id),
                site_log,
                site_metrics,
                site_active,
            );
        }
        let response = if let Some(proxy) = &site.proxy {
            let mut buffered = initial_buffered_body;
            if let Some(mgr) = self.effective_xhttp_manager(site)
                && crate::xhttp_session::path_matches_prefix(
                    mgr.config().normalized_prefix(),
                    request.uri().path(),
                )
            {
                match Box::pin(self.try_handle_xhttp_proxy(
                    site,
                    mgr,
                    proxy,
                    &mut request,
                    buffered.take(),
                    peer,
                    ips,
                    secure,
                    connections,
                ))
                .await
                {
                    XhttpDispatch::Handled(resp) => {
                        return (resp, site_log, site_metrics, site_active);
                    }
                    XhttpDispatch::PassThrough(rem) => buffered = rem,
                }
            }
            Box::pin(self.proxy_response(
                request,
                buffered,
                site,
                proxy,
                peer,
                ips,
                secure,
                connections,
            ))
            .await
        } else if let Some(files) = &site.static_files {
            let mut resp = Box::pin(Self::static_response(request, files)).await;
            if !site.proxy_response_headers_ordered.is_empty() {
                resp.extensions_mut().insert(OrderedCustomHeaders(
                    site.proxy_response_headers_ordered.clone(),
                ));
            }
            resp
        } else if site.config.s3_decoy.enabled {
            s3_decoy_http_response(&request, &site.config.s3_decoy)
        } else {
            route_empty_response()
        };
        (response, site_log, site_metrics, site_active)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_error_routes(
        &self,
        request: &mut Request<Option<Incoming>>,
        site: &Site,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
        error: RouteError,
        access_log: bool,
    ) -> (Response<Body>, bool) {
        let mut context = RouteRequest {
            request,
            buffered_body: None,
            site,
            peer,
            ips,
            secure,
            connections,
            captures: RouteCaptures::default(),
            immediate_headers: HeaderMap::new(),
            immediate_replacements: HashSet::new(),
            ordered_immediate_headers: Vec::new(),
            immediate_suppress_server: false,
            stripped_prefix: String::new(),
            request_id: None,
            access_log,
        };
        for (condition, routes) in &site.error_routes {
            if condition.matches(error.status.as_u16()) {
                let mut response = self
                    .run_routes(routes, &mut context, Some(&error))
                    .await
                    .unwrap_or_else(|_| error.response());
                for (name, value) in &error.headers {
                    response
                        .headers_mut()
                        .entry(name.clone())
                        .or_insert_with(|| value.clone());
                }
                return (response, context.access_log);
            }
        }
        (error.response(), context.access_log)
    }

    #[allow(clippy::too_many_arguments)]
    async fn route_request(
        &self,
        mut request: Request<Option<Incoming>>,
        initial_buffered_body: Option<BufferedRequestBody>,
        site: &Site,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
        access_log: bool,
    ) -> (Response<Body>, bool) {
        let mut context = RouteRequest {
            request: &mut request,
            buffered_body: initial_buffered_body,
            site,
            peer,
            ips,
            secure,
            connections,
            captures: RouteCaptures::default(),
            immediate_headers: HeaderMap::new(),
            immediate_replacements: HashSet::new(),
            ordered_immediate_headers: Vec::new(),
            immediate_suppress_server: false,
            stripped_prefix: String::new(),
            request_id: None,
            access_log,
        };
        let original_uri = (!site.error_routes.is_empty()).then(|| context.request.uri().clone());
        let result = self.run_routes(&site.routes, &mut context, None).await;
        match result {
            Ok(response) => (response, context.access_log),
            Err(error) => {
                if let Some(uri) = original_uri {
                    *context.request.uri_mut() = uri;
                }
                if context.buffered_body.take().is_some() {
                    let _ = context.request.body_mut().take();
                    context.request.headers_mut().remove(header::CONTENT_LENGTH);
                    context
                        .request
                        .headers_mut()
                        .remove(header::TRANSFER_ENCODING);
                } else if context.request.body().is_none() {
                    context.request.headers_mut().remove(header::CONTENT_LENGTH);
                    context
                        .request
                        .headers_mut()
                        .remove(header::TRANSFER_ENCODING);
                }
                context.immediate_headers.clear();
                context.immediate_replacements.clear();
                context.ordered_immediate_headers.clear();
                context.immediate_suppress_server = false;
                context.stripped_prefix.clear();
                context.captures = RouteCaptures::default();
                for (condition, routes) in &site.error_routes {
                    if condition.matches(error.status.as_u16()) {
                        let mut response = self
                            .run_routes(routes, &mut context, Some(&error))
                            .await
                            .unwrap_or_else(|_| error.response());
                        for (name, value) in &error.headers {
                            response
                                .headers_mut()
                                .entry(name.clone())
                                .or_insert_with(|| value.clone());
                        }
                        return (response, context.access_log);
                    }
                }
                (error.response(), context.access_log)
            }
        }
    }

    async fn run_routes(
        &self,
        routes: &[Route],
        context: &mut RouteRequest<'_>,
        error: Option<&RouteError>,
    ) -> Result<Response<Body>, RouteError> {
        let request = &mut *context.request;
        let mut response_headers = Vec::new();
        let mut stack = Vec::with_capacity(4);
        stack.push(RouteCursor::new(routes, false));
        let mut cached_path: Option<String> = None;
        let mut staged_captures: Vec<(String, CaptureGroup)> = Vec::new();
        let mut response = loop {
            let Some(scope) = stack.last_mut() else {
                break error.map_or_else(
                    || {
                        if context.site.config.s3_decoy.enabled {
                            s3_decoy_http_response(request, &context.site.config.s3_decoy)
                        } else {
                            route_empty_response()
                        }
                    },
                    |error| error.empty_response(),
                );
            };
            let Some((route, remaining)) = scope.remaining.split_first() else {
                stack.pop();
                continue;
            };
            scope.remaining = remaining;
            if scope.handled && matches!(route.action, Action::Handle { .. }) {
                continue;
            }
            let rewrite = matches!(route.action, Action::Rewrite(_));
            if scope.ordered || !rewrite || scope.rewrite_matcher != Some(&route.matcher) {
                scope.rewrite_chain_matched = false;
            }
            scope.rewrite_matcher = (!scope.ordered && rewrite).then_some(&route.matcher);
            if !scope.ordered && rewrite && scope.rewritten && !scope.rewrite_chain_matched {
                continue;
            }
            let needs_path = !route.matcher.paths.is_empty() || route.matcher.path_regexp.is_some();
            if needs_path && cached_path.is_none() {
                cached_path = Some(normalize_match_path(request.uri().path()).into_owned());
            }
            if !scope.rewrite_chain_matched {
                staged_captures.clear();
                if !route.matcher.matches(
                    request,
                    cached_path.as_deref(),
                    context.ips,
                    &mut staged_captures,
                ) {
                    continue;
                }
                if let Some(expression) = &route.matcher.expression {
                    match expression.matches(|name| {
                        expression_value(
                            name,
                            request,
                            context.ips,
                            context.secure,
                            error,
                            &context.captures,
                            &staged_captures,
                        )
                    }) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(error) => {
                            tracing::debug!(%error, "CEL matcher failed");
                            return Err(RouteError::new(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "CEL matcher failed\n",
                            ));
                        }
                    }
                }
                if !staged_captures.is_empty() {
                    context
                        .captures
                        .commit(std::mem::take(&mut staged_captures));
                }
            }
            match &route.action {
                Action::Route(routes) => stack.push(RouteCursor::new(routes, true)),
                Action::Handle {
                    routes,
                    strip_prefix,
                } => {
                    scope.handled = true;
                    if let Some(prefix) = strip_prefix {
                        if strip_route_prefix(request.uri_mut(), prefix).is_err() {
                            return Err(RouteError::new(
                                StatusCode::BAD_REQUEST,
                                "invalid path after handle_path\n",
                            ));
                        }
                        let trimmed_prefix = prefix.trim_end_matches('/');
                        if !trimmed_prefix.is_empty() {
                            context.stripped_prefix.push_str(trimmed_prefix);
                        }
                        cached_path = None;
                    }
                    stack.push(RouteCursor::new(routes, false));
                }
                Action::Error(status, message) => {
                    let host = request_host(request);
                    return Err(RouteError::new(
                        *status,
                        expand_values_full_ctx(
                            message,
                            request.uri(),
                            host.as_deref(),
                            Some(request.method().as_str()),
                            Some(request.headers()),
                            Some(context.secure),
                            error,
                            Some(&context.captures),
                            context.ips,
                            &mut context.request_id,
                            false,
                            false,
                        ),
                    ));
                }
                Action::Header(headers) => {
                    if headers.defer {
                        response_headers.push(headers);
                    } else {
                        let host = request_host(request);
                        let method = Some(request.method().as_str());
                        headers.apply_with_ordered(
                            &mut context.immediate_headers,
                            Some(&mut context.immediate_replacements),
                            Some(&mut context.ordered_immediate_headers),
                            Some(&mut context.immediate_suppress_server),
                            |template| {
                                expand_values_full_ctx(
                                    template,
                                    request.uri(),
                                    host.as_deref(),
                                    method,
                                    Some(request.headers()),
                                    Some(context.secure),
                                    error,
                                    Some(&context.captures),
                                    context.ips,
                                    &mut context.request_id,
                                    false,
                                    false,
                                )
                                .into_owned()
                            },
                        );
                    }
                }
                Action::Rewrite(to) => {
                    scope.rewritten = true;
                    if !scope.ordered {
                        scope.rewrite_chain_matched = true;
                    }
                    let host = request_host(request);
                    let to = expand_values_full_ctx(
                        to,
                        request.uri(),
                        host.as_deref(),
                        Some(request.method().as_str()),
                        Some(request.headers()),
                        Some(context.secure),
                        error,
                        Some(&context.captures),
                        context.ips,
                        &mut context.request_id,
                        false,
                        true,
                    )
                    .into_owned();
                    if replace_uri(request.uri_mut(), &to).is_err() {
                        return Err(RouteError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid rewrite target\n",
                        ));
                    }
                    cached_path = None;
                }
                Action::TryFiles {
                    root,
                    paths,
                    status,
                    policy,
                } => {
                    let host = request_host(request);
                    let method = Some(request.method().as_str());
                    let req_headers = Some(request.headers());
                    let req_secure = Some(context.secure);
                    let candidates: Vec<_> = paths
                        .iter()
                        .map(|path| {
                            let (file, query) = path
                                .split_once('?')
                                .map_or((path.as_str(), None), |(file, query)| (file, Some(query)));
                            (
                                expand_values_full_ctx(
                                    file,
                                    request.uri(),
                                    host.as_deref(),
                                    method,
                                    req_headers,
                                    req_secure,
                                    error,
                                    Some(&context.captures),
                                    context.ips,
                                    &mut context.request_id,
                                    true,
                                    true,
                                )
                                .into_owned(),
                                query.map(|query| {
                                    expand_values_full_ctx(
                                        query,
                                        request.uri(),
                                        host.as_deref(),
                                        method,
                                        req_headers,
                                        req_secure,
                                        error,
                                        Some(&context.captures),
                                        context.ips,
                                        &mut context.request_id,
                                        false,
                                        true,
                                    )
                                    .into_owned()
                                }),
                            )
                        })
                        .collect();
                    let root = root.clone();
                    let policy = *policy;
                    let found = tokio::task::spawn_blocking(move || {
                        select_try_file(&root, candidates, policy)
                    })
                    .await;
                    match found {
                        Ok(Some(to)) => {
                            let to = format!("/{}", to.trim_start_matches('/'));
                            if replace_uri(request.uri_mut(), &to).is_err() {
                                return Err(RouteError::new(
                                    StatusCode::BAD_REQUEST,
                                    "invalid try_files target\n",
                                ));
                            }
                            cached_path = None;
                        }
                        Ok(None) => {
                            if let Some(status) = status {
                                return Err(RouteError::new(
                                    StatusCode::from_u16(*status).expect("validated HTTP status"),
                                    "not found\n",
                                ));
                            }
                        }
                        Err(error) => {
                            warn!(%error, "try_files task failed");
                            return Err(RouteError::new(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "could not check files\n",
                            ));
                        }
                    }
                }
                Action::Respond(rule) => {
                    break rule.response(
                        request,
                        error,
                        Some(&context.captures),
                        context.ips,
                        &mut context.request_id,
                    );
                }
                Action::S3Decoy(cfg) => {
                    if cfg.enabled {
                        break s3_decoy_http_response(request, cfg);
                    }
                }
                Action::Proxy(proxy) => {
                    let mut buffered = context.buffered_body.take();
                    if let Some(mgr) = self.effective_xhttp_manager(context.site)
                        && crate::xhttp_session::path_matches_prefix(
                            mgr.config().normalized_prefix(),
                            request.uri().path(),
                        )
                    {
                        match Box::pin(self.try_handle_xhttp_proxy(
                            context.site,
                            mgr,
                            proxy,
                            request,
                            buffered.take(),
                            context.peer,
                            context.ips,
                            context.secure,
                            context.connections,
                        ))
                        .await
                        {
                            XhttpDispatch::Handled(resp) => break resp,
                            XhttpDispatch::PassThrough(rem) => buffered = rem,
                        }
                    }
                    break self
                        .proxy_attempt(
                            request,
                            buffered,
                            context.site,
                            proxy,
                            context.peer,
                            context.ips,
                            context.secure,
                            context.connections,
                        )
                        .await?;
                }
                Action::Files(files) => {
                    let stripped = (!context.stripped_prefix.is_empty())
                        .then_some(context.stripped_prefix.as_str());
                    let mut resp = Self::try_static_response(request, files, stripped).await?;
                    if !context.site.proxy_response_headers_ordered.is_empty() {
                        resp.extensions_mut().insert(OrderedCustomHeaders(
                            context.site.proxy_response_headers_ordered.clone(),
                        ));
                    }
                    break resp;
                }
                Action::RateLimit(compiled) => {
                    for zone in &compiled.zones {
                        if let Some(matcher) = &zone.matcher {
                            let needs_path =
                                !matcher.paths.is_empty() || matcher.path_regexp.is_some();
                            if needs_path && cached_path.is_none() {
                                cached_path =
                                    Some(normalize_match_path(request.uri().path()).into_owned());
                            }
                            staged_captures.clear();
                            if !matcher.matches(
                                request,
                                cached_path.as_deref(),
                                context.ips,
                                &mut staged_captures,
                            ) {
                                continue;
                            }
                            if let Some(expression) = &matcher.expression {
                                match expression.matches(|name| {
                                    expression_value(
                                        name,
                                        request,
                                        context.ips,
                                        context.secure,
                                        error,
                                        &context.captures,
                                        &staged_captures,
                                    )
                                }) {
                                    Ok(true) => {}
                                    Ok(false) => continue,
                                    Err(err) => {
                                        tracing::debug!(%err, "rate_limit zone CEL matcher failed");
                                        return Err(RouteError::new(
                                            StatusCode::INTERNAL_SERVER_ERROR,
                                            "CEL matcher failed\n",
                                        ));
                                    }
                                }
                            }
                        }
                        let decision = match &zone.key {
                            crate::rate_limit::RateLimitKey::ClientIp => {
                                let Some(ip) = context.ips.map(|info| info.client_ip) else {
                                    continue;
                                };
                                zone.limiter.check_ip(ip).map_err(|retry| {
                                    let log_val = compiled.log_key.then(|| {
                                        crate::rate_limit::mask_ip(
                                            ip,
                                            zone.ipv4_prefix,
                                            zone.ipv6_prefix,
                                        )
                                        .to_string()
                                    });
                                    (retry, log_val)
                                })
                            }
                            crate::rate_limit::RateLimitKey::RemoteIp => {
                                let Some(ip) = context.ips.map(|info| info.direct_ip) else {
                                    continue;
                                };
                                zone.limiter.check_ip(ip).map_err(|retry| {
                                    let log_val = compiled.log_key.then(|| {
                                        crate::rate_limit::mask_ip(
                                            ip,
                                            zone.ipv4_prefix,
                                            zone.ipv6_prefix,
                                        )
                                        .to_string()
                                    });
                                    (retry, log_val)
                                })
                            }
                            crate::rate_limit::RateLimitKey::Static => {
                                zone.limiter.check_static().map_err(|retry| {
                                    let log_val = compiled.log_key.then(|| "static".to_owned());
                                    (retry, log_val)
                                })
                            }
                            crate::rate_limit::RateLimitKey::Template(template) => {
                                let ctx = ProxyPlaceholderCtx {
                                    method: request.method(),
                                    uri: request.uri(),
                                    headers: Some(request.headers()),
                                    ips: context.ips,
                                    secure: context.secure,
                                    upstream_hostport: "",
                                };
                                let expanded = expand_proxy_header_template(template, &ctx);
                                zone.limiter.check_str(&expanded).map_err(|retry| {
                                    let log_val = compiled.log_key.then(|| expanded.into_owned());
                                    (retry, log_val)
                                })
                            }
                        };
                        if let Err((retry_after, logged_key)) = decision {
                            crate::metrics::global()
                                .total_rate_limited
                                .fetch_add(1, Ordering::Relaxed);
                            context.site.metrics.record_rate_limited();
                            let adjusted = crate::rate_limit::apply_retry_after_jitter(
                                retry_after,
                                compiled.jitter,
                            );
                            let secs = (adjusted.as_secs()
                                + u64::from(adjusted.subsec_nanos() > 0))
                            .max(1);
                            if let Some(key_str) = logged_key {
                                warn!(
                                    zone = %zone.name,
                                    key = %key_str,
                                    retry_after_secs = secs,
                                    "rate limit exceeded"
                                );
                            }
                            let mut err = RouteError::new(
                                StatusCode::TOO_MANY_REQUESTS,
                                "too many requests\n",
                            );
                            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                                err = err.with_header(header::RETRY_AFTER, value);
                            }
                            return Err(err);
                        }
                    }
                }
                Action::Waf(engine) => {
                    if !engine.is_enabled() {
                        continue;
                    }
                    let client_ip = context.ips.map(|info| info.client_ip);
                    let mut decision = engine.inspect_request(
                        request.method().as_str(),
                        request.uri().path(),
                        request.uri().query(),
                        request.headers(),
                        client_ip,
                    );
                    if (!decision.blocked || engine.has_phase2_pass_rules())
                        && !decision.passed
                        && engine.inspect_body_enabled()
                        && engine.should_inspect_body(
                            request.method(),
                            request.headers(),
                            request.uri().path(),
                            client_ip,
                        )
                    {
                        let max_bytes = engine.max_body_bytes();
                        let limit_action = engine.body_limit_action();
                        let declared_len = request
                            .headers()
                            .get(header::TRANSFER_ENCODING)
                            .is_none()
                            .then(|| {
                                request
                                    .headers()
                                    .get(header::CONTENT_LENGTH)
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(|s| s.trim().parse::<usize>().ok())
                            })
                            .flatten();
                        let fast_exceeded = context.buffered_body.is_none()
                            && limit_action != crate::waf::WafBodyLimitAction::ProcessPartial
                            && declared_len.is_some_and(|len| len > max_bytes);
                        if fast_exceeded {
                            handle_waf_body_limit_exceeded(
                                engine,
                                request,
                                client_ip,
                                decision.detected,
                                &context.site.metrics,
                            )?;
                            // Skip or DetectionOnly: leave Incoming stream untouched!
                        } else {
                            let stop_at_limit = limit_action
                                == crate::waf::WafBodyLimitAction::ProcessPartial
                                && declared_len.is_some_and(|len| len > max_bytes);
                            let body_result = match context.buffered_body.take() {
                                Some(BufferedRequestBody::Complete(bytes)) => {
                                    if bytes.len() > max_bytes {
                                        if limit_action
                                            == crate::waf::WafBodyLimitAction::ProcessPartial
                                        {
                                            decision = engine.inspect_body(
                                                request.uri().path(),
                                                client_ip,
                                                &bytes[..max_bytes],
                                                decision,
                                            );
                                            context.buffered_body =
                                                Some(BufferedRequestBody::Complete(bytes));
                                            WafBodyRead::Inspected
                                        } else {
                                            context.buffered_body =
                                                Some(BufferedRequestBody::Complete(bytes));
                                            WafBodyRead::AlreadyExceeded
                                        }
                                    } else {
                                        decision = engine.inspect_body(
                                            request.uri().path(),
                                            client_ip,
                                            &bytes,
                                            decision,
                                        );
                                        context.buffered_body =
                                            Some(BufferedRequestBody::Complete(bytes));
                                        WafBodyRead::Inspected
                                    }
                                }
                                Some(BufferedRequestBody::Prefix(prefix))
                                    if prefix.len() >= max_bytes =>
                                {
                                    if limit_action
                                        == crate::waf::WafBodyLimitAction::ProcessPartial
                                    {
                                        decision = engine.inspect_body(
                                            request.uri().path(),
                                            client_ip,
                                            &prefix[..max_bytes],
                                            decision,
                                        );
                                        context.buffered_body =
                                            Some(BufferedRequestBody::Prefix(prefix));
                                        WafBodyRead::Inspected
                                    } else if prefix.len() > max_bytes {
                                        context.buffered_body =
                                            Some(BufferedRequestBody::Prefix(prefix));
                                        WafBodyRead::AlreadyExceeded
                                    } else {
                                        let deadline = Instant::now()
                                            .checked_add(self.config.request_timeout());
                                        read_waf_body(
                                            request.body_mut(),
                                            Some(prefix),
                                            max_bytes,
                                            stop_at_limit,
                                            deadline,
                                            &context.site.metrics,
                                        )
                                        .await
                                    }
                                }
                                existing => {
                                    let prefix = match existing {
                                        Some(BufferedRequestBody::Prefix(p)) => Some(p),
                                        _ => None,
                                    };
                                    let deadline =
                                        Instant::now().checked_add(self.config.request_timeout());
                                    read_waf_body(
                                        request.body_mut(),
                                        prefix,
                                        max_bytes,
                                        stop_at_limit,
                                        deadline,
                                        &context.site.metrics,
                                    )
                                    .await
                                }
                            };
                            match body_result {
                                WafBodyRead::Inspected => {}
                                WafBodyRead::Complete(bytes) => {
                                    decision = engine.inspect_body(
                                        request.uri().path(),
                                        client_ip,
                                        &bytes,
                                        decision,
                                    );
                                    context.buffered_body =
                                        Some(BufferedRequestBody::Complete(bytes));
                                }
                                WafBodyRead::Exceeded(prefix) => {
                                    if limit_action
                                        == crate::waf::WafBodyLimitAction::ProcessPartial
                                    {
                                        let inspect_len = prefix.len().min(max_bytes);
                                        decision = engine.inspect_body(
                                            request.uri().path(),
                                            client_ip,
                                            &prefix[..inspect_len],
                                            decision,
                                        );
                                    }
                                    context.buffered_body =
                                        Some(BufferedRequestBody::Prefix(prefix));
                                    handle_waf_body_limit_exceeded(
                                        engine,
                                        request,
                                        client_ip,
                                        decision.detected,
                                        &context.site.metrics,
                                    )?;
                                }
                                WafBodyRead::AlreadyExceeded => {
                                    handle_waf_body_limit_exceeded(
                                        engine,
                                        request,
                                        client_ip,
                                        decision.detected,
                                        &context.site.metrics,
                                    )?;
                                }
                                WafBodyRead::Timeout => {
                                    return Err(RouteError::new(
                                        StatusCode::REQUEST_TIMEOUT,
                                        "request body read timed out\n",
                                    ));
                                }
                                WafBodyRead::Error => {
                                    return Err(RouteError::new(
                                        StatusCode::BAD_REQUEST,
                                        "invalid request body\n",
                                    ));
                                }
                            }
                            if decision.passed {
                                decision.blocked = false;
                            }
                        }
                    }
                    if decision.blocked {
                        crate::metrics::global()
                            .total_waf_blocked
                            .fetch_add(1, Ordering::Relaxed);
                        context.site.metrics.record_waf_blocked();
                        let (rule_ids, categories) = format_waf_matches(&decision.matched_rules);
                        let host = request_host(request).unwrap_or(Cow::Borrowed(""));
                        warn!(
                            action = "blocked",
                            status = decision.status,
                            score = decision.total_score,
                            rules = %rule_ids,
                            categories = %categories,
                            client_ip = ?client_ip,
                            method = %request.method(),
                            host = %host,
                            path = %request.uri().path(),
                            "WAF blocked request"
                        );
                        let status =
                            StatusCode::from_u16(decision.status).unwrap_or(StatusCode::FORBIDDEN);
                        return Err(RouteError::new(status, "blocked by WAF\n"));
                    }
                    if decision.detected {
                        crate::metrics::global()
                            .total_waf_detected
                            .fetch_add(1, Ordering::Relaxed);
                        let (rule_ids, categories) = format_waf_matches(&decision.matched_rules);
                        let host = request_host(request).unwrap_or(Cow::Borrowed(""));
                        warn!(
                            action = "detected",
                            score = decision.total_score,
                            rules = %rule_ids,
                            categories = %categories,
                            client_ip = ?client_ip,
                            method = %request.method(),
                            host = %host,
                            path = %request.uri().path(),
                            "WAF detected suspicious request"
                        );
                    }
                }
                Action::AccessLog(enabled) => {
                    context.access_log = *enabled;
                }
            }
        };
        let mut ordered_headers = response
            .extensions_mut()
            .remove::<OrderedCustomHeaders>()
            .map(|o| o.0)
            .unwrap_or_default();
        let mut suppress_server = response
            .extensions_mut()
            .remove::<ServerHeaderSuppressed>()
            .is_some();
        if context.immediate_suppress_server {
            ordered_headers.retain(|(n, _)| !n.eq_ignore_ascii_case("server"));
            suppress_server = true;
        }
        for name in context.immediate_headers.keys() {
            if context.immediate_replacements.contains(name) {
                response.headers_mut().remove(name);
            }
            for value in context.immediate_headers.get_all(name) {
                response.headers_mut().append(name, value.clone());
            }
        }
        let mut cleared_ordered_replacements: HashSet<HeaderName> = HashSet::new();
        for (raw_name, val) in std::mem::take(&mut context.ordered_immediate_headers) {
            if raw_name.eq_ignore_ascii_case("server") {
                suppress_server = false;
            }
            if let Ok(hn) = HeaderName::from_bytes(raw_name.as_bytes())
                && context.immediate_replacements.contains(&hn)
            {
                if cleared_ordered_replacements.insert(hn) {
                    ordered_set_in_place(&mut ordered_headers, &raw_name, val);
                } else {
                    ordered_headers.push((raw_name, val));
                }
            } else {
                ordered_headers.push((raw_name, val));
            }
        }
        let deferred_host = (!response_headers.is_empty())
            .then(|| request_host(request))
            .flatten();
        let deferred_method = Some(request.method().as_str());
        for headers in response_headers.into_iter().rev() {
            if headers.applies(&response) {
                headers.apply_with_ordered(
                    response.headers_mut(),
                    None,
                    Some(&mut ordered_headers),
                    Some(&mut suppress_server),
                    |template| {
                        expand_values_full_ctx(
                            template,
                            request.uri(),
                            deferred_host.as_deref(),
                            deferred_method,
                            Some(request.headers()),
                            Some(context.secure),
                            error,
                            Some(&context.captures),
                            context.ips,
                            &mut context.request_id,
                            false,
                            false,
                        )
                        .into_owned()
                    },
                );
            }
        }
        if !ordered_headers.is_empty() {
            response
                .extensions_mut()
                .insert(OrderedCustomHeaders(ordered_headers));
        }
        if suppress_server {
            response.extensions_mut().insert(ServerHeaderSuppressed);
        }

        Ok(response)
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_response(
        &self,
        mut request: Request<Option<Incoming>>,
        buffered_body: Option<BufferedRequestBody>,
        site: &Site,
        proxy: &ProxyHandler,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
    ) -> Response<Body> {
        self.proxy_attempt(
            &mut request,
            buffered_body,
            site,
            proxy,
            peer,
            ips,
            secure,
            connections,
        )
        .await
        .unwrap_or_else(|error| error.response())
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_attempt(
        &self,
        request: &mut Request<Option<Incoming>>,
        buffered_body: Option<BufferedRequestBody>,
        site: &Site,
        proxy: &ProxyHandler,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
    ) -> Result<Response<Body>, RouteError> {
        match self
            .proxy(
                request,
                buffered_body,
                site,
                proxy,
                peer,
                ips,
                secure,
                connections,
            )
            .await
        {
            Ok(response) => Ok(response),
            Err(error) if error.is::<InvalidWebSocketUpgrade>() => Err(RouteError::new(
                StatusCode::BAD_REQUEST,
                "invalid WebSocket upgrade\n",
            )),
            Err(error) if error.is::<ClientRequestBodyError>() => Err(RouteError::new(
                StatusCode::BAD_REQUEST,
                "client request body error\n",
            )),
            Err(error) if error.is::<NoHealthyUpstream>() => Err(RouteError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "no healthy upstream available\n",
            )),
            Err(error) if error.is::<UpstreamTimeout>() => Err(RouteError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream request timed out\n",
            )),
            Err(error) => {
                warn!(%error, "upstream request failed");
                Err(RouteError::new(
                    StatusCode::BAD_GATEWAY,
                    "upstream request failed\n",
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy(
        &self,
        request: &mut Request<Option<Incoming>>,
        buffered_body: Option<BufferedRequestBody>,
        site: &Site,
        proxy: &ProxyHandler,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
    ) -> std::result::Result<Response<Body>, BoxError> {
        let websocket = if header_has_token(request.headers(), CONNECTION, "upgrade")
            && header_has_token(request.headers(), UPGRADE, "websocket")
        {
            let Some(key) = websocket_key(request) else {
                return Err(InvalidWebSocketUpgrade.into());
            };
            Some((
                websocket_accept(key),
                HeaderValue::from_str(key)?,
                hyper::upgrade::on(&mut *request),
            ))
        } else {
            None
        };
        let core_secret_match = proxy.settings.core_health.enabled
            && proxy
                .settings
                .core_health
                .matches_secret_path(request.uri().path());
        if core_secret_match && !proxy.core_healthy.load(Ordering::Acquire) {
            return Ok(core_down_decoy_response(
                site,
                &proxy.settings.core_health,
                request,
            ));
        }
        let start = match proxy.settings.lb_policy {
            ProxyPolicy::RoundRobin if proxy.upstreams.len() > 1 => {
                proxy.next_upstream.fetch_add(1, Ordering::Relaxed) % proxy.upstreams.len()
            }
            _ => 0,
        };
        let has_buffered_body = buffered_body.as_ref().is_some_and(|b| !b.is_empty());
        let replayable = websocket.is_none()
            && matches!(
                *request.method(),
                Method::GET | Method::HEAD | Method::OPTIONS
            )
            && !has_buffered_body
            && request
                .body()
                .as_ref()
                .is_none_or(hyper::body::Body::is_end_stream);
        let tls_server_name = resolve_tls_server_name(
            proxy.settings.tls_server_name.as_deref(),
            request_host(request).as_deref(),
        );
        let mut parts = Request::new(()).into_parts().0;
        parts.method = request.method().clone();
        parts.uri = request.uri().clone();
        parts.version = request.version();
        parts.headers = if site.error_routes.is_empty() {
            std::mem::take(request.headers_mut())
        } else {
            request.headers().clone()
        };
        let header_timeout = proxy
            .settings
            .effective_response_header_timeout(self.config.request_timeout());
        let stream_idle_timeout = proxy.settings.effective_stream_idle_timeout();
        let track_upload = header_timeout.is_some() || stream_idle_timeout.is_some();
        let start_ms = if header_timeout.is_some() {
            monotonic_ms()
        } else {
            0
        };
        let mut stream_telemetry_guard = connections
            .monitor
            .as_ref()
            .map(|m| Box::new(m.begin_stream()));
        let mut progress: Option<Arc<UploadProgress>> = None;
        let mut body = match buffered_body {
            Some(BufferedRequestBody::Complete(bytes)) => {
                let _ = request.body_mut().take();
                (!bytes.is_empty()).then(|| Body::from_bytes(bytes))
            }
            Some(BufferedRequestBody::Prefix(prefix)) => {
                match request
                    .body_mut()
                    .take()
                    .filter(|body| !body.is_end_stream())
                {
                    Some(body) => {
                        let state = Arc::new(UploadProgress::new(start_ms, track_upload));
                        progress = Some(state.clone());
                        Some(Body::Upload(UploadBody {
                            prefix: (!prefix.is_empty()).then_some(prefix),
                            body,
                            progress: state,
                            site_metrics: Arc::clone(&site.metrics),
                        }))
                    }
                    None => (!prefix.is_empty()).then(|| Body::from_bytes(prefix)),
                }
            }
            None => request
                .body_mut()
                .take()
                .filter(|body| !body.is_end_stream())
                .map(|body| {
                    let state = Arc::new(UploadProgress::new(start_ms, track_upload));
                    progress = Some(state.clone());
                    Body::Upload(UploadBody {
                        prefix: None,
                        body,
                        progress: state,
                        site_metrics: Arc::clone(&site.metrics),
                    })
                }),
        };
        if body.is_some()
            && let Some(g) = stream_telemetry_guard.as_mut()
        {
            g.set_has_upload();
        }
        let had_transfer_encoding = parts.headers.contains_key(header::TRANSFER_ENCODING);
        let trailers = prepare_proxy_headers(
            &mut parts.headers,
            &parts.uri,
            peer,
            ips,
            self.trusted_proxies.is_some(),
            &self.client_ip_headers,
            secure,
        )?;
        let header_up_dynamic = proxy.header_up.iter().any(HeaderOperation::is_dynamic);
        let header_up_needs_req_snapshot = header_up_dynamic
            && !proxy
                .header_up
                .iter()
                .all(HeaderOperation::is_fast_proxy_up_compatible);
        let header_down_dynamic = proxy.header_down.iter().any(HeaderOperation::is_dynamic);
        let req_meta_for_down = header_down_dynamic.then(|| {
            (
                parts.method.clone(),
                parts.uri.clone(),
                parts.headers.clone(),
            )
        });
        let proxy_addresses = rewrite_proxy_addresses(ips, connections.addresses);
        let mut h2_config = self.h2_config();
        if let Some(retry_stale) = proxy.settings.h2c_retry_stale_get {
            h2_config.retry_stale_get = retry_stale;
        }
        let parts = Some(parts);
        let upstream_count = proxy.upstreams.len();
        let mut retries = if replayable {
            proxy.settings.lb_retries
        } else {
            0
        };
        let mut explicit_pre_send_retries_left = proxy.settings.lb_retries;
        let mut pre_send_failovers_left = proxy
            .settings
            .lb_retries
            .max(upstream_count.saturating_sub(1));
        let fail_duration = proxy.settings.effective_fail_duration(upstream_count);
        let (mut now_ms, any_not_in_cooldown) = if fail_duration.is_some() {
            let now_ms = monotonic_ms();
            let any = proxy.upstreams.iter().any(|u| {
                u.healthy.load(Ordering::Relaxed)
                    && (!u.h2c || websocket.is_none())
                    && !u.is_in_cooldown(now_ms)
            });
            (now_ms, any)
        } else {
            (0, false)
        };
        let ttfb_start = crate::blocking_telemetry::is_enabled().then(Instant::now);
        let mut last_error = None;
        let mut response = None;
        let mut attempted = false;
        let mut skipped_cooldown = false;
        let mut pending_failover_is_unsent = false;
        let mut last_failed_idx: Option<usize> = None;
        let mut tried_and_failed = vec![false; upstream_count];
        #[derive(Clone, Copy)]
        enum ProxyLbPass {
            SkipCooldown,
            UntriedCooldown,
            ExplicitRetry,
        }
        let mut pass_idx = if any_not_in_cooldown { 0usize } else { 1usize };
        'passes: loop {
            let pass = match pass_idx {
                0 => ProxyLbPass::SkipCooldown,
                1 => ProxyLbPass::UntriedCooldown,
                _ => ProxyLbPass::ExplicitRetry,
            };
            pass_idx += 1;
            match pass {
                ProxyLbPass::SkipCooldown => {}
                ProxyLbPass::UntriedCooldown => {
                    if attempted && !skipped_cooldown {
                        continue;
                    }
                }
                ProxyLbPass::ExplicitRetry => {
                    if !attempted {
                        break;
                    }
                    let can_reprobe = if pending_failover_is_unsent {
                        pre_send_failovers_left > 0 && explicit_pre_send_retries_left > 0
                    } else {
                        retries > 0
                    };
                    if !can_reprobe {
                        break;
                    }
                }
            }
            let pass_start = match last_failed_idx {
                Some(idx) if !matches!(pass, ProxyLbPass::SkipCooldown) && upstream_count > 1 => {
                    (idx + 1) % upstream_count
                }
                _ => start,
            };
            let mut attempted_in_pass = false;
            for offset in 0..upstream_count {
                let idx = (pass_start + offset) % upstream_count;
                let upstream = &proxy.upstreams[idx];
                if !upstream.healthy.load(Ordering::Relaxed)
                    || (upstream.h2c && websocket.is_some())
                {
                    continue;
                }
                match pass {
                    ProxyLbPass::SkipCooldown if upstream.is_in_cooldown(now_ms) => {
                        skipped_cooldown = true;
                        continue;
                    }
                    ProxyLbPass::UntriedCooldown if tried_and_failed[idx] => {
                        continue;
                    }
                    _ => {}
                }
                if attempted {
                    if pending_failover_is_unsent {
                        if pre_send_failovers_left == 0 {
                            break 'passes;
                        }
                        pre_send_failovers_left -= 1;
                        retries = retries.saturating_sub(1);
                        explicit_pre_send_retries_left =
                            explicit_pre_send_retries_left.saturating_sub(1);
                    } else {
                        if retries == 0 {
                            break 'passes;
                        }
                        retries -= 1;
                        pre_send_failovers_left = pre_send_failovers_left.saturating_sub(1);
                        explicit_pre_send_retries_left =
                            explicit_pre_send_retries_left.saturating_sub(1);
                    }
                }
                attempted = true;
                attempted_in_pass = true;
                let mut attempt = parts
                    .as_ref()
                    .expect("request parts exist before an upstream attempt")
                    .clone();
                let attempt_body_is_empty =
                    body.as_ref().is_none_or(hyper::body::Body::is_end_stream);
                let orig_uri_for_up = header_up_needs_req_snapshot.then(|| attempt.uri.clone());
                let is_asterisk_options =
                    attempt.method == Method::OPTIONS && attempt.uri.path() == "*";
                let use_http1_pool = proxy.settings.http1_pool
                    && upstream.scheme == http::uri::Scheme::HTTP
                    && !upstream.h2c
                    && websocket.is_none()
                    && proxy.settings.proxy_protocol.is_none()
                    && attempt.method != Method::CONNECT
                    && (attempt.uri.path() != "*" || is_asterisk_options);
                if !use_http1_pool {
                    let path_and_query = if attempt.uri.path() == "*" {
                        http::uri::PathAndQuery::from_static("/")
                    } else {
                        attempt
                            .uri
                            .path_and_query()
                            .cloned()
                            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"))
                    };
                    attempt.uri = upstream.uri(path_and_query)?;
                }
                if upstream.h2c {
                    attempt.version = http::Version::HTTP_2;
                    if trailers {
                        attempt
                            .headers
                            .insert(header::TE, HeaderValue::from_static("trailers"));
                    }
                } else {
                    attempt.version = http::Version::HTTP_11;
                    if trailers && upstream.scheme == http::uri::Scheme::HTTPS {
                        attempt
                            .headers
                            .insert(header::TE, HeaderValue::from_static("trailers"));
                    }
                    if websocket.is_none()
                        && attempt_body_is_empty
                        && (matches!(attempt.method, Method::POST | Method::PUT | Method::PATCH)
                            || had_transfer_encoding)
                        && !attempt.headers.contains_key(header::CONTENT_LENGTH)
                    {
                        attempt
                            .headers
                            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                    }
                }
                let orig_headers_for_up =
                    header_up_needs_req_snapshot.then(|| attempt.headers.clone());
                upstream.apply_host(&mut attempt.headers);
                if header_up_dynamic {
                    let ctx = ProxyPlaceholderCtx {
                        method: &attempt.method,
                        uri: orig_uri_for_up.as_ref().unwrap_or(&attempt.uri),
                        headers: orig_headers_for_up.as_ref(),
                        ips,
                        secure,
                        upstream_hostport: upstream.authority.as_str(),
                    };
                    HeaderOperation::apply_all_with(
                        &proxy.header_up,
                        &mut attempt.headers,
                        Some(&ctx),
                    );
                } else {
                    HeaderOperation::apply_all_with(&proxy.header_up, &mut attempt.headers, None);
                }
                let force_http1_tls = upstream.scheme == http::uri::Scheme::HTTPS
                    && !upstream.h2c
                    && websocket.is_none()
                    && (tls_server_name.is_none() || proxy.settings.proxy_protocol.is_none())
                    && attempt
                        .headers
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|h| !authorities_match(h, upstream.authority.as_str()));
                if force_http1_tls {
                    attempt.headers.remove(header::TE);
                } else if upstream.scheme == http::uri::Scheme::HTTPS
                    && !upstream.h2c
                    && websocket.is_none()
                    && attempt
                        .headers
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|h| authorities_match(h, upstream.authority.as_str()))
                {
                    // Strip redundant Host header matching URI authority so ALPN HTTP/2
                    // upstreams receive only `:authority` (avoiding Nginx 400 duplicate host),
                    // while ALPN HTTP/1.1 automatically derives `Host` from `attempt.uri`.
                    attempt.headers.remove(HOST);
                }
                if let Some((_, ws_key, _)) = &websocket {
                    set_websocket_upgrade(&mut attempt.headers);
                    attempt.headers.insert(SEC_WEBSOCKET_KEY, ws_key.clone());
                    attempt
                        .headers
                        .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
                }
                let request = Request::from_parts(attempt, body.take().unwrap_or_else(empty_body));
                let clients = proxy.clients.as_deref().unwrap_or(&self.clients);
                let attempt_start_ms = if header_timeout.is_none() {
                    0
                } else if progress.is_some() {
                    start_ms
                } else {
                    monotonic_ms()
                };
                let attempt_fut = async {
                    if use_http1_pool {
                        let pool = upstream.http1_pool.get_or_init(Default::default);
                        let (response, lease) = pool
                            .request_recoverable(
                                upstream.http1_target(&clients.connector, clients.connect_timeout),
                                request,
                                replayable,
                            )
                            .await?;
                        return Ok((response, Some(lease), None));
                    }
                    let (response, h2_permit) = clients
                        .request_upstream_recoverable(
                            upstream,
                            websocket.is_some(),
                            force_http1_tls,
                            tls_server_name.clone(),
                            proxy.settings.proxy_protocol,
                            proxy_addresses,
                            request,
                            h2_config,
                        )
                        .await?;
                    Ok((response, None, h2_permit))
                };
                let result = match header_timeout {
                    Some(idle) => match with_idle_timeout(
                        attempt_fut,
                        idle,
                        attempt_start_ms,
                        progress.as_deref(),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(timeout_err) => Err((timeout_err.into(), None)),
                    },
                    None => attempt_fut.await,
                };
                match result {
                    Ok(winner) => {
                        if fail_duration.is_some() {
                            upstream.clear_passive_unhealthy();
                        }
                        response = Some((winner, upstream));
                        break 'passes;
                    }
                    Err((error, unsent_body)) => {
                        if progress
                            .as_ref()
                            .is_some_and(|p| p.client_body_error.load(Ordering::Acquire))
                        {
                            return Err(ClientRequestBodyError.into());
                        }
                        crate::metrics::global()
                            .total_upstream_errors
                            .fetch_add(1, Ordering::Relaxed);
                        site.metrics.record_upstream_error();
                        if let Some(dur) = fail_duration {
                            upstream.mark_passive_unhealthy(dur);
                            now_ms = monotonic_ms();
                        }
                        tried_and_failed[idx] = true;
                        last_failed_idx = Some(idx);
                        if let Some(unsent) = unsent_body {
                            if pre_send_failovers_left == 0 {
                                last_error = Some((upstream, error));
                                break 'passes;
                            }
                            body = Some(unsent);
                            pending_failover_is_unsent = true;
                            last_error = Some((upstream, error));
                            continue;
                        }
                        pending_failover_is_unsent = false;
                        if error.is::<UpstreamTimeout>() {
                            if replayable && retries > 0 {
                                last_error = Some((upstream, error));
                                continue;
                            }
                            return Err(error);
                        }
                        last_error = Some((upstream, error));
                        if retries == 0 {
                            break 'passes;
                        }
                    }
                }
            }
            if matches!(pass, ProxyLbPass::ExplicitRetry) && !attempted_in_pass {
                break;
            }
        }
        let ((mut response, mut lease, h2_permit), winning_upstream) = match (response, last_error)
        {
            (Some(winner), _) => winner,
            (_, Some((_, _))) | (_, None) if core_secret_match => {
                crate::metrics::global()
                    .total_upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                site.metrics.record_upstream_error();
                if let Some(mut g) = stream_telemetry_guard.take() {
                    g.mark_clean();
                }
                return Ok(core_down_decoy_response(
                    site,
                    &proxy.settings.core_health,
                    request,
                ));
            }
            (_, Some((_, error))) if error.is::<UpstreamTimeout>() => {
                return Err(error);
            }
            (_, Some((upstream, error))) => {
                let error = anyhow::Error::from_boxed(error);
                return Err(format!("{}: {error:#}", upstream.display).into());
            }
            _ if websocket.is_some() && proxy.upstreams.iter().all(|upstream| upstream.h2c) => {
                crate::metrics::global()
                    .total_upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                site.metrics.record_upstream_error();
                return Err("HTTP/1.1 WebSocket upgrade is not supported by h2c upstreams".into());
            }
            _ => {
                crate::metrics::global()
                    .total_upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                site.metrics.record_upstream_error();
                return Err(NoHealthyUpstream.into());
            }
        };
        let down_ctx =
            req_meta_for_down
                .as_ref()
                .map(|(method, uri, headers)| ProxyPlaceholderCtx {
                    method,
                    uri,
                    headers: Some(headers),
                    ips,
                    secure,
                    upstream_hostport: winning_upstream.authority.as_str(),
                });
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some((accept, _, downstream)) = websocket else {
                if let Some(p) = h2_permit {
                    p.mark_discard();
                }
                return Err("unexpected upstream protocol switch".into());
            };
            let headers = response.headers();
            if !header_has_token(headers, CONNECTION, "upgrade")
                || !header_is(headers, UPGRADE, "websocket")
                || single_header(headers, SEC_WEBSOCKET_ACCEPT) != Some(accept.as_str())
            {
                return Err("invalid WebSocket upgrade from upstream".into());
            }
            let upstream = timeout(Duration::from_secs(10), hyper::upgrade::on(&mut response))
                .await
                .map_err(|_| UpstreamTimeout)??;
            let (mut parts, _) = response.into_parts();
            strip_hop_by_hop_headers(&mut parts.headers);
            crate::nginx_parity::apply_server_header(
                &mut parts.headers,
                self.config.effective_server_header_for_apply(),
            );
            site.apply_proxy_response_headers(&mut parts.headers);
            let mut ordered = site.proxy_response_headers_ordered.clone();
            let mut suppress_server = false;
            HeaderOperation::apply_all_with_ordered(
                &proxy.header_down,
                &mut parts.headers,
                down_ctx.as_ref(),
                Some(&mut ordered),
                Some(&mut suppress_server),
            );
            strip_hop_by_hop_headers(&mut parts.headers);
            set_websocket_upgrade(&mut parts.headers);
            parts.headers.remove(header::CONTENT_LENGTH);
            parts
                .headers
                .insert(SEC_WEBSOCKET_ACCEPT, HeaderValue::from_str(&accept)?);
            if !ordered.is_empty() {
                parts.extensions.insert(OrderedCustomHeaders(ordered));
            }
            if suppress_server {
                parts.extensions.insert(ServerHeaderSuppressed);
            }
            let peer = peer.map(|peer| peer.address);
            let force = connections.force.clone();
            let admission = connections.admission.clone();
            let per_ip = connections.per_ip.clone();
            let ws_site_metrics = Arc::clone(&site.metrics);
            let ws_telemetry_guard = stream_telemetry_guard.take();
            connections.tasks.spawn(async move {
                let _admission = admission;
                let _per_ip = per_ip;
                tokio::select! {
                    biased;
                    _ = force.cancelled() => {},
                    _ = async {
                        match timeout(Duration::from_secs(15), downstream).await {
                            Ok(Ok(downstream)) => {
                                let _ws_guard = crate::metrics::global().track_ws_tunnel();
                                if let Err(error) = relay_websocket(
                                    TokioIo::new(downstream),
                                    TokioIo::new(upstream),
                                    ws_site_metrics,
                                    ws_telemetry_guard,
                                )
                                .await
                                {
                                    tracing::debug!(?peer, %error, "WebSocket tunnel closed");
                                }
                            }
                            Ok(Err(error)) => tracing::debug!(?peer, %error, "WebSocket client upgrade failed"),
                            Err(_) => tracing::debug!(?peer, "WebSocket client upgrade timed out"),
                        }
                    } => {},
                }
            });
            return Ok(Response::from_parts(parts, Body::Empty));
        }
        let (mut parts, body) = response.into_parts();
        if lease.is_some()
            && (header_has_token(&parts.headers, CONNECTION, "close")
                || (parts.version == http::Version::HTTP_10
                    && !header_has_token(&parts.headers, CONNECTION, "keep-alive")))
        {
            lease = None;
        }
        strip_hop_by_hop_headers(&mut parts.headers);
        crate::nginx_parity::apply_server_header(
            &mut parts.headers,
            self.config.effective_server_header_for_apply(),
        );
        site.apply_proxy_response_headers(&mut parts.headers);
        let mut ordered = site.proxy_response_headers_ordered.clone();
        let mut suppress_server = false;
        HeaderOperation::apply_all_with_ordered(
            &proxy.header_down,
            &mut parts.headers,
            down_ctx.as_ref(),
            Some(&mut ordered),
            Some(&mut suppress_server),
        );
        if !ordered.is_empty() {
            parts.extensions.insert(OrderedCustomHeaders(ordered));
        }
        if suppress_server {
            parts.extensions.insert(ServerHeaderSuppressed);
        }
        if stream_idle_timeout.is_none()
            && let Some(p) = &progress
        {
            p.stop_tracking();
        }
        if let Some(started) = ttfb_start {
            crate::blocking_telemetry::global().record_ttfb(started.elapsed());
        }
        let body_progress = if stream_idle_timeout.is_some() || lease.is_some() {
            progress
        } else {
            None
        };
        let telemetry_ip = crate::blocking_telemetry::is_enabled()
            .then(|| {
                ips.map(|i| i.client_ip)
                    .or_else(|| peer.map(|p| p.address.ip().to_canonical()))
            })
            .flatten();
        Ok(Response::from_parts(
            parts,
            upstream_body(
                body,
                stream_idle_timeout,
                body_progress,
                lease.map(Box::new),
                h2_permit,
                telemetry_ip,
                stream_telemetry_guard.take(),
            ),
        ))
    }

    async fn static_response(
        request: Request<Option<Incoming>>,
        files: &Arc<StaticFiles>,
    ) -> Response<Body> {
        Self::try_static_response(&request, files, None)
            .await
            .unwrap_or_else(|error| error.response())
    }

    async fn try_static_response(
        request: &Request<Option<Incoming>>,
        files: &Arc<StaticFiles>,
        stripped_prefix: Option<&str>,
    ) -> Result<Response<Body>, RouteError> {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            return Err(RouteError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed\n",
            ));
        }
        let file = files
            .resolve(request.uri().path())
            .await
            .map_err(|error| RouteError::new(error.status(), error.message()))?;
        file_response(request, files.clone(), file, stripped_prefix).await
    }
}

impl Server {
    pub(crate) async fn serve_socket(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        tls: Option<HttpTlsAcceptor>,
        mut connections: crate::runtime::Connections,
    ) {
        crate::stream::configure_tcp_socket_with(&stream, self.config.tcp_keepalive);
        let mon_enabled = self.needs_conn_monitor();
        if let Some(acceptor) = tls {
            if mon_enabled {
                let local_addr = connections
                    .addresses
                    .map(|a| a.destination)
                    .or_else(|| stream.local_addr().ok())
                    .map_or_else(|| "unknown".to_owned(), |a| a.to_string());
                let monitor = crate::blocking_telemetry::global().new_conn_monitor(
                    peer.ip().to_canonical(),
                    local_addr,
                    &stream,
                );
                connections.monitor = Some(monitor.clone());
                let wrapped = crate::blocking_telemetry::MonitoredTcpStream::new(stream, monitor);
                Box::pin(self.serve_tls(wrapped, peer, acceptor, connections)).await;
            } else {
                Box::pin(self.serve_tls(stream, peer, acceptor, connections)).await;
            }
            return;
        }
        let result = {
            let _conn_guard = crate::metrics::global().track_http_conn();
            let monitor = if mon_enabled && !self.has_static_http {
                let local_addr = connections
                    .addresses
                    .map(|a| a.destination)
                    .or_else(|| stream.local_addr().ok())
                    .map_or_else(|| "unknown".to_owned(), |a| a.to_string());
                let m = crate::blocking_telemetry::global().new_conn_monitor(
                    peer.ip().to_canonical(),
                    local_addr,
                    &stream,
                );
                connections.monitor = Some(m.clone());
                Some(m)
            } else {
                None
            };
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                if !self.has_static_http && self.has_fast_http_proxy {
                    if let Some(m) = monitor {
                        let wrapped = crate::blocking_telemetry::MonitoredTcpStream::new(stream, m);
                        Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                            wrapped,
                            self,
                            peer,
                            false,
                            connections,
                        ))
                        .await
                    } else {
                        Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                            stream,
                            self,
                            peer,
                            false,
                            connections,
                        ))
                        .await
                    }
                } else if self.has_static_http {
                    Box::pin(crate::static_server::serve_connection_with_drain(
                        stream,
                        self,
                        peer,
                        connections,
                    ))
                    .await
                } else if let Some(m) = monitor {
                    let wrapped = crate::blocking_telemetry::MonitoredTcpStream::new(stream, m);
                    Box::pin(serve_connection_with_drain(
                        wrapped,
                        self,
                        peer,
                        false,
                        connections,
                    ))
                    .await
                } else {
                    Box::pin(serve_connection_with_drain(
                        stream,
                        self,
                        peer,
                        false,
                        connections,
                    ))
                    .await
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                if self.has_fast_http_proxy {
                    if let Some(m) = monitor {
                        let wrapped = crate::blocking_telemetry::MonitoredTcpStream::new(stream, m);
                        Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                            wrapped,
                            self,
                            peer,
                            false,
                            connections,
                        ))
                        .await
                    } else {
                        Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                            stream,
                            self,
                            peer,
                            false,
                            connections,
                        ))
                        .await
                    }
                } else if let Some(m) = monitor {
                    let wrapped = crate::blocking_telemetry::MonitoredTcpStream::new(stream, m);
                    Box::pin(serve_connection_with_drain(
                        wrapped,
                        self,
                        peer,
                        false,
                        connections,
                    ))
                    .await
                } else {
                    Box::pin(serve_connection_with_drain(
                        stream,
                        self,
                        peer,
                        false,
                        connections,
                    ))
                    .await
                }
            }
        };
        log_connection_result(peer, result);
    }

    #[cfg(unix)]
    pub(crate) async fn serve_unix_stream<I>(
        self: Arc<Self>,
        stream: I,
        peer: SocketAddr,
        acceptor: Option<HttpTlsAcceptor>,
        connections: crate::runtime::Connections,
    ) where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        if let Some(acceptor) = acceptor {
            self.serve_tls(stream, peer, acceptor, connections).await;
            return;
        }
        let _conn_guard = crate::metrics::global().track_http_conn();
        let result = if self.has_fast_http_proxy {
            Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                stream,
                self,
                peer,
                false,
                connections,
            ))
            .await
        } else {
            Box::pin(serve_connection_with_drain(
                stream,
                self,
                peer,
                false,
                connections,
            ))
            .await
        };
        log_connection_result(peer, result);
    }

    pub(crate) async fn serve_tls<I>(
        self: Arc<Self>,
        stream: I,
        peer: SocketAddr,
        acceptor: HttpTlsAcceptor,
        connections: crate::runtime::Connections,
    ) where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let _conn_guard = crate::metrics::global().track_https_conn();
        let tel_enabled = crate::blocking_telemetry::is_enabled();
        let peer_ip = peer.ip().to_canonical();
        if tel_enabled {
            crate::blocking_telemetry::global().record_handshake_start(peer_ip);
        }
        let nginx_http1 =
            self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx;
        if nginx_http1
            || (tel_enabled && crate::blocking_telemetry::global().should_capture_hellos())
            || self.shaping_policy.is_some()
            || crate::probe_detector::ProbeDetector::global().is_enabled()
        {
            Box::pin(self.serve_tls_prefixed(stream, peer, acceptor, connections)).await;
            return;
        }
        let local_addr_label = connections
            .monitor
            .as_ref()
            .map(|m| m.local_addr().to_owned())
            .or_else(|| connections.addresses.map(|a| a.destination.to_string()))
            .unwrap_or_else(|| "unknown".to_owned());
        let handshake_timeout = Duration::from_secs(10);
        let handshake = tokio::select! {
            biased;
            _ = connections.drain.cancelled() => return,
            result = timeout(handshake_timeout, Box::pin(acceptor.accept(stream))) => result,
        };
        match handshake {
            Ok(Ok(stream)) => {
                if tel_enabled {
                    let sni = stream.get_ref().1.server_name().map(str::to_owned);
                    if let Some(m) = &connections.monitor {
                        m.set_sni(sni.as_deref());
                    }
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(peer_ip, &local_addr_label, sni.as_deref());
                    tel.record_handshake_complete_ctx(peer_ip, &local_addr_label, sni.as_deref());
                }
                let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let result = if is_h2 {
                    Box::pin(serve_http2_with_drain(
                        stream,
                        self,
                        peer,
                        true,
                        connections,
                    ))
                    .await
                } else if self.has_fast_https_proxy {
                    Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                        stream,
                        self,
                        peer,
                        true,
                        connections,
                    ))
                    .await
                } else {
                    Box::pin(serve_http1_with_drain(
                        stream,
                        self,
                        peer,
                        true,
                        connections,
                    ))
                    .await
                };
                log_connection_result(peer, result);
            }
            Ok(Err(error)) => {
                if tel_enabled && !crate::tls_log::is_middlebox_ccs_probe(&error) {
                    let reason =
                        crate::blocking_telemetry::HandshakeFailReason::from_io_error(&error);
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(peer_ip, &local_addr_label, None);
                    tel.record_handshake_failed_ctx(peer_ip, reason, None, &local_addr_label, None);
                }
                self.handshake_log.failed(peer, error);
            }
            Err(_) => {
                if tel_enabled {
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(peer_ip, &local_addr_label, None);
                    tel.record_handshake_failed_ctx(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::Timeout,
                        None,
                        &local_addr_label,
                        None,
                    );
                }
                self.handshake_log.timeout(peer);
            }
        }
    }

    async fn serve_tls_prefixed<I>(
        self: Arc<Self>,
        mut stream: I,
        peer: SocketAddr,
        acceptor: HttpTlsAcceptor,
        connections: crate::runtime::Connections,
    ) where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let tel_enabled = crate::blocking_telemetry::is_enabled();
        let capture_hello =
            tel_enabled && crate::blocking_telemetry::global().should_capture_hellos();
        let probe_detector_enabled = crate::probe_detector::ProbeDetector::global().is_enabled();
        let shaping_enabled = self.shaping_policy.is_some();
        let nginx_http1 =
            self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx;
        let peer_ip = peer.ip().to_canonical();
        let local_addr_label = connections
            .monitor
            .as_ref()
            .map(|m| m.local_addr().to_owned())
            .or_else(|| connections.addresses.map(|a| a.destination.to_string()))
            .unwrap_or_else(|| "unknown".to_owned());
        let local_sock = connections
            .addresses
            .map(|a| a.destination)
            .or_else(|| local_addr_label.parse::<SocketAddr>().ok())
            .unwrap_or(self.config.https_addr);
        let server_label = self
            .config
            .effective_server_header()
            .unwrap_or("")
            .to_owned();
        let handshake_timeout = if nginx_http1 {
            let d = self.config.effective_client_header_timeout();
            if d.is_zero() {
                Duration::from_secs(10)
            } else {
                d
            }
        } else {
            Duration::from_secs(10)
        };
        let max_request_line_size = self
            .config
            .effective_max_request_line_size()
            .unwrap_or(8192);
        let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let captured_for_hs = captured.clone();
        let monitor_for_hs = connections.monitor.clone();
        let shaping_policy_for_hs = self.shaping_policy.clone();
        let matched_shaping = Arc::new(std::sync::Mutex::new(
            None::<crate::shaping::MatchedShapingRule>,
        ));
        let matched_shaping_for_hs = matched_shaping.clone();
        let recorded_hello = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recorded_hello_for_hs = recorded_hello.clone();
        let saw_any_bytes = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_any_bytes_for_hs = saw_any_bytes.clone();
        type HelloProbeMeta = (Option<String>, Vec<Vec<u8>>, bool);
        let hello_probe_info = Arc::new(std::sync::Mutex::new(None::<HelloProbeMeta>));
        let hello_probe_info_for_hs = hello_probe_info.clone();
        let handshake = tokio::select! {
            biased;
            _ = connections.drain.cancelled() => return,
            result = timeout(handshake_timeout, Box::pin(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                const MAX_CLIENT_HELLO_READ: usize = 24 * 1024;
                let mut probe = Vec::with_capacity(2048);
                let mut chunk = [0u8; 4096];
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "EOF before TLS ClientHello",
                    ));
                }
                saw_any_bytes_for_hs.store(true, Ordering::Release);
                probe.extend_from_slice(&chunk[..n]);

                if matches!(probe[0], 0x14..=0x17 | 0x80) {
                    if probe[0] == 0x16 {
                        while probe.len() < MAX_CLIENT_HELLO_READ
                            && let Some(needed) =
                                crate::blocking_telemetry::client_hello_needed_bytes(&probe)
                            && probe.len() < needed
                        {
                            let n = stream.read(&mut chunk).await?;
                            if n == 0 {
                                break;
                            }
                            probe.extend_from_slice(&chunk[..n]);
                        }
                    }
                    let parsed_sni =
                        crate::blocking_telemetry::extract_sni_from_client_hello(&probe);
                    if let Some(m) = &monitor_for_hs
                        && let Some(sni) = &parsed_sni
                    {
                        m.set_sni(Some(sni));
                    }
                    if probe_detector_enabled {
                        let (raw_alpns, alpn_malformed) =
                            crate::blocking_telemetry::extract_alpn_raw_from_client_hello(&probe);
                        let initial_malformed =
                            (probe[0] == 0x16 && probe.len() < 43) || alpn_malformed;
                        if let Ok(mut guard) = hello_probe_info_for_hs.lock() {
                            *guard = Some((parsed_sni.clone(), raw_alpns, initial_malformed));
                        }
                    }
                    if shaping_enabled
                        && let Some(policy) = &shaping_policy_for_hs
                    {
                        static SHAPING_CONN_SEQ: AtomicU64 = AtomicU64::new(1);
                        let seq = SHAPING_CONN_SEQ.fetch_add(1, Ordering::Relaxed);
                        if let Some(rule) =
                            policy.match_connection(peer_ip, parsed_sni.as_deref(), seq)
                        {
                            crate::shaping::global_telemetry().record_connection(&rule.variant);
                            if let Some(m) = &monitor_for_hs {
                                m.set_shaping_variant(&rule.variant);
                            }
                            if let Ok(mut guard) = matched_shaping_for_hs.lock() {
                                *guard = Some(rule);
                            }
                        }
                    }
                    if capture_hello && let Ok(mut guard) = captured_for_hs.lock() {
                        let cap = probe.len().min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES);
                        guard.extend_from_slice(&probe[..cap]);
                    }
                    let prefixed = PrefixStream {
                        prefix: Bytes::from(probe),
                        inner: stream,
                    };
                    let mut tls = acceptor.accept(prefixed).await?;
                    if probe_detector_enabled
                        && let Some((sni, raw_alpns, initial_malformed)) =
                            hello_probe_info_for_hs.lock().ok().and_then(|mut g| g.take())
                    {
                        let alpn_slices: Vec<&[u8]> =
                            raw_alpns.iter().map(Vec::as_slice).collect();
                        recorded_hello_for_hs.store(true, Ordering::Release);
                        crate::probe_detector::ProbeDetector::global().record_tls_hello(
                            peer_ip,
                            local_sock,
                            sni.as_deref(),
                            &alpn_slices,
                            initial_malformed,
                        );
                    }
                    if let Some(rule) = matched_shaping_for_hs
                        .lock()
                        .ok()
                        .and_then(|g| g.clone())
                    {
                        crate::shaping::apply_tls_record_limit(tls.get_mut().1, &rule);
                    }
                    return Ok(Some(tls));
                }

                if probe_detector_enabled {
                    recorded_hello_for_hs.store(true, Ordering::Release);
                    crate::probe_detector::ProbeDetector::global().record_tls_hello(
                        peer_ip,
                        local_sock,
                        None,
                        &[],
                        true,
                    );
                }
                if capture_hello && let Ok(mut guard) = captured_for_hs.lock() {
                    let cap = probe.len().min(crate::blocking_telemetry::MAX_CAPTURED_HELLO_BYTES);
                    guard.extend_from_slice(&probe[..cap]);
                }

                if nginx_http1 {
                    loop {
                        if let Some(action) = classify_plain_on_tls(&probe, max_request_line_size) {
                            let code = match action {
                                PlainOnTlsAction::Send400 => 400,
                                PlainOnTlsAction::Send414 => 414,
                                PlainOnTlsAction::Send497 => 497,
                            };
                            let mut trimmed = probe.as_slice();
                            while let Some(rest) = trimmed.strip_prefix(b"\r\n") {
                                trimmed = rest;
                            }
                            let head_only = action == PlainOnTlsAction::Send497
                                && trimmed.starts_with(b"HEAD ");
                            let resp = crate::nginx_parity::format_nginx_error_http1(
                                code,
                                &server_label,
                                head_only,
                                true,
                            );
                            let _ = stream.write_all(&resp).await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            return Ok(None);
                        }
                        if probe.len() >= 64 * 1024 {
                            let resp = crate::nginx_parity::format_nginx_error_http1(
                                400,
                                &server_label,
                                false,
                                true,
                            );
                            let _ = stream.write_all(&resp).await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            return Ok(None);
                        }
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 {
                            return Ok(None);
                        }
                        probe.extend_from_slice(&chunk[..n]);
                    }
                }

                let prefixed = PrefixStream {
                    prefix: Bytes::from(probe),
                    inner: stream,
                };
                let tls = acceptor.accept(prefixed).await?;
                Ok(Some(tls))
            })) => result,
        };
        match handshake {
            Ok(Ok(Some(stream))) => {
                if tel_enabled {
                    let sni = stream.get_ref().1.server_name().map(str::to_owned);
                    if let Some(m) = &connections.monitor {
                        m.set_sni(sni.as_deref());
                    }
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(peer_ip, &local_addr_label, sni.as_deref());
                    tel.record_handshake_complete_ctx(peer_ip, &local_addr_label, sni.as_deref());
                }
                let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let matched_rule = matched_shaping.lock().ok().and_then(|mut g| g.take());
                let shaping_guard = matched_rule.as_ref().map(|rule| {
                    let guard = crate::shaping::ShapingConnGuard::new(rule.variant.clone());
                    if let Some(m) = &connections.monitor {
                        m.set_shaping_outcome_flag(guard.recorded_flag());
                    }
                    guard
                });
                let stream = crate::shaping::ShapedConnStream::new(stream, shaping_guard);
                let result = if let Some(rule) = matched_rule {
                    if is_h2 && rule.needs_h2_frame_padding() {
                        if rule.initial_window_bytes > 0
                            && (rule.chunk_bytes > 0 || rule.chunk_delay_ms > 0)
                        {
                            let shaped_tcp = crate::shaping::ShapedStream::new(stream, &rule);
                            let shaped_h2 =
                                crate::shaping::ShapedH2FrameStream::new(shaped_tcp, &rule);
                            Box::pin(serve_http2_with_drain(
                                shaped_h2,
                                self,
                                peer,
                                true,
                                connections,
                            ))
                            .await
                        } else {
                            let shaped_h2 = crate::shaping::ShapedH2FrameStream::new(stream, &rule);
                            Box::pin(serve_http2_with_drain(
                                shaped_h2,
                                self,
                                peer,
                                true,
                                connections,
                            ))
                            .await
                        }
                    } else if rule.initial_window_bytes > 0 {
                        let shaped = crate::shaping::ShapedStream::new(stream, &rule);
                        if is_h2 {
                            Box::pin(serve_http2_with_drain(
                                shaped,
                                self,
                                peer,
                                true,
                                connections,
                            ))
                            .await
                        } else {
                            Box::pin(serve_http1_with_drain(
                                shaped,
                                self,
                                peer,
                                true,
                                connections,
                            ))
                            .await
                        }
                    } else if is_h2 {
                        Box::pin(serve_http2_with_drain(
                            stream,
                            self,
                            peer,
                            true,
                            connections,
                        ))
                        .await
                    } else if self.has_fast_https_proxy {
                        Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                            stream,
                            self,
                            peer,
                            true,
                            connections,
                        ))
                        .await
                    } else {
                        Box::pin(serve_http1_with_drain(
                            stream,
                            self,
                            peer,
                            true,
                            connections,
                        ))
                        .await
                    }
                } else if is_h2 {
                    Box::pin(serve_http2_with_drain(
                        stream,
                        self,
                        peer,
                        true,
                        connections,
                    ))
                    .await
                } else if self.has_fast_https_proxy {
                    Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                        stream,
                        self,
                        peer,
                        true,
                        connections,
                    ))
                    .await
                } else {
                    Box::pin(serve_http1_with_drain(
                        stream,
                        self,
                        peer,
                        true,
                        connections,
                    ))
                    .await
                };
                log_connection_result(peer, result);
            }
            Ok(Ok(None)) => {
                if tel_enabled {
                    let hello = captured.lock().ok().map(|g| g.clone());
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(peer_ip, &local_addr_label, None);
                    tel.record_handshake_failed_ctx(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::Other,
                        hello.as_deref(),
                        &local_addr_label,
                        None,
                    );
                }
            }
            Ok(Err(error)) => {
                if let Some(rule) = matched_shaping.lock().ok().and_then(|mut g| g.take()) {
                    crate::shaping::global_telemetry().record_outcome(
                        &rule.variant,
                        crate::shaping::ShapingOutcome::HandshakeFail,
                    );
                }
                if probe_detector_enabled
                    && saw_any_bytes.load(Ordering::Acquire)
                    && !recorded_hello.load(Ordering::Acquire)
                {
                    if let Some((sni, raw_alpns, initial_malformed)) =
                        hello_probe_info.lock().ok().and_then(|mut g| g.take())
                    {
                        let malformed = initial_malformed || is_corrupt_tls_message_error(&error);
                        let alpn_slices: Vec<&[u8]> = raw_alpns.iter().map(Vec::as_slice).collect();
                        crate::probe_detector::ProbeDetector::global().record_tls_hello(
                            peer_ip,
                            local_sock,
                            sni.as_deref(),
                            &alpn_slices,
                            malformed,
                        );
                    } else {
                        crate::probe_detector::ProbeDetector::global().record_tls_hello(
                            peer_ip,
                            local_sock,
                            None,
                            &[],
                            true,
                        );
                    }
                }
                if tel_enabled && !crate::tls_log::is_middlebox_ccs_probe(&error) {
                    let hello = captured.lock().ok().map(|g| g.clone());
                    let mon_sni = connections.monitor.as_ref().and_then(|m| m.sni());
                    let reason =
                        crate::blocking_telemetry::HandshakeFailReason::from_io_error(&error);
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(
                        peer_ip,
                        &local_addr_label,
                        mon_sni.as_deref(),
                    );
                    tel.record_handshake_failed_ctx(
                        peer_ip,
                        reason,
                        hello.as_deref(),
                        &local_addr_label,
                        mon_sni.as_deref(),
                    );
                }
                self.handshake_log.failed(peer, error);
            }
            Err(_) => {
                if let Some(rule) = matched_shaping.lock().ok().and_then(|mut g| g.take()) {
                    crate::shaping::global_telemetry().record_outcome(
                        &rule.variant,
                        crate::shaping::ShapingOutcome::HandshakeFail,
                    );
                }
                if probe_detector_enabled
                    && saw_any_bytes.load(Ordering::Acquire)
                    && !recorded_hello.load(Ordering::Acquire)
                    && let Some((sni, raw_alpns, initial_malformed)) =
                        hello_probe_info.lock().ok().and_then(|mut g| g.take())
                {
                    let alpn_slices: Vec<&[u8]> = raw_alpns.iter().map(Vec::as_slice).collect();
                    crate::probe_detector::ProbeDetector::global().record_tls_hello(
                        peer_ip,
                        local_sock,
                        sni.as_deref(),
                        &alpn_slices,
                        initial_malformed,
                    );
                }
                if tel_enabled {
                    let hello = captured.lock().ok().map(|g| g.clone());
                    let mon_sni = connections.monitor.as_ref().and_then(|m| m.sni());
                    let tel = crate::blocking_telemetry::global();
                    tel.record_entry_handshake_start(
                        peer_ip,
                        &local_addr_label,
                        mon_sni.as_deref(),
                    );
                    tel.record_handshake_failed_ctx(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::Timeout,
                        hello.as_deref(),
                        &local_addr_label,
                        mon_sni.as_deref(),
                    );
                }
                self.handshake_log.timeout(peer);
            }
        }
    }
}

fn is_corrupt_tls_message_error(error: &std::io::Error) -> bool {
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

#[derive(Clone, Copy)]
struct MalformedHttpRequest;

#[derive(Clone, Copy)]
struct SyntheticDecoyResponse;

fn s3_decoy_http_response<B>(
    request: &Request<B>,
    cfg: &crate::s3_decoy::S3DecoyConfig,
) -> Response<Body> {
    let mut head_req = Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone())
        .version(request.version())
        .body(())
        .unwrap_or_else(|_| Request::new(()));
    *head_req.headers_mut() = request.headers().clone();
    let s3_resp = crate::s3_decoy::handle_s3_decoy(&head_req, cfg);
    let ordered = s3_resp.ordered_headers;
    let (parts, full_body) = s3_resp.response.into_parts();
    let body = Body::Boxed(full_body.map_err(|never| match never {}).boxed());
    let mut resp = Response::from_parts(parts, body);
    if !ordered.is_empty() {
        resp.extensions_mut().insert(OrderedCustomHeaders(ordered));
    }
    resp
}

fn core_down_decoy_response(
    site: &Site,
    core_cfg: &crate::config::CoreHealthConfig,
    request: &Request<Option<Incoming>>,
) -> Response<Body> {
    crate::metrics::global().record_core_down_decoy_response();
    let mut resp = match core_cfg.decoy_mode {
        crate::config::CoreDownDecoy::SiteDecoy if site.config.s3_decoy.enabled => {
            s3_decoy_http_response(request, &site.config.s3_decoy)
        }
        crate::config::CoreDownDecoy::SiteDecoy => {
            if let Some(rule) = site.respond(request.uri().path()) {
                let mut rid = None;
                rule.response(request, None, None, None, &mut rid)
            } else {
                let decoy = crate::s3_decoy::S3DecoyConfig {
                    enabled: true,
                    ..Default::default()
                };
                s3_decoy_http_response(request, &decoy)
            }
        }
        crate::config::CoreDownDecoy::S3403 => {
            let decoy = if site.config.s3_decoy.enabled {
                site.config.s3_decoy.clone()
            } else {
                crate::s3_decoy::S3DecoyConfig {
                    enabled: true,
                    ..Default::default()
                }
            };
            s3_decoy_http_response(request, &decoy)
        }
    };
    resp.extensions_mut().insert(SyntheticDecoyResponse);
    resp
}

fn xhttp_error_http_response(err: &crate::xhttp_session::XhttpError) -> Response<Body> {
    let status = err.status_code();
    let mut builder = Response::builder().status(status);
    match err {
        crate::xhttp_session::XhttpError::SessionExpired { base_offset }
        | crate::xhttp_session::XhttpError::OffsetEvicted { base_offset, .. } => {
            builder = builder.header(crate::xhttp_session::HEADER_OFFSET, base_offset.to_string());
        }
        crate::xhttp_session::XhttpError::UploadOffsetConflict { acked, .. }
        | crate::xhttp_session::XhttpError::PacketReorderWindowExceeded { acked } => {
            builder = builder.header(crate::xhttp_session::HEADER_ACK, acked.to_string());
        }
        _ => {}
    }
    builder
        .body(Body::from_bytes(Bytes::from(format!("{err}\n"))))
        .unwrap_or_else(|_| text_response(status, "xhttp error\n"))
}

async fn can_connect_upstream(upstream: &Upstream, connect_timeout: Duration) -> bool {
    #[cfg(unix)]
    if let Some(path) = &upstream.unix_path {
        return matches!(
            timeout(connect_timeout, tokio::net::UnixStream::connect(path)).await,
            Ok(Ok(_))
        );
    }
    matches!(
        timeout(
            connect_timeout,
            TcpStream::connect(upstream.authority.as_str())
        )
        .await,
        Ok(Ok(_))
    )
}

async fn probe_h2c_ping(upstream: &Upstream, ping_timeout: Duration) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const PREFACE_AND_SETTINGS_AND_PING: [u8; 50] = [
        b'P', b'R', b'I', b' ', b'*', b' ', b'H', b'T', b'T', b'P', b'/', b'2', b'.', b'0', b'\r',
        b'\n', b'\r', b'\n', b'S', b'M', b'\r', b'\n', b'\r', b'\n', 0x00, 0x00, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, b'r', b'a',
        b'd', b'd', b'y', b'p', b'n', b'g',
    ];
    let probe_fut = async {
        let mut hdr = [0u8; 9];
        #[cfg(unix)]
        if let Some(path) = &upstream.unix_path {
            let mut stream = tokio::net::UnixStream::connect(path).await?;
            stream.write_all(&PREFACE_AND_SETTINGS_AND_PING).await?;
            stream.read_exact(&mut hdr).await?;
            return Ok::<_, std::io::Error>(matches!(hdr[3], 0x04 | 0x06));
        }
        let mut stream = TcpStream::connect(upstream.authority.as_str()).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&PREFACE_AND_SETTINGS_AND_PING).await?;
        stream.read_exact(&mut hdr).await?;
        Ok::<_, std::io::Error>(matches!(hdr[3], 0x04 | 0x06))
    };
    matches!(timeout(ping_timeout, probe_fut).await, Ok(Ok(true)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlainOnTlsAction {
    Send400,
    Send414,
    Send497,
}

fn classify_plain_on_tls(buf: &[u8], max_req_line: usize) -> Option<PlainOnTlsAction> {
    if buf.is_empty() {
        return None;
    }
    if buf
        .iter()
        .any(|&b| b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t'))
    {
        return Some(PlainOnTlsAction::Send400);
    }
    if let Some(lf) = buf.iter().position(|&b| b == b'\n') {
        if lf + 1 > max_req_line {
            let line = if lf > 0 && buf[lf - 1] == b'\r' {
                &buf[..lf - 1]
            } else {
                &buf[..lf]
            };
            let mut parts = line.split(|&b| b == b' ');
            if let (Some(method), Some(target), Some(ver), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && !method.is_empty()
                && method.iter().all(|&b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'!' | b'#'
                                | b'$'
                                | b'%'
                                | b'&'
                                | b'\''
                                | b'*'
                                | b'+'
                                | b'-'
                                | b'.'
                                | b'^'
                                | b'_'
                                | b'`'
                                | b'|'
                                | b'~'
                        )
                })
                && !target.is_empty()
                && (ver == b"HTTP/1.1" || ver == b"HTTP/1.0")
            {
                return Some(PlainOnTlsAction::Send414);
            }
            return Some(PlainOnTlsAction::Send400);
        }
        let line = if lf > 0 && buf[lf - 1] == b'\r' {
            &buf[..lf - 1]
        } else {
            &buf[..lf]
        };
        let mut parts = line.split(|&b| b == b' ');
        let (Some(method), Some(target), Some(ver), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Some(PlainOnTlsAction::Send400);
        };
        if method.is_empty()
            || !method.iter().all(|&b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
            || target.is_empty()
            || !(ver == b"HTTP/1.1" || ver == b"HTTP/1.0" || ver == b"HTTP/2.0")
        {
            return Some(PlainOnTlsAction::Send400);
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
            Some(PlainOnTlsAction::Send497)
        } else {
            None
        }
    } else if buf.len() > max_req_line {
        Some(PlainOnTlsAction::Send414)
    } else if buf.contains(&b' ') && !crate::nginx_parity::looks_like_plain_http(buf) {
        Some(PlainOnTlsAction::Send400)
    } else {
        None
    }
}

fn log_connection_result(peer: SocketAddr, result: std::result::Result<(), BoxError>) {
    if let Err(error) = result {
        let is_expected_io = matches!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::TimedOut
            )
        );
        let is_expected_hyper = error
            .downcast_ref::<hyper::Error>()
            .is_some_and(|e| e.is_timeout() || e.is_incomplete_message() || e.is_canceled());
        if is_expected_io || is_expected_hyper {
            tracing::debug!(%peer, %error, "HTTP connection closed");
        } else {
            warn!(%peer, %error, "HTTP connection ended with an error");
        }
    }
}

fn write_json_escaped(out: &mut String, text: &str) {
    use std::fmt::Write as _;
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[allow(clippy::too_many_arguments)]
fn format_access_log_line(
    ts: u64,
    client_ip: &str,
    method: &str,
    host: &str,
    path: &str,
    status: u16,
    duration_ms: f64,
    proto: &str,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(128 + host.len() + path.len());
    let _ = write!(out, "{{\"ts\":{ts},\"client_ip\":");
    write_json_escaped(&mut out, client_ip);
    out.push_str(",\"method\":");
    write_json_escaped(&mut out, method);
    out.push_str(",\"host\":");
    write_json_escaped(&mut out, host);
    out.push_str(",\"path\":");
    write_json_escaped(&mut out, path);
    let _ = write!(
        out,
        ",\"status\":{status},\"duration_ms\":{duration_ms:.3},\"proto\":"
    );
    write_json_escaped(&mut out, proto);
    out.push_str("}\n");
    out
}

struct AccessLogWriter {
    tx: std::sync::mpsc::SyncSender<(AccessLogMode, String)>,
}

fn access_log_writer() -> &'static AccessLogWriter {
    const ACCESS_LOG_QUEUE_CAPACITY: usize = 4096;
    static WRITER: OnceLock<AccessLogWriter> = OnceLock::new();
    WRITER.get_or_init(|| {
        let (tx, rx) =
            std::sync::mpsc::sync_channel::<(AccessLogMode, String)>(ACCESS_LOG_QUEUE_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("raddy-access-log".into())
            .spawn(move || {
                use std::io::Write as _;
                while let Ok((mode, line)) = rx.recv() {
                    match mode {
                        AccessLogMode::Off => {}
                        AccessLogMode::Stdout => {
                            let stdout = std::io::stdout();
                            let mut lock = stdout.lock();
                            let _ = lock.write_all(line.as_bytes());
                        }
                        AccessLogMode::Stderr => {
                            let stderr = std::io::stderr();
                            let mut lock = stderr.lock();
                            let _ = lock.write_all(line.as_bytes());
                        }
                    }
                }
            });
        AccessLogWriter { tx }
    })
}

fn emit_access_log(mode: AccessLogMode, line: String) {
    if mode == AccessLogMode::Off {
        return;
    }
    // Non-blocking send: drop silently when the log pipe is saturated so async proxy workers never stall.
    let _ = access_log_writer().tx.try_send((mode, line));
}

async fn accept_loop(
    listener: TcpListener,
    server: Arc<Server>,
    tls: Option<HttpTlsAcceptor>,
) -> Result<()> {
    let connections = crate::runtime::Connections::default();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(error) => {
                warn!(%error, "accept failed; backing off");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let mut conn = connections.clone();
        if let Ok(destination) = stream.local_addr() {
            conn.addresses = Some(Addresses {
                source: peer,
                destination,
            });
        }
        tokio::spawn(server.clone().serve_socket(stream, peer, tls.clone(), conn));
    }
}

#[cfg(unix)]
async fn unix_accept_loop(
    listener: tokio::net::UnixListener,
    proxy_protocol: bool,
    server: Arc<Server>,
    tls: Option<HttpTlsAcceptor>,
) -> Result<()> {
    const UNIX_DEFAULT_PEER: SocketAddr =
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
    let connections = crate::runtime::Connections::default();
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(error) => {
                warn!(%error, "Unix accept failed; backing off");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let mut conn = connections.clone();
        let srv = server.clone();
        let acc = tls.clone();
        if !proxy_protocol {
            tokio::spawn(srv.serve_unix_stream(stream, UNIX_DEFAULT_PEER, acc, conn));
            continue;
        }
        tokio::spawn(async move {
            let Ok(Ok((parsed_addrs, trailing))) = timeout(
                crate::proxy_protocol::HEADER_TIMEOUT,
                crate::proxy_protocol::read_from_stream(&mut stream),
            )
            .await
            else {
                return;
            };
            let peer = parsed_addrs.map_or(UNIX_DEFAULT_PEER, |a| a.source);
            conn.addresses = parsed_addrs;
            if trailing.is_empty() {
                srv.serve_unix_stream(stream, peer, acc, conn).await;
            } else {
                let prefixed = PrefixStream::new(trailing, stream);
                srv.serve_unix_stream(prefixed, peer, acc, conn).await;
            }
        });
    }
}

#[cfg(test)]
pub(crate) async fn serve_connection<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_connection_with_drain(
        io,
        server,
        peer,
        secure,
        crate::runtime::Connections::default(),
    )
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTimerKind {
    Header,
    BodyDrain,
    Idle,
}

const MAX_WIRE_HEADER_SCAN_LINE: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkedScanPhase {
    Size {
        accum: u64,
        saw_digit: bool,
        in_ext: bool,
    },
    Data {
        remaining: u64,
    },
    DataCrlf,
    Trailers {
        line_non_empty: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Http1WirePhase {
    Idle,
    ReadingHeader {
        saw_request_line: bool,
        has_chunked_te: bool,
        content_length: Option<u64>,
        line_overflow: bool,
    },
    FixedBody {
        remaining: u64,
    },
    ChunkedBody(ChunkedScanPhase),
}

struct Http1WireScanner {
    phase: Http1WirePhase,
    line_buf: Vec<u8>,
}

impl Default for Http1WireScanner {
    fn default() -> Self {
        Self {
            phase: Http1WirePhase::Idle,
            line_buf: Vec::new(),
        }
    }
}

impl Http1WireScanner {
    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            match &mut self.phase {
                Http1WirePhase::Idle => {
                    self.line_buf.clear();
                    self.phase = Http1WirePhase::ReadingHeader {
                        saw_request_line: false,
                        has_chunked_te: false,
                        content_length: None,
                        line_overflow: false,
                    };
                }
                Http1WirePhase::ReadingHeader {
                    saw_request_line,
                    has_chunked_te,
                    content_length,
                    line_overflow,
                } => {
                    let Some(nl_idx) = data.iter().position(|&b| b == b'\n') else {
                        let cap_left =
                            MAX_WIRE_HEADER_SCAN_LINE.saturating_sub(self.line_buf.len());
                        if data.len() <= cap_left {
                            self.line_buf.extend_from_slice(data);
                        } else {
                            self.line_buf.extend_from_slice(&data[..cap_left]);
                            *line_overflow = true;
                        }
                        break;
                    };
                    let segment = &data[..nl_idx];
                    data = &data[nl_idx + 1..];
                    let cap_left = MAX_WIRE_HEADER_SCAN_LINE.saturating_sub(self.line_buf.len());
                    if segment.len() <= cap_left {
                        self.line_buf.extend_from_slice(segment);
                    } else {
                        self.line_buf.extend_from_slice(&segment[..cap_left]);
                        *line_overflow = true;
                    }
                    if *line_overflow {
                        if !*saw_request_line {
                            *saw_request_line = true;
                        }
                        self.line_buf.clear();
                        *line_overflow = false;
                        continue;
                    }
                    if self.line_buf.last() == Some(&b'\r') {
                        self.line_buf.pop();
                    }
                    if self.line_buf.is_empty() {
                        if !*saw_request_line {
                            continue;
                        }
                        let next_phase = if *has_chunked_te {
                            Http1WirePhase::ChunkedBody(ChunkedScanPhase::Size {
                                accum: 0,
                                saw_digit: false,
                                in_ext: false,
                            })
                        } else if let Some(len) = (*content_length).filter(|&n| n > 0) {
                            Http1WirePhase::FixedBody { remaining: len }
                        } else {
                            Http1WirePhase::Idle
                        };
                        self.line_buf.clear();
                        self.phase = next_phase;
                        continue;
                    }
                    if !*saw_request_line {
                        *saw_request_line = true;
                    } else if let Some(colon) = self.line_buf.iter().position(|&b| b == b':') {
                        let name = trim_ascii_ows(&self.line_buf[..colon]);
                        let val = trim_ascii_ows(&self.line_buf[colon + 1..]);
                        if name.eq_ignore_ascii_case(b"content-length") {
                            if let Ok(s) = std::str::from_utf8(val)
                                && let Ok(n) = s.trim().parse::<u64>()
                            {
                                *content_length = Some(n);
                            }
                        } else if name.eq_ignore_ascii_case(b"transfer-encoding")
                            && val
                                .split(|&b| b == b',')
                                .any(|part| trim_ascii_ows(part).eq_ignore_ascii_case(b"chunked"))
                        {
                            *has_chunked_te = true;
                        }
                    }
                    self.line_buf.clear();
                }
                Http1WirePhase::FixedBody { remaining } => {
                    let take = (*remaining).min(data.len() as u64) as usize;
                    *remaining -= take as u64;
                    data = &data[take..];
                    if *remaining == 0 {
                        self.phase = Http1WirePhase::Idle;
                    }
                }
                Http1WirePhase::ChunkedBody(sub) => match *sub {
                    ChunkedScanPhase::Size {
                        mut accum,
                        mut saw_digit,
                        mut in_ext,
                    } => {
                        let b = data[0];
                        data = &data[1..];
                        match b {
                            b'\r' => {}
                            b'\n' => {
                                if !saw_digit {
                                    self.phase = Http1WirePhase::Idle;
                                } else if accum == 0 {
                                    self.phase =
                                        Http1WirePhase::ChunkedBody(ChunkedScanPhase::Trailers {
                                            line_non_empty: false,
                                        });
                                } else {
                                    self.phase =
                                        Http1WirePhase::ChunkedBody(ChunkedScanPhase::Data {
                                            remaining: accum,
                                        });
                                }
                            }
                            b';' | b' ' | b'\t' if saw_digit => {
                                in_ext = true;
                                self.phase = Http1WirePhase::ChunkedBody(ChunkedScanPhase::Size {
                                    accum,
                                    saw_digit,
                                    in_ext,
                                });
                            }
                            b' ' | b'\t' if !in_ext => {}
                            _ if !in_ext => {
                                let digit = match b {
                                    b'0'..=b'9' => Some(b - b'0'),
                                    b'a'..=b'f' => Some(b - b'a' + 10),
                                    b'A'..=b'F' => Some(b - b'A' + 10),
                                    _ => None,
                                };
                                if let Some(d) = digit {
                                    accum = accum.saturating_mul(16).saturating_add(u64::from(d));
                                    saw_digit = true;
                                    self.phase =
                                        Http1WirePhase::ChunkedBody(ChunkedScanPhase::Size {
                                            accum,
                                            saw_digit,
                                            in_ext,
                                        });
                                } else {
                                    self.phase = Http1WirePhase::Idle;
                                }
                            }
                            _ => {}
                        }
                    }
                    ChunkedScanPhase::Data { mut remaining } => {
                        let take = remaining.min(data.len() as u64) as usize;
                        remaining -= take as u64;
                        data = &data[take..];
                        self.phase = if remaining == 0 {
                            Http1WirePhase::ChunkedBody(ChunkedScanPhase::DataCrlf)
                        } else {
                            Http1WirePhase::ChunkedBody(ChunkedScanPhase::Data { remaining })
                        };
                    }
                    ChunkedScanPhase::DataCrlf => {
                        let b = data[0];
                        data = &data[1..];
                        match b {
                            b'\r' => {}
                            b'\n' => {
                                self.phase = Http1WirePhase::ChunkedBody(ChunkedScanPhase::Size {
                                    accum: 0,
                                    saw_digit: false,
                                    in_ext: false,
                                });
                            }
                            _ => {
                                self.phase = Http1WirePhase::Idle;
                            }
                        }
                    }
                    ChunkedScanPhase::Trailers { mut line_non_empty } => {
                        let b = data[0];
                        data = &data[1..];
                        match b {
                            b'\r' => {}
                            b'\n' => {
                                if !line_non_empty {
                                    self.phase = Http1WirePhase::Idle;
                                } else {
                                    self.phase =
                                        Http1WirePhase::ChunkedBody(ChunkedScanPhase::Trailers {
                                            line_non_empty: false,
                                        });
                                }
                            }
                            _ => {
                                line_non_empty = true;
                                self.phase =
                                    Http1WirePhase::ChunkedBody(ChunkedScanPhase::Trailers {
                                        line_non_empty,
                                    });
                            }
                        }
                    }
                },
            }
        }
    }
}

#[derive(Default)]
struct KeepaliveState {
    in_flight: AtomicUsize,
    has_guard: AtomicBool,
    upgraded: AtomicBool,
    served_any: AtomicBool,
    timed_out_reading_headers: AtomicBool,
    header_seq: AtomicU64,
    read_waker: futures_util::task::AtomicWaker,
    drain_waker: futures_util::task::AtomicWaker,
}

struct KeepaliveInFlightGuard(Arc<KeepaliveState>);

impl KeepaliveInFlightGuard {
    fn new(state: Arc<KeepaliveState>) -> Self {
        state.has_guard.store(true, Ordering::Release);
        state.header_seq.fetch_add(1, Ordering::AcqRel);
        state.served_any.store(true, Ordering::Release);
        state.in_flight.fetch_add(1, Ordering::AcqRel);
        Self(state)
    }

    fn mark_upgraded(&self) {
        self.0.upgraded.store(true, Ordering::Release);
    }
}

impl Drop for KeepaliveInFlightGuard {
    fn drop(&mut self) {
        if self.0.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.read_waker.wake();
            self.0.drain_waker.wake();
        }
    }
}

struct KeepaliveBody {
    inner: Body,
    _guard: KeepaliveInFlightGuard,
}

impl hyper::body::Body for KeepaliveBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

struct KeepaliveTimeoutStream<I> {
    inner: I,
    initial_first_byte_timeout: Option<Duration>,
    first_byte_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    state: Arc<KeepaliveState>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    active_timer: Option<ActiveTimerKind>,
    active_timer_seq: u64,
    h2_mode: bool,
    wire_scanner: Http1WireScanner,
}

impl<I> KeepaliveTimeoutStream<I> {
    #[cfg(test)]
    fn new(
        inner: I,
        first_byte_timeout: Option<Duration>,
        idle_timeout: Option<Duration>,
        state: Arc<KeepaliveState>,
    ) -> Self {
        Self::new_with_initial_first_byte_timeout(
            inner,
            first_byte_timeout,
            first_byte_timeout,
            idle_timeout,
            state,
        )
    }

    fn new_with_initial_first_byte_timeout(
        inner: I,
        initial_first_byte_timeout: Option<Duration>,
        first_byte_timeout: Option<Duration>,
        idle_timeout: Option<Duration>,
        state: Arc<KeepaliveState>,
    ) -> Self {
        Self {
            inner,
            initial_first_byte_timeout,
            first_byte_timeout,
            idle_timeout,
            state,
            sleep: None,
            active_timer: None,
            active_timer_seq: 0,
            h2_mode: false,
            wire_scanner: Http1WireScanner::default(),
        }
    }

    fn new_h2_with_initial_timeout(
        inner: I,
        initial_first_stream_timeout: Option<Duration>,
        first_stream_timeout: Option<Duration>,
        idle_timeout: Option<Duration>,
        state: Arc<KeepaliveState>,
    ) -> Self {
        Self {
            inner,
            initial_first_byte_timeout: initial_first_stream_timeout,
            first_byte_timeout: first_stream_timeout,
            idle_timeout,
            state,
            sleep: None,
            active_timer: None,
            active_timer_seq: 0,
            h2_mode: true,
            wire_scanner: Http1WireScanner::default(),
        }
    }
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for KeepaliveTimeoutStream<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.state.upgraded.load(Ordering::Acquire) {
            self.sleep = None;
            self.active_timer = None;
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    if self.h2_mode {
                        if self.state.in_flight.load(Ordering::Acquire) > 0 {
                            self.sleep = None;
                            self.active_timer = None;
                        }
                    } else {
                        let new_bytes = buf.filled()[before..].to_vec();
                        self.wire_scanner.feed(&new_bytes);
                        let cur_seq = self.state.header_seq.load(Ordering::Acquire);
                        if self.active_timer_seq != cur_seq {
                            self.sleep = None;
                            self.active_timer = None;
                            self.active_timer_seq = cur_seq;
                        }
                        if self.state.in_flight.load(Ordering::Acquire) == 0 {
                            match self.active_timer {
                                Some(ActiveTimerKind::Idle)
                                    if self.wire_scanner.phase != Http1WirePhase::Idle =>
                                {
                                    self.sleep = None;
                                    self.active_timer = None;
                                }
                                Some(ActiveTimerKind::BodyDrain) => {
                                    self.sleep = None;
                                    self.active_timer = None;
                                }
                                Some(ActiveTimerKind::Header)
                                    if !matches!(
                                        self.wire_scanner.phase,
                                        Http1WirePhase::ReadingHeader { .. }
                                    ) && self.state.served_any.load(Ordering::Acquire) =>
                                {
                                    self.sleep = None;
                                    self.active_timer = None;
                                }
                                _ => {}
                            }
                        } else {
                            self.sleep = None;
                            self.active_timer = None;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                self.state.read_waker.register(cx.waker());
                if self.state.in_flight.load(Ordering::Acquire) > 0 {
                    self.sleep = None;
                    self.active_timer = None;
                    return Poll::Pending;
                }
                let cur_seq = self.state.header_seq.load(Ordering::Acquire);
                if self.active_timer_seq != cur_seq {
                    self.sleep = None;
                    self.active_timer = None;
                    self.active_timer_seq = cur_seq;
                }
                if self.h2_mode {
                    let (want_kind, dur) = if self.state.served_any.load(Ordering::Acquire) {
                        (ActiveTimerKind::Idle, self.idle_timeout)
                    } else {
                        (
                            ActiveTimerKind::Header,
                            self.initial_first_byte_timeout.or(self.idle_timeout),
                        )
                    };
                    if self.active_timer != Some(want_kind) {
                        self.sleep = None;
                        self.active_timer = None;
                    }
                    if let Some(d) = dur {
                        if self.sleep.is_none() {
                            self.sleep = Some(Box::pin(tokio::time::sleep(d)));
                            self.active_timer = Some(want_kind);
                            self.active_timer_seq = cur_seq;
                        }
                        if let Some(sleep) = self.sleep.as_mut()
                            && sleep.as_mut().poll(cx).is_ready()
                        {
                            self.sleep = None;
                            self.active_timer = None;
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "HTTP/2 idle connection timed out",
                            )));
                        }
                    }
                    return Poll::Pending;
                }

                let served_any = self.state.served_any.load(Ordering::Acquire);
                let (want_kind, dur) = if !served_any {
                    (ActiveTimerKind::Header, self.initial_first_byte_timeout)
                } else {
                    match self.wire_scanner.phase {
                        Http1WirePhase::ReadingHeader { .. } => {
                            (ActiveTimerKind::Header, self.first_byte_timeout)
                        }
                        Http1WirePhase::FixedBody { .. } | Http1WirePhase::ChunkedBody(_) => (
                            ActiveTimerKind::BodyDrain,
                            self.first_byte_timeout.or(self.idle_timeout),
                        ),
                        Http1WirePhase::Idle => (ActiveTimerKind::Idle, self.idle_timeout),
                    }
                };
                if self.active_timer != Some(want_kind) {
                    self.sleep = None;
                    self.active_timer = None;
                }
                if let Some(d) = dur {
                    if self.sleep.is_none() {
                        self.sleep = Some(Box::pin(tokio::time::sleep(d)));
                        self.active_timer = Some(want_kind);
                        self.active_timer_seq = cur_seq;
                    }
                    if let Some(sleep) = self.sleep.as_mut()
                        && sleep.as_mut().poll(cx).is_ready()
                    {
                        self.sleep = None;
                        self.active_timer = None;
                        if want_kind == ActiveTimerKind::Header {
                            self.state
                                .timed_out_reading_headers
                                .store(true, Ordering::Release);
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "client header timeout",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for KeepaliveTimeoutStream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
            && !self.h2_mode
            && !self.state.has_guard.load(Ordering::Acquire)
        {
            self.state.header_seq.fetch_add(1, Ordering::AcqRel);
            self.state.served_any.store(true, Ordering::Release);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
            && !self.h2_mode
            && !self.state.has_guard.load(Ordering::Acquire)
        {
            self.state.header_seq.fetch_add(1, Ordering::AcqRel);
            self.state.served_any.store(true, Ordering::Release);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub(crate) async fn serve_http1_with_drain<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let initial_header_timeout = server.client_header_timeout();
    serve_http1_with_drain_and_first_timeout(
        io,
        server,
        peer,
        secure,
        connections,
        initial_header_timeout,
    )
    .await
}

async fn serve_http1_with_drain_and_first_timeout<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    initial_header_read_timeout: Option<Duration>,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let max_header_size = server.config.max_header_size;
    let header_read_timeout = server.client_header_timeout();
    let keepalive_timeout = server.keepalive_timeout();
    let nginx_http1 = server.config.effective_http1_profile() == crate::config::Http1Profile::Nginx;
    let drain = connections.drain.clone();
    let h2_drain = connections.h2_drain.clone();

    if nginx_http1 {
        return Box::pin(serve_http1_nginx_with_drain(
            io,
            server,
            peer,
            secure,
            connections,
            max_header_size,
            initial_header_read_timeout,
            header_read_timeout,
            keepalive_timeout,
        ))
        .await;
    }

    let keepalive_state = Arc::new(KeepaliveState::default());
    let io = TokioIo::new(KeepaliveTimeoutStream::new_with_initial_first_byte_timeout(
        io,
        initial_header_read_timeout,
        header_read_timeout,
        keepalive_timeout,
        keepalive_state.clone(),
    ));
    let session = Arc::new((server, connections, Peer::new(peer)?));
    let service = service_fn(move |request: Request<Incoming>| {
        let session = session.clone();
        let ka_state = keepalive_state.clone();
        // Box the request-handling future so hyper's long-lived connection task does not retain
        // the full `Server::handle` state machine inline after transitioning to `Body` streaming.
        Box::pin(async move {
            let in_flight = KeepaliveInFlightGuard::new(ka_state);
            let Ok(response) = session
                .0
                .handle(request.map(Some), Some(&session.2), secure, &session.1)
                .await;
            if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                in_flight.mark_upgraded();
            }
            Ok::<_, Infallible>(response.map(move |body| KeepaliveBody {
                inner: body,
                _guard: in_flight,
            }))
        })
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.max_headers(256).max_buf_size(max_header_size);
    let connection = builder.serve_connection(io, service).with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        result = &mut connection => result?,
        _ = drain.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await?;
        }
        _ = h2_drain.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_http1_nginx_with_drain<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    max_header_size: usize,
    initial_header_read_timeout: Option<Duration>,
    header_read_timeout: Option<Duration>,
    keepalive_timeout: Option<Duration>,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let drain = connections.drain.clone();
    let h2_drain = connections.h2_drain.clone();
    let server_header_value = server
        .config
        .effective_server_header()
        .unwrap_or("")
        .to_owned();
    let server_label = server
        .config
        .effective_server_header()
        .unwrap_or("")
        .to_owned();
    let max_request_line_size = server.config.effective_max_request_line_size();
    let pending_heads: crate::nginx_parity::PendingHeadQueue = Default::default();
    let pending_response_headers: crate::nginx_parity::PendingResponseHeadersQueue =
        Default::default();
    let pending_http10: crate::nginx_parity::PendingHttp10Queue = Default::default();
    let pending_server_suppress: crate::nginx_parity::PendingServerSuppressQueue =
        Default::default();
    let heads_for_service = pending_heads.clone();
    let resp_headers_for_service = pending_response_headers.clone();
    let http10_for_service = pending_http10.clone();
    let server_suppress_for_service = pending_server_suppress.clone();
    let keepalive_state = Arc::new(KeepaliveState::default());
    let ka_for_err = keepalive_state.clone();
    let wrapped = crate::nginx_parity::NginxHttp1Stream::with_queues(
        KeepaliveTimeoutStream::new_with_initial_first_byte_timeout(
            io,
            initial_header_read_timeout,
            header_read_timeout,
            keepalive_timeout,
            keepalive_state.clone(),
        ),
        server_header_value,
        pending_heads,
        pending_response_headers,
        pending_http10,
        pending_server_suppress,
        max_request_line_size,
    );
    let io = TokioIo::new(wrapped);
    let session = Arc::new((server, connections, Peer::new(peer)?));
    let service = service_fn(move |request: Request<Incoming>| {
        let session = session.clone();
        let heads = heads_for_service.clone();
        let resp_headers = resp_headers_for_service.clone();
        let http10 = http10_for_service.clone();
        let server_suppress = server_suppress_for_service.clone();
        let ka_state = keepalive_state.clone();
        Box::pin(async move {
            let in_flight = KeepaliveInFlightGuard::new(ka_state);
            let is_head = request.method() == Method::HEAD;
            let is_http10 = request.version() == http::Version::HTTP_10;
            if let Ok(mut q) = heads.lock() {
                q.push_back(is_head);
            }
            if let Ok(mut q) = http10.lock() {
                q.push_back(is_http10);
            }
            let Ok(mut response) = session
                .0
                .handle(request.map(Some), Some(&session.2), secure, &session.1)
                .await;
            if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                in_flight.mark_upgraded();
            }
            if is_http10 {
                response
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            let ordered = response
                .extensions_mut()
                .remove::<OrderedCustomHeaders>()
                .map(|o| o.0)
                .unwrap_or_default();
            if let Ok(mut q) = resp_headers.lock() {
                q.push_back(ordered);
            }
            let suppressed = response
                .extensions_mut()
                .remove::<ServerHeaderSuppressed>()
                .is_some();
            if let Ok(mut q) = server_suppress.lock() {
                q.push_back(suppressed);
            }
            Ok::<_, Infallible>(response.map(move |body| KeepaliveBody {
                inner: body,
                _guard: in_flight,
            }))
        })
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .title_case_headers(true)
        .auto_date_header(false)
        .max_headers(256)
        .max_buf_size(max_header_size);
    let mut connection = builder.serve_connection(io, service).with_upgrades();
    let res = tokio::select! {
        result = &mut connection => result,
        _ = drain.cancelled() => {
            Pin::new(&mut connection).graceful_shutdown();
            (&mut connection).await
        }
        _ = h2_drain.cancelled() => {
            Pin::new(&mut connection).graceful_shutdown();
            (&mut connection).await
        }
    };
    if let Err(err) = res {
        let header_timed_out =
            err.is_timeout() || ka_for_err.timed_out_reading_headers.load(Ordering::Acquire);
        if header_timed_out || err.is_parse() || err.is_parse_too_large() {
            use tokio::io::AsyncWriteExt;
            if let Some(parts) = connection.into_parts() {
                let wrapper = parts.io.into_inner();
                if header_timed_out || !wrapper.saw_response() {
                    if header_timed_out {
                        // Match nginx: close connection silently (0 bytes) on incomplete-header timeout.
                        let mut raw = wrapper.into_inner();
                        let _ = raw.shutdown().await;
                        return Ok(());
                    }
                    let code = if err.is_parse_too_large() {
                        if wrapper.first_line_too_long() {
                            414
                        } else {
                            494
                        }
                    } else {
                        400
                    };
                    let page = crate::nginx_parity::format_nginx_error_http1(
                        code,
                        &server_label,
                        false,
                        true,
                    );
                    let mut raw = wrapper.into_inner();
                    let _ = raw.write_all(&page).await;
                    let _ = raw.flush().await;
                    let _ = raw.shutdown().await;
                    return Ok(());
                }
            }
        }
        return Err(err.into());
    }
    Ok(())
}

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) struct PrefixStream<I> {
    prefix: Bytes,
    inner: I,
}

impl<I> PrefixStream<I> {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn new(prefix: Bytes, inner: I) -> Self {
        Self { prefix, inner }
    }
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixStream<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            let _ = self.prefix.split_to(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixStream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

async fn sniff_protocol_prefix<I>(
    io: &mut I,
    drain: &tokio_util::sync::CancellationToken,
    sniff_timeout: Option<Duration>,
    require_full_h2_preface: bool,
) -> std::result::Result<Option<(Bytes, bool)>, BoxError>
where
    I: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::with_capacity(24);
    let mut chunk = [0u8; 24];
    let deadline = sniff_timeout.map(|d| Instant::now() + d);
    loop {
        if buf.len() >= H2_CLIENT_PREFACE.len() {
            let is_h2 = buf.starts_with(H2_CLIENT_PREFACE);
            return Ok(Some((Bytes::from(buf), is_h2)));
        }
        if !require_full_h2_preface && !buf.is_empty() && !H2_CLIENT_PREFACE.starts_with(&buf) {
            return Ok(Some((Bytes::from(buf), false)));
        }
        let max_read = H2_CLIENT_PREFACE.len() - buf.len();
        let read_fut = io.read(&mut chunk[..max_read]);
        let res = match deadline {
            Some(dl) => tokio::select! {
                biased;
                _ = drain.cancelled() => return Ok(None),
                r = timeout_at(dl, read_fut) => r,
            },
            None => tokio::select! {
                biased;
                _ = drain.cancelled() => return Ok(None),
                r = read_fut => Ok(r),
            },
        };
        match res {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some((Bytes::from(buf), false)));
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if require_full_h2_preface && !H2_CLIENT_PREFACE.starts_with(&buf) {
                    return Ok(Some((Bytes::from(buf), false)));
                }
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "client protocol handshake timed out",
                )
                .into());
            }
        }
    }
}

async fn serve_http2_with_drain<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let preface_timeout = server.client_header_timeout();
    serve_http2_with_drain_timeout(io, server, peer, secure, connections, preface_timeout).await
}

async fn serve_http2_with_drain_timeout<I>(
    mut io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    preface_timeout: Option<Duration>,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let started = Instant::now();
    let Some((prefix, _)) =
        sniff_protocol_prefix(&mut io, &connections.drain, preface_timeout, true).await?
    else {
        return Ok(());
    };
    let remaining_first_stream_timeout = preface_timeout.map(|d| {
        d.saturating_sub(started.elapsed())
            .max(Duration::from_millis(1))
    });
    serve_http2_ready_with_first_timeout(
        PrefixStream { prefix, inner: io },
        server,
        peer,
        secure,
        connections,
        remaining_first_stream_timeout,
    )
    .await
}

async fn drain_h2_connection<F, E>(
    mut connection: Pin<&mut F>,
    ka_state: &KeepaliveState,
) -> std::result::Result<(), E>
where
    F: Future<Output = std::result::Result<(), E>>,
{
    let wait_zero = std::future::poll_fn(|cx| {
        if ka_state.in_flight.load(Ordering::Acquire) == 0 {
            return Poll::Ready(());
        }
        ka_state.drain_waker.register(cx.waker());
        if ka_state.in_flight.load(Ordering::Acquire) == 0 {
            return Poll::Ready(());
        }
        Poll::Pending
    });
    tokio::select! {
        res = &mut connection => return res,
        () = wait_zero => {}
    }
    match tokio::time::timeout(Duration::from_millis(250), connection).await {
        Ok(res) => res,
        Err(_) => Ok(()),
    }
}

async fn serve_http2_ready_with_first_timeout<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    initial_first_stream_timeout: Option<Duration>,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let max_header_size = server.config.max_header_size.min(u32::MAX as usize) as u32;
    let first_stream_timeout = server.client_header_timeout();
    let keepalive_timeout = server.keepalive_timeout();
    let drain = connections.drain.clone();
    let h2_drain = connections.h2_drain.clone();
    let h2_config = server.h2_config();
    let keepalive_state = Arc::new(KeepaliveState::default());
    let io = KeepaliveTimeoutStream::new_h2_with_initial_timeout(
        io,
        initial_first_stream_timeout,
        first_stream_timeout,
        keepalive_timeout,
        keepalive_state.clone(),
    );
    let session = Arc::new((server, connections, Peer::new(peer)?));
    let ka_for_service = keepalive_state.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let session = session.clone();
        let ka_state = ka_for_service.clone();
        // Box the request-handling future so hyper's long-lived `H2Stream` task does not retain
        // the full `Server::handle` state machine inline after transitioning to `Body` streaming.
        Box::pin(async move {
            let in_flight = KeepaliveInFlightGuard::new(ka_state);
            let Ok(response) = session
                .0
                .handle(request.map(Some), Some(&session.2), secure, &session.1)
                .await;
            Ok::<_, Infallible>(response.map(move |body| KeepaliveBody {
                inner: body,
                _guard: in_flight,
            }))
        })
    });
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    let hyper_stream_window = if h2_config.profile == crate::config::H2Profile::Nginx {
        h2_config.stream_window_limit
    } else {
        h2_config.initial_stream_window_size
    };
    builder
        .timer(TokioTimer::new())
        .adaptive_window(h2_config.profile != crate::config::H2Profile::Nginx)
        .initial_stream_window_size(hyper_stream_window)
        .initial_connection_window_size(h2_config.initial_connection_window_size)
        .max_concurrent_streams(h2_config.max_concurrent_streams)
        .max_pending_accept_reset_streams(Some(20))
        .max_frame_size(Some(h2_config.max_frame_size))
        .max_header_list_size(max_header_size);
    if let Some(interval) = h2_config.keepalive_interval {
        builder
            .keep_alive_interval(interval)
            .keep_alive_timeout(h2_config.keepalive_timeout);
    }
    if h2_config.profile == crate::config::H2Profile::Nginx {
        let io = TokioIo::new(
            crate::nginx_parity::NginxH2PrefaceStream::with_stream_window(
                io,
                h2_config.initial_connection_window_size,
                h2_config.stream_window_limit,
            ),
        );
        return Box::pin(async move {
            let connection = builder.serve_connection(io, service);
            tokio::pin!(connection);
            tokio::select! {
                result = &mut connection => result?,
                _ = drain.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    drain_h2_connection(connection.as_mut(), &keepalive_state).await?;
                }
                _ = h2_drain.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    drain_h2_connection(connection.as_mut(), &keepalive_state).await?;
                }
            }
            Ok(())
        })
        .await;
    }
    let io = TokioIo::new(io);
    let connection = builder.serve_connection(io, service);
    tokio::pin!(connection);
    tokio::select! {
        result = &mut connection => result?,
        _ = drain.cancelled() => {
            connection.as_mut().graceful_shutdown();
            drain_h2_connection(connection.as_mut(), &keepalive_state).await?;
        }
        _ = h2_drain.cancelled() => {
            connection.as_mut().graceful_shutdown();
            drain_h2_connection(connection.as_mut(), &keepalive_state).await?;
        }
    }
    Ok(())
}

pub(crate) async fn serve_connection_with_drain<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let sniff_timeout = server.client_header_timeout();
    serve_connection_with_drain_timeout(io, server, peer, secure, connections, sniff_timeout).await
}

async fn serve_connection_with_drain_timeout<I>(
    mut io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    sniff_timeout: Option<Duration>,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let started = Instant::now();
    let Some((prefix, is_h2)) =
        sniff_protocol_prefix(&mut io, &connections.drain, sniff_timeout, false).await?
    else {
        return Ok(());
    };
    let remaining_first_header_timeout = sniff_timeout.map(|d| {
        d.saturating_sub(started.elapsed())
            .max(Duration::from_millis(1))
    });
    let prefixed = PrefixStream { prefix, inner: io };
    if is_h2 {
        serve_http2_ready_with_first_timeout(
            prefixed,
            server,
            peer,
            secure,
            connections,
            remaining_first_header_timeout,
        )
        .await
    } else {
        serve_http1_with_drain_and_first_timeout(
            prefixed,
            server,
            peer,
            secure,
            connections,
            remaining_first_header_timeout,
        )
        .await
    }
}

fn header_has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    let target = token.as_bytes();
    headers.get_all(name).iter().any(|value| {
        value
            .as_bytes()
            .split(|&b| b == b',')
            .any(|part| trim_ascii_ows(part).eq_ignore_ascii_case(target))
    })
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value.trim())
}

fn header_is(headers: &HeaderMap, name: HeaderName, expected: &str) -> bool {
    single_header(headers, name).is_some_and(|value| value.eq_ignore_ascii_case(expected))
}

fn websocket_key(request: &Request<Option<Incoming>>) -> Option<&str> {
    let headers = request.headers();
    if request.version() != http::Version::HTTP_11
        || request.method() != Method::GET
        || request
            .body()
            .as_ref()
            .is_some_and(|body| !body.is_end_stream())
        || !header_has_token(headers, CONNECTION, "upgrade")
        || !header_has_token(headers, UPGRADE, "websocket")
        || !header_is(headers, SEC_WEBSOCKET_VERSION, "13")
    {
        return None;
    }
    let key = single_header(headers, SEC_WEBSOCKET_KEY)?;
    let mut nonce = [0; 18];
    (key.len() == 24 && STANDARD.decode_slice(key, &mut nonce).ok()? == 16).then_some(key)
}

#[derive(Default)]
struct WsDirState {
    pending: Vec<u8>,
    written: usize,
    flushed_bytes: u64,
    needs_flush: bool,
    eof_read: bool,
    shutdown_done: bool,
}

impl WsDirState {
    #[inline]
    fn take_flushed_bytes(&mut self) -> u64 {
        let bytes = self.flushed_bytes;
        self.flushed_bytes = 0;
        bytes
    }

    fn step<R, W>(
        &mut self,
        src: &mut R,
        dst: &mut W,
        cx: &mut TaskContext<'_>,
        scratch: &mut [std::mem::MaybeUninit<u8>; 16 * 1024],
        half_close_armed: &mut bool,
    ) -> std::io::Result<bool>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        const MAX_BURST: usize = 8;

        for _ in 0..MAX_BURST {
            if self.written < self.pending.len() {
                match Pin::new(&mut *dst).poll_write(cx, &self.pending[self.written..]) {
                    Poll::Ready(Ok(0)) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "WebSocket relay write zero",
                        ));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.written += n;
                        self.flushed_bytes = self.flushed_bytes.saturating_add(n as u64);
                        self.needs_flush = true;
                        if self.written >= self.pending.len() {
                            self.pending = Vec::new();
                            self.written = 0;
                        }
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Err(err),
                    Poll::Pending => return Ok(false),
                }
            }

            if !self.eof_read {
                let mut read_buf = tokio::io::ReadBuf::uninit(scratch);
                match Pin::new(&mut *src).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled();
                        if filled.is_empty() {
                            self.eof_read = true;
                            *half_close_armed = true;
                        } else {
                            let mut off = 0;
                            while off < filled.len() {
                                match Pin::new(&mut *dst).poll_write(cx, &filled[off..]) {
                                    Poll::Ready(Ok(0)) => {
                                        return Err(std::io::Error::new(
                                            std::io::ErrorKind::WriteZero,
                                            "WebSocket relay write zero",
                                        ));
                                    }
                                    Poll::Ready(Ok(n)) => {
                                        off += n;
                                        self.flushed_bytes =
                                            self.flushed_bytes.saturating_add(n as u64);
                                        self.needs_flush = true;
                                    }
                                    Poll::Ready(Err(err)) => return Err(err),
                                    Poll::Pending => {
                                        self.pending = filled[off..].to_vec();
                                        self.written = 0;
                                        return Ok(false);
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    Poll::Ready(Err(err)) => return Err(err),
                    Poll::Pending => {
                        if self.needs_flush {
                            match Pin::new(&mut *dst).poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.needs_flush = false,
                                Poll::Ready(Err(err)) => return Err(err),
                                Poll::Pending => {}
                            }
                        }
                        return Ok(false);
                    }
                }
            }

            if !self.shutdown_done {
                if self.needs_flush {
                    match Pin::new(&mut *dst).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.needs_flush = false,
                        Poll::Ready(Err(err)) => return Err(err),
                        Poll::Pending => return Ok(false),
                    }
                }
                match Pin::new(&mut *dst).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => self.shutdown_done = true,
                    Poll::Ready(Err(err))
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotConnected
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        self.shutdown_done = true;
                    }
                    Poll::Ready(Err(err)) => return Err(err),
                    Poll::Pending => return Ok(false),
                }
            }
            return Ok(false);
        }

        if self.needs_flush {
            match Pin::new(&mut *dst).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.needs_flush = false,
                Poll::Ready(Err(err)) => return Err(err),
                Poll::Pending => return Ok(false),
            }
        }
        Ok(true)
    }
}

struct WsRelay<A, B> {
    telemetry_guard: Option<Box<crate::blocking_telemetry::StreamDropGuard>>,
    a: A,
    b: B,
    a_to_b: WsDirState,
    b_to_a: WsDirState,
    site_metrics: Arc<crate::metrics::SiteMetrics>,
    half_close: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<A, B> Drop for WsRelay<A, B> {
    fn drop(&mut self) {
        let in_bytes = self.a_to_b.take_flushed_bytes();
        let out_bytes = self.b_to_a.take_flushed_bytes();
        self.site_metrics.record_bytes_in(in_bytes);
        self.site_metrics.record_bytes_out(out_bytes);
        if let Some(g) = self.telemetry_guard.as_mut() {
            g.add_upload_bytes(in_bytes);
            g.add_download_bytes(out_bytes);
        }
    }
}

impl<A, B> Future for WsRelay<A, B>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    type Output = std::io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        const HALF_CLOSE_GRACE: Duration = Duration::from_secs(10);

        let this = self.get_mut();
        let mut scratch = [std::mem::MaybeUninit::<u8>::uninit(); 16 * 1024];
        let mut half_close_armed = false;

        let res_a = this.a_to_b.step(
            &mut this.a,
            &mut this.b,
            cx,
            &mut scratch,
            &mut half_close_armed,
        );
        let in_bytes = this.a_to_b.take_flushed_bytes();
        this.site_metrics.record_bytes_in(in_bytes);
        if let Some(g) = this.telemetry_guard.as_mut() {
            g.add_upload_bytes(in_bytes);
        }
        let burst_a = res_a?;
        let res_b = this.b_to_a.step(
            &mut this.b,
            &mut this.a,
            cx,
            &mut scratch,
            &mut half_close_armed,
        );
        let out_bytes = this.b_to_a.take_flushed_bytes();
        this.site_metrics.record_bytes_out(out_bytes);
        if let Some(g) = this.telemetry_guard.as_mut() {
            g.add_download_bytes(out_bytes);
        }
        let burst_b = res_b?;

        if this.a_to_b.shutdown_done && this.b_to_a.shutdown_done {
            if let Some(mut g) = this.telemetry_guard.take() {
                let dl = g.download_bytes();
                if dl > 0 {
                    g.defer_until_acked(dl);
                } else {
                    g.mark_clean();
                }
            }
            return Poll::Ready(Ok(()));
        }
        if half_close_armed && this.half_close.is_none() {
            this.half_close = Some(Box::pin(tokio::time::sleep(HALF_CLOSE_GRACE)));
        }
        if let Some(sleep) = this.half_close.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "WebSocket half-close grace period expired",
            )));
        }
        if burst_a || burst_b {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

/// Relays an upgraded WebSocket tunnel with zero idle timeout (per docs/CONFIGURATION.md)
/// and zero heap copy buffers when idle; enforces only a 10-second half-close grace window
/// once either peer sends EOF.
async fn relay_websocket(
    downstream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    upstream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    site_metrics: Arc<crate::metrics::SiteMetrics>,
    telemetry_guard: Option<Box<crate::blocking_telemetry::StreamDropGuard>>,
) -> std::io::Result<()> {
    WsRelay {
        telemetry_guard,
        a: downstream,
        b: upstream,
        a_to_b: WsDirState::default(),
        b_to_a: WsDirState::default(),
        site_metrics,
        half_close: None,
    }
    .await
}

fn canonical_site_labels(config: &Config) -> Vec<String> {
    struct SiteLabelEntry {
        base: String,
        is_catchall: bool,
        tls: bool,
        port: u16,
        has_custom_listen: bool,
        unix_display: Option<String>,
        unix_canon: Option<PathBuf>,
    }

    let base_entries: Vec<SiteLabelEntry> = config
        .sites
        .iter()
        .map(|site| {
            let concrete: Vec<String> = site
                .hosts
                .iter()
                .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|h| !h.is_empty() && h != "*")
                .collect();
            let default_port = if site.tls {
                config.https_addr.port()
            } else {
                config.http_addr.port()
            };
            let port = site.listen.map_or(default_port, |a| a.port());
            let (unix_display, unix_canon) = match &site.unix_listen {
                Some(path) => (
                    Some(path.display().to_string()),
                    Some(crate::config::canonicalize_unix_socket_path(path)),
                ),
                None => (None, None),
            };
            let is_catchall = concrete.is_empty();
            let base = if is_catchall {
                if let Some(disp) = &unix_display {
                    format!("unix:{disp}")
                } else {
                    format!(":{port}")
                }
            } else {
                concrete.join(", ")
            };
            SiteLabelEntry {
                base,
                is_catchall,
                tls: site.tls,
                port,
                has_custom_listen: site.listen.is_some(),
                unix_display,
                unix_canon,
            }
        })
        .collect();
    base_entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            if !entry.is_catchall {
                if let Some(disp) = &entry.unix_display {
                    if base_entries.iter().enumerate().any(|(other_idx, other)| {
                        other_idx != idx
                            && other.base == entry.base
                            && other.unix_canon != entry.unix_canon
                    }) {
                        return format!("{}@unix:{disp}", entry.base);
                    }
                } else if entry.has_custom_listen
                    && base_entries.iter().enumerate().any(|(other_idx, other)| {
                        other_idx != idx
                            && other.base == entry.base
                            && other.tls == entry.tls
                            && other.unix_canon.is_none()
                    })
                {
                    return format!("{}:{}", entry.base, entry.port);
                }
            }
            entry.base.clone()
        })
        .collect()
}

#[inline]
fn estimate_http_request_header_bytes(request: &Request<Option<Incoming>>) -> u64 {
    let path_len = request
        .uri()
        .path_and_query()
        .map_or(1, |pq| pq.as_str().len());
    // Request-line (`METHOD SP TARGET SP HTTP/1.1\r\n`) + final `\r\n`.
    let mut total = (request.method().as_str().len() + 1 + path_len + 11 + 2) as u64;
    let mut saw_host = false;
    for (name, value) in request.headers() {
        if name == header::HOST {
            saw_host = true;
        }
        total = total.saturating_add((name.as_str().len() + 2 + value.as_bytes().len() + 2) as u64);
    }
    if !saw_host && let Some(authority) = request.uri().authority() {
        total = total.saturating_add((12 + authority.as_str().len() + 2) as u64);
    }
    total
}

#[inline]
fn estimate_http_response_header_bytes(response: &Response<Body>, is_h2: bool) -> u64 {
    let reason_len = if is_h2 {
        0
    } else {
        response.status().canonical_reason().map_or(0, str::len) + 1
    };
    let mut total = (9 + 3 + reason_len + 2 + 2) as u64;
    let mut has_date = false;
    for (name, value) in response.headers() {
        if name == header::DATE {
            has_date = true;
        }
        total = total.saturating_add((name.as_str().len() + 2 + value.as_bytes().len() + 2) as u64);
    }
    if !has_date {
        // Hyper automatically appends `date: <IMF-fixdate>\r\n` (37 bytes).
        total = total.saturating_add(37);
    }
    total
}

fn websocket_accept(key: &str) -> String {
    let mut sha1 = Digest::new(&SHA1_FOR_LEGACY_USE_ONLY);
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    STANDARD.encode(sha1.finish())
}

fn set_websocket_upgrade(headers: &mut HeaderMap) {
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
}

#[derive(Debug, thiserror::Error)]
#[error("timed out waiting for upstream response or upload progress")]
struct UpstreamTimeout;

#[derive(Debug, thiserror::Error)]
#[error("no healthy upstream available")]
struct NoHealthyUpstream;

#[derive(Debug, thiserror::Error)]
#[error("invalid WebSocket upgrade")]
struct InvalidWebSocketUpgrade;

#[derive(Debug, thiserror::Error)]
#[error("client request body error")]
struct ClientRequestBodyError;

enum WafBodyRead {
    Inspected,
    Complete(Bytes),
    Exceeded(Bytes),
    AlreadyExceeded,
    Timeout,
    Error,
}

async fn read_waf_body(
    body_slot: &mut Option<Incoming>,
    existing_prefix: Option<Bytes>,
    max_bytes: usize,
    stop_at_limit: bool,
    deadline: Option<Instant>,
    site_metrics: &crate::metrics::SiteMetrics,
) -> WafBodyRead {
    let mut buf = match existing_prefix {
        Some(prefix) => {
            if prefix.len() > max_bytes || (stop_at_limit && prefix.len() >= max_bytes) {
                return WafBodyRead::Exceeded(prefix);
            }
            let mut v = Vec::with_capacity(prefix.len().min(max_bytes.saturating_add(1)));
            v.extend_from_slice(&prefix);
            v
        }
        None => Vec::new(),
    };
    let Some(incoming) = body_slot.as_mut() else {
        return WafBodyRead::Complete(Bytes::from(buf));
    };
    if incoming.is_end_stream() {
        let _ = body_slot.take();
        return WafBodyRead::Complete(Bytes::from(buf));
    }
    loop {
        let next_frame = match deadline {
            Some(dl) => match timeout_at(dl, incoming.frame()).await {
                Ok(res) => res,
                Err(_) => {
                    let _ = body_slot.take();
                    return WafBodyRead::Timeout;
                }
            },
            None => incoming.frame().await,
        };
        match next_frame {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                {
                    site_metrics.record_bytes_in(data.len() as u64);
                    if buf.is_empty() && incoming.is_end_stream() && data.len() <= max_bytes {
                        let _ = body_slot.take();
                        return WafBodyRead::Complete(data);
                    }
                    buf.extend_from_slice(&data);
                    if buf.len() > max_bytes || (stop_at_limit && buf.len() >= max_bytes) {
                        return WafBodyRead::Exceeded(Bytes::from(buf));
                    }
                }
            }
            Some(Err(_)) => {
                let _ = body_slot.take();
                return WafBodyRead::Error;
            }
            None => {
                let _ = body_slot.take();
                return WafBodyRead::Complete(Bytes::from(buf));
            }
        }
    }
}

fn handle_waf_body_limit_exceeded(
    engine: &crate::waf::WafEngine,
    request: &Request<Option<Incoming>>,
    client_ip: Option<IpAddr>,
    already_detected: bool,
    site_metrics: &crate::metrics::SiteMetrics,
) -> Result<(), RouteError> {
    if engine.body_limit_action() != crate::waf::WafBodyLimitAction::Reject {
        return Ok(());
    }
    let host = request_host(request).unwrap_or(Cow::Borrowed(""));
    if engine.mode() == crate::waf::WafMode::On {
        crate::metrics::global()
            .total_waf_blocked
            .fetch_add(1, Ordering::Relaxed);
        site_metrics.record_waf_blocked();
        warn!(
            action = "blocked",
            reason = "body_limit_exceeded",
            max_body_bytes = engine.max_body_bytes(),
            client_ip = ?client_ip,
            method = %request.method(),
            host = %host,
            path = %request.uri().path(),
            "WAF rejected oversized request body"
        );
        return Err(RouteError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds WAF inspection limit\n",
        ));
    }
    if engine.mode() == crate::waf::WafMode::DetectionOnly {
        if !already_detected {
            crate::metrics::global()
                .total_waf_detected
                .fetch_add(1, Ordering::Relaxed);
        }
        warn!(
            action = "detected",
            reason = "body_limit_exceeded",
            max_body_bytes = engine.max_body_bytes(),
            client_ip = ?client_ip,
            method = %request.method(),
            host = %host,
            path = %request.uri().path(),
            "WAF detected oversized request body"
        );
    }
    Ok(())
}

fn format_waf_matches(matches: &[crate::waf::WafMatch]) -> (String, String) {
    let mut ids = String::new();
    let mut cats = String::new();
    for (idx, m) in matches.iter().enumerate() {
        if idx > 0 {
            ids.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(ids, "{}", m.id);
        if !m.category.is_empty() && !cats.split(',').any(|existing| existing == m.category) {
            if !cats.is_empty() {
                cats.push(',');
            }
            cats.push_str(&m.category);
        }
    }
    (ids, cats)
}

struct UploadProgress {
    last_ms: AtomicU64,
    tracking: AtomicBool,
    eof_clean: AtomicBool,
    client_body_error: AtomicBool,
    dropped: AtomicBool,
    ul_bytes: AtomicU64,
}

impl UploadProgress {
    fn new(start_ms: u64, tracking: bool) -> Self {
        Self {
            last_ms: AtomicU64::new(start_ms),
            tracking: AtomicBool::new(tracking),
            eof_clean: AtomicBool::new(false),
            client_body_error: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            ul_bytes: AtomicU64::new(0),
        }
    }

    #[inline]
    fn stop_tracking(&self) {
        self.tracking.store(false, Ordering::Relaxed);
    }

    #[inline]
    fn note_progress(&self) {
        if self.tracking.load(Ordering::Relaxed) {
            self.last_ms.store(monotonic_ms(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn last_activity_ms(&self) -> u64 {
        self.last_ms.load(Ordering::Relaxed)
    }

    #[inline]
    fn is_finished_cleanly(&self) -> bool {
        self.eof_clean.load(Ordering::Acquire) && self.dropped.load(Ordering::Acquire)
    }
}

pub struct UploadBody {
    prefix: Option<Bytes>,
    body: Incoming,
    progress: Arc<UploadProgress>,
    site_metrics: Arc<crate::metrics::SiteMetrics>,
}

impl Drop for UploadBody {
    fn drop(&mut self) {
        self.progress.dropped.store(true, Ordering::Release);
    }
}

impl hyper::body::Body for UploadBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(prefix) = self.prefix.take()
            && !prefix.is_empty()
        {
            self.progress.note_progress();
            return Poll::Ready(Some(Ok(Frame::data(prefix))));
        }
        match Pin::new(&mut self.body).poll_frame(context) {
            Poll::Ready(Some(Ok(frame))) => {
                let ended = self.body.is_end_stream();
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    self.progress.ul_bytes.fetch_add(len, Ordering::Relaxed);
                    self.site_metrics.record_bytes_in(len);
                }
                if ended {
                    self.progress.eof_clean.store(true, Ordering::Release);
                }
                if self.progress.tracking.load(Ordering::Relaxed)
                    && (ended || frame.data_ref().is_none_or(|data| !data.is_empty()))
                {
                    self.progress
                        .last_ms
                        .store(monotonic_ms(), Ordering::Relaxed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.progress.eof_clean.store(true, Ordering::Release);
                self.progress.note_progress();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                self.progress
                    .client_body_error
                    .store(true, Ordering::Release);
                Poll::Ready(Some(Err(error.into())))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        let ended = self.prefix.as_ref().is_none_or(Bytes::is_empty) && self.body.is_end_stream();
        if ended {
            self.progress.eof_clean.store(true, Ordering::Release);
        }
        ended
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = self.body.size_hint();
        if let Some(prefix) = &self.prefix {
            let extra = prefix.len() as u64;
            hint.set_lower(hint.lower().saturating_add(extra));
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(extra));
            }
        }
        hint
    }
}

#[allow(dead_code)]
async fn response_deadline<T>(
    future: impl Future<Output = Result<T, BoxError>>,
    idle: Option<Duration>,
    started_ms: u64,
    progress: Option<&UploadProgress>,
) -> Result<T, BoxError> {
    match idle {
        Some(idle) => with_idle_timeout(future, idle, started_ms, progress).await?,
        None => future.await,
    }
}

async fn with_idle_timeout<T>(
    future: impl Future<Output = T>,
    idle: Duration,
    started_ms: u64,
    progress: Option<&UploadProgress>,
) -> Result<T, UpstreamTimeout> {
    let mut future = std::pin::pin!(future);
    let idle_ms = idle.as_millis().min(u64::MAX as u128) as u64;
    let mut last_ms = started_ms;
    loop {
        let elapsed_ms = monotonic_ms().saturating_sub(last_ms);
        if elapsed_ms >= idle_ms {
            let updated_ms = progress.map_or(0, UploadProgress::last_activity_ms);
            if updated_ms > last_ms && monotonic_ms().saturating_sub(updated_ms) < idle_ms {
                last_ms = updated_ms;
                continue;
            }
            return Err(UpstreamTimeout);
        }
        let remaining = Duration::from_millis(idle_ms - elapsed_ms);
        let Some(deadline) = Instant::now().checked_add(remaining) else {
            return Ok(future.await);
        };
        match timeout_at(deadline, future.as_mut()).await {
            Ok(result) => return Ok(result),
            Err(_) => {
                let updated_ms = progress.map_or(0, UploadProgress::last_activity_ms);
                if updated_ms > last_ms && monotonic_ms().saturating_sub(updated_ms) < idle_ms {
                    last_ms = updated_ms;
                } else {
                    return Err(UpstreamTimeout);
                }
            }
        }
    }
}

struct TelemetryGuardedBody {
    inner: crate::xhttp_session::DownlinkStream,
    guard: Option<Box<crate::blocking_telemetry::StreamDropGuard>>,
    done: bool,
    errored: bool,
}

impl Drop for TelemetryGuardedBody {
    fn drop(&mut self) {
        if let Some(mut g) = self.guard.take()
            && self.done
            && !self.errored
        {
            let dl = g.download_bytes();
            if dl > 0 {
                g.defer_until_acked(dl);
            } else {
                g.mark_clean();
            }
        }
    }
}

impl hyper::body::Body for TelemetryGuardedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.as_mut().get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(g) = &mut this.guard
                {
                    g.add_download_bytes(data.len() as u64);
                }
                if this.inner.is_end_stream() {
                    this.done = true;
                    if let Some(mut g) = this.guard.take() {
                        let dl = g.download_bytes();
                        if dl > 0 {
                            g.defer_until_acked(dl);
                        } else {
                            g.mark_clean();
                        }
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.done = true;
                this.errored = true;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                this.done = true;
                if let Some(mut g) = this.guard.take() {
                    let dl = g.download_bytes();
                    if dl > 0 {
                        g.defer_until_acked(dl);
                    } else {
                        g.mark_clean();
                    }
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

pub struct UpstreamBody {
    body: Incoming,
    idle: Option<Duration>,
    progress: Option<Arc<UploadProgress>>,
    lease: Option<Box<crate::http1_pool::Lease>>,
    h2_permit: Option<Arc<crate::h2c_pool::H2StreamPermit>>,
    telemetry: Option<Box<(IpAddr, u64)>>,
    telemetry_guard: Option<Box<crate::blocking_telemetry::StreamDropGuard>>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    last_activity_ms: u64,
    done: bool,
    errored: bool,
}

#[inline]
fn upload_finished(progress: Option<&Arc<UploadProgress>>) -> bool {
    progress.is_none_or(|state| state.is_finished_cleanly())
}

impl Drop for UpstreamBody {
    fn drop(&mut self) {
        if !self.done || self.errored {
            if let Some(p) = self.h2_permit.take() {
                p.mark_discard();
            }
            if let Some(mut g) = self.telemetry_guard.take() {
                if let Some(p) = &self.progress {
                    g.add_upload_bytes(p.ul_bytes.load(Ordering::Relaxed));
                }
            } else if let Some(t) = self.telemetry.take()
                && t.1 > 0
            {
                crate::blocking_telemetry::global().record_tunnel_drop(t.0, t.1);
            }
        } else if let Some(mut g) = self.telemetry_guard.take() {
            if upload_finished(self.progress.as_ref()) {
                let dl = g.download_bytes();
                if dl > 0 {
                    g.defer_until_acked(dl);
                } else {
                    g.mark_clean();
                }
            } else if let Some(p) = &self.progress {
                g.add_upload_bytes(p.ul_bytes.load(Ordering::Relaxed));
            }
        }
    }
}

impl hyper::body::Body for UpstreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.as_mut().get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.last_activity_ms = 0;
                if let Some(data) = frame.data_ref() {
                    if let Some(g) = &mut this.telemetry_guard {
                        g.add_download_bytes(data.len() as u64);
                    }
                    if let Some(t) = &mut this.telemetry {
                        t.1 = t.1.saturating_add(data.len() as u64);
                    }
                }
                if this.body.is_end_stream() {
                    this.done = true;
                    this.telemetry = None;
                    if let Some(mut g) = this.telemetry_guard.take() {
                        if upload_finished(this.progress.as_ref()) {
                            let dl = g.download_bytes();
                            if dl > 0 {
                                g.defer_until_acked(dl);
                            } else {
                                g.mark_clean();
                            }
                        } else if let Some(p) = &this.progress {
                            g.add_upload_bytes(p.ul_bytes.load(Ordering::Relaxed));
                        }
                    }
                    this.sleep = None;
                    let upload_done = upload_finished(this.progress.as_ref());
                    if let Some(p) = this.h2_permit.take()
                        && !upload_done
                    {
                        p.mark_discard();
                    }
                    if let Some(lease) = this.lease.take()
                        && upload_done
                    {
                        lease.recycle();
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.done = true;
                this.errored = true;
                this.sleep = None;
                this.lease = None;
                if let Some(p) = this.h2_permit.take() {
                    p.mark_discard();
                }
                Poll::Ready(Some(Err(BoxError::from(error))))
            }
            Poll::Ready(None) => {
                this.done = true;
                if let Some(mut g) = this.telemetry_guard.take() {
                    if upload_finished(this.progress.as_ref()) {
                        let dl = g.download_bytes();
                        if dl > 0 {
                            g.defer_until_acked(dl);
                        } else {
                            g.mark_clean();
                        }
                    } else if let Some(p) = &this.progress {
                        g.add_upload_bytes(p.ul_bytes.load(Ordering::Relaxed));
                    }
                }
                this.sleep = None;
                let upload_done = upload_finished(this.progress.as_ref());
                if let Some(p) = this.h2_permit.take()
                    && !upload_done
                {
                    p.mark_discard();
                }
                if let Some(lease) = this.lease.take()
                    && upload_done
                {
                    lease.recycle();
                }
                Poll::Ready(None)
            }
            Poll::Pending => {
                let Some(idle) = this.idle else {
                    return Poll::Pending;
                };
                let idle_ms = idle.as_millis().min(u64::MAX as u128) as u64;
                loop {
                    let last_ms = if this.last_activity_ms != 0 {
                        this.last_activity_ms
                    } else {
                        let now_ms = monotonic_ms();
                        this.last_activity_ms = now_ms;
                        match Instant::now().checked_add(idle) {
                            Some(deadline) => match &mut this.sleep {
                                Some(sleep) => sleep.as_mut().reset(deadline),
                                None => {
                                    this.sleep = Some(Box::pin(tokio::time::sleep_until(deadline)))
                                }
                            },
                            None => this.sleep = None,
                        }
                        now_ms
                    };
                    let Some(sleep) = this.sleep.as_mut() else {
                        return Poll::Pending;
                    };
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => {
                            let now_ms = monotonic_ms();
                            let updated_ms = this
                                .progress
                                .as_deref()
                                .map_or(0, UploadProgress::last_activity_ms);
                            if updated_ms > last_ms && now_ms.saturating_sub(updated_ms) < idle_ms {
                                this.last_activity_ms = updated_ms;
                                let rem = Duration::from_millis(
                                    idle_ms - now_ms.saturating_sub(updated_ms),
                                );
                                match Instant::now().checked_add(rem) {
                                    Some(deadline) => sleep.as_mut().reset(deadline),
                                    None => {
                                        this.sleep = None;
                                        return Poll::Pending;
                                    }
                                }
                            } else {
                                this.done = true;
                                this.errored = true;
                                this.sleep = None;
                                this.lease = None;
                                if let Some(p) = this.h2_permit.take() {
                                    p.mark_discard();
                                }
                                return Poll::Ready(Some(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "upstream response body timed out",
                                )
                                .into())));
                            }
                        }
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

fn upstream_body(
    body: Incoming,
    idle: Option<Duration>,
    progress: Option<Arc<UploadProgress>>,
    mut lease: Option<Box<crate::http1_pool::Lease>>,
    h2_permit: Option<Arc<crate::h2c_pool::H2StreamPermit>>,
    telemetry_ip: Option<IpAddr>,
    mut telemetry_guard: Option<Box<crate::blocking_telemetry::StreamDropGuard>>,
) -> Body {
    if body.is_end_stream() {
        drop(body);
        let upload_done = upload_finished(progress.as_ref());
        if let Some(p) = h2_permit
            && !upload_done
        {
            p.mark_discard();
        }
        if let Some(mut g) = telemetry_guard.take() {
            if upload_done {
                g.mark_clean();
            } else if let Some(p) = &progress {
                g.add_upload_bytes(p.ul_bytes.load(Ordering::Relaxed));
            }
        }
        if let Some(lease) = lease.take()
            && upload_done
        {
            lease.recycle();
        }
        return Body::Empty;
    }
    if let Some(g) = telemetry_guard.as_mut() {
        g.set_has_download();
    }
    Body::Upstream(UpstreamBody {
        body,
        idle,
        progress,
        lease,
        h2_permit,
        telemetry: telemetry_ip.map(|ip| Box::new((ip, 0))),
        telemetry_guard,
        sleep: None,
        last_activity_ms: 0,
        done: false,
        errored: false,
    })
}

async fn file_response(
    request: &Request<Option<Incoming>>,
    files: Arc<crate::static_files::StaticFiles>,
    file: Arc<crate::static_files::CachedFile>,
    stripped_prefix: Option<&str>,
) -> Result<Response<Body>, RouteError> {
    use crate::static_files::FileReply;
    static FILE_IO_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

    let head = request.method() == Method::HEAD;
    let reply;
    let mut selected = file;
    let body = if selected.body.is_some() {
        reply = selected.evaluate(request.headers(), head);
        let bytes = match (&reply, &selected.body) {
            (FileReply::Full, Some(bytes)) if !head => bytes.clone(),
            (FileReply::Partial(range), Some(bytes)) if !head => {
                bytes.slice(range.start as usize..range.end as usize)
            }
            _ => Bytes::new(),
        };
        Body::from_bytes(bytes)
    } else {
        let opened = {
            let _permit = FILE_IO_SEMAPHORE.acquire().await;
            let files = files.clone();
            let file = selected.clone();
            tokio::task::spawn_blocking(move || files.open_for_streaming_checked(&file)).await
        };
        let (opened, current) = match opened {
            Ok(Ok(pair)) => pair,
            Ok(Err(error)) => return Err(RouteError::new(error.status(), error.message())),
            Err(_) => {
                return Err(RouteError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not open file\n",
                ));
            }
        };
        selected = current;
        reply = selected.evaluate(request.headers(), head);
        if head {
            drop(opened);
            Body::Empty
        } else {
            match &reply {
                FileReply::Status(_) => Body::Empty,
                FileReply::Full | FileReply::Partial(_) => {
                    let (start, end) = if let FileReply::Partial(range) = &reply {
                        (range.start, range.end)
                    } else {
                        (0, selected.length)
                    };
                    if start >= end {
                        Body::Empty
                    } else {
                        #[cfg(unix)]
                        {
                            let shared_file = Arc::new(opened);
                            let stream = futures_util::stream::unfold(
                                (shared_file, start, end),
                                |(file, pos, end)| async move {
                                    if pos >= end {
                                        return None;
                                    }
                                    let to_read = (end - pos).min(256 * 1024) as usize;
                                    let _permit = FILE_IO_SEMAPHORE.acquire().await;
                                    let f = Arc::clone(&file);
                                    match tokio::task::spawn_blocking(move || {
                                        use std::os::unix::fs::FileExt;
                                        let mut buf = vec![0u8; to_read];
                                        match f.read_at(&mut buf, pos) {
                                            Ok(0) => Ok(None),
                                            Ok(n) => {
                                                buf.truncate(n);
                                                Ok(Some(Bytes::from(buf)))
                                            }
                                            Err(e) => Err(BoxError::from(e)),
                                        }
                                    })
                                    .await
                                    {
                                        Ok(Ok(Some(bytes))) => {
                                            let next_pos = pos.saturating_add(bytes.len() as u64);
                                            Some((Ok(Frame::data(bytes)), (file, next_pos, end)))
                                        }
                                        Ok(Ok(None)) => None,
                                        Ok(Err(err)) => Some((Err(err), (file, end, end))),
                                        Err(join_err) => {
                                            Some((Err(BoxError::from(join_err)), (file, end, end)))
                                        }
                                    }
                                },
                            );
                            Body::Boxed(BodyExt::boxed(StreamBody::new(stream)))
                        }
                        #[cfg(not(unix))]
                        {
                            use futures_util::StreamExt;
                            use tokio::io::{AsyncReadExt, AsyncSeekExt};
                            use tokio_util::io::ReaderStream;
                            let mut opened = tokio::fs::File::from_std(opened);
                            if start > 0
                                && opened.seek(std::io::SeekFrom::Start(start)).await.is_err()
                            {
                                return Err(RouteError::new(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "could not seek file\n",
                                ));
                            }
                            let stream =
                                ReaderStream::with_capacity(opened.take(end - start), 128 * 1024);
                            Body::Boxed(BodyExt::boxed(StreamBody::new(
                                stream.map(|chunk| chunk.map(Frame::data).map_err(BoxError::from)),
                            )))
                        }
                    }
                }
            }
        }
    };
    let mut response = Response::new(body);
    *response.status_mut() = reply.status();
    *response.headers_mut() = selected.response_headers_for_request(
        &files.response_headers,
        &reply,
        stripped_prefix,
        request.uri().query(),
    );
    Ok(response)
}

fn parse_authority_host(authority: &str) -> Option<Cow<'_, str>> {
    let (start, end, has_upper) =
        crate::http1_proxy_fast::parse_fast_host_span(authority.as_bytes())?;
    let host = &authority[start..end];
    if !has_upper {
        Some(Cow::Borrowed(host))
    } else {
        Some(Cow::Owned(host.to_ascii_lowercase()))
    }
}

fn resolve_tls_server_name(
    configured: Option<&str>,
    client_host: Option<&str>,
) -> Option<rustls::pki_types::ServerName<'static>> {
    let raw = configured?;
    let host = if raw == "{http.request.host}" || raw == "{host}" {
        client_host?
    } else {
        raw
    };
    let normalized = parse_authority_host(host)?;
    rustls::pki_types::ServerName::try_from(normalized.into_owned()).ok()
}

fn routes_have_access_log_override(routes: &[Route]) -> bool {
    routes.iter().any(|route| match &route.action {
        Action::AccessLog(_) => true,
        Action::Handle { routes, .. } | Action::Route(routes) => {
            routes_have_access_log_override(routes)
        }
        _ => false,
    })
}

fn site_has_access_log_override(site: &Site) -> bool {
    site.config.access_log.is_some()
        || routes_have_access_log_override(&site.routes)
        || site
            .error_routes
            .iter()
            .any(|(_, routes)| routes_have_access_log_override(routes))
}

pub(crate) fn configure_tls_cipher_suites(
    provider: &mut rustls::crypto::CryptoProvider,
    config: &Config,
) {
    let all_suites = std::mem::take(&mut provider.cipher_suites);
    let find_suite =
        |target: rustls::CipherSuite| all_suites.iter().find(|s| s.suite() == target).copied();

    let pref = config.effective_tls_cipher_preference();
    let default_tls13: Vec<rustls::SupportedCipherSuite> = match pref {
        crate::config::TlsCipherPreference::Nginx => [
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        ]
        .into_iter()
        .filter_map(find_suite)
        .collect(),
        _ => {
            let mut suites: Vec<_> = all_suites
                .iter()
                .copied()
                .filter(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)))
                .collect();
            if let Some(preferred) = pref.suite() {
                suites.sort_by_key(|s| s.suite() != preferred);
            }
            suites
        }
    };

    let default_tls12: Vec<rustls::SupportedCipherSuite> = match pref {
        crate::config::TlsCipherPreference::Nginx => [
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]
        .into_iter()
        .filter_map(find_suite)
        .collect(),
        _ => all_suites
            .iter()
            .copied()
            .filter(|s| matches!(s, rustls::SupportedCipherSuite::Tls12(_)))
            .collect(),
    };

    if config.tls_ciphers.is_empty() {
        provider.cipher_suites.extend(default_tls13);
        provider.cipher_suites.extend(default_tls12);
        return;
    }

    let mut custom_tls13 = Vec::new();
    let mut custom_tls12 = Vec::new();
    let resolved =
        crate::config::resolve_tls_cipher_suites(&config.tls_ciphers).unwrap_or_default();
    for suite_id in resolved {
        if let Some(supported) = find_suite(suite_id) {
            match supported {
                rustls::SupportedCipherSuite::Tls13(_) => {
                    if !custom_tls13
                        .iter()
                        .any(|s: &rustls::SupportedCipherSuite| s.suite() == suite_id)
                    {
                        custom_tls13.push(supported);
                    }
                }
                rustls::SupportedCipherSuite::Tls12(_) => {
                    if !custom_tls12
                        .iter()
                        .any(|s: &rustls::SupportedCipherSuite| s.suite() == suite_id)
                    {
                        custom_tls12.push(supported);
                    }
                }
            }
        }
    }
    provider.cipher_suites.extend(if custom_tls13.is_empty() {
        default_tls13
    } else {
        custom_tls13
    });
    provider.cipher_suites.extend(if custom_tls12.is_empty() {
        default_tls12
    } else {
        custom_tls12
    });
}

fn site_can_fast_proxy(site: &Site, config: &Config, global_access_log: bool) -> bool {
    if site.config.has_b6_to_b15_active(config) {
        return false;
    }
    if !site.routes.is_empty() {
        // Route-level `access_log off` / `on` is checked per-request in resolve_fast_proxy_routes,
        // so a single logged or unlogged route never disables the HTTP/1 fast path for the whole site.
        return true;
    }
    !site.config.access_log.unwrap_or(global_access_log)
}

fn site_has_fast_proxy(site: &Site) -> bool {
    if !site.error_routes.is_empty() {
        return false;
    }
    if let Some(proxy) = &site.proxy {
        return proxy.fast_http1_eligible;
    }
    routes_have_fast_proxy(&site.routes)
}

fn is_unconditional_matcher(m: &Match) -> bool {
    m.paths.is_empty()
        && m.methods.is_empty()
        && m.headers.is_empty()
        && m.query.is_none()
        && m.path_regexp.is_none()
        && m.header_regexp.is_empty()
        && m.expression.is_none()
        && m.remote_ip.is_none()
        && m.client_ip.is_none()
}

fn routes_have_fast_proxy(routes: &[Route]) -> bool {
    for route in routes {
        match &route.action {
            Action::Proxy(proxy) => {
                if proxy.fast_http1_eligible {
                    return true;
                }
                if is_unconditional_matcher(&route.matcher) {
                    return false;
                }
            }
            Action::Handle {
                routes,
                strip_prefix: None,
            }
            | Action::Route(routes) => {
                if routes_have_fast_proxy(routes) {
                    return true;
                }
            }
            Action::RateLimit(_) | Action::Waf(_) if is_unconditional_matcher(&route.matcher) => {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn resolve_fast_proxy_routes<'a>(
    routes: &'a [Route],
    method: &str,
    raw_path: &str,
    direct_ip: IpAddr,
    client_ip: IpAddr,
    initial_access_log: bool,
) -> Option<&'a Arc<ProxyHandler>> {
    let mut stack: Vec<(&'a [Route], bool)> = Vec::with_capacity(4);
    stack.push((routes, false));
    let mut cached_path: Option<Cow<'_, str>> = None;
    let mut access_log = initial_access_log;
    while let Some((remaining, handled)) = stack.last_mut() {
        let Some((route, tail)) = remaining.split_first() else {
            stack.pop();
            continue;
        };
        *remaining = tail;
        if *handled && matches!(route.action, Action::Handle { .. }) {
            continue;
        }
        let m = &route.matcher;
        if !m.headers.is_empty()
            || m.query.is_some()
            || m.path_regexp.is_some()
            || !m.header_regexp.is_empty()
            || m.expression.is_some()
        {
            return None;
        }
        if let Some(set) = &m.remote_ip
            && !set.contains(direct_ip)
        {
            continue;
        }
        if let Some(set) = &m.client_ip
            && !set.contains(client_ip)
        {
            continue;
        }
        if !m.methods.is_empty() && !m.methods.iter().any(|allowed| allowed.as_str() == method) {
            continue;
        }
        if !m.paths.is_empty() {
            let norm = cached_path.get_or_insert_with(|| normalize_match_path(raw_path));
            if !m
                .paths
                .iter()
                .any(|pattern| pattern.matches(norm, raw_path))
            {
                continue;
            }
        }
        match &route.action {
            Action::AccessLog(enabled) => {
                access_log = *enabled;
            }
            Action::Handle {
                routes,
                strip_prefix: None,
            } => {
                *handled = true;
                stack.push((routes, false));
            }
            Action::Route(routes) => {
                stack.push((routes, false));
            }
            Action::Proxy(proxy) => {
                return (!access_log && proxy.fast_http1_eligible).then_some(proxy);
            }
            _ => return None,
        }
    }
    None
}

fn authorities_match(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        http::uri::Authority::try_from(a.as_bytes()),
        http::uri::Authority::try_from(b.as_bytes()),
    ) else {
        return false;
    };
    a.port_u16() == b.port_u16()
        && a.host()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(b.host().trim_end_matches('.'))
}

fn validate_request_host<B>(request: &Request<B>) -> Result<Cow<'_, str>, &'static str> {
    let mut host_headers = request.headers().get_all(HOST).iter();
    let host_header = match (host_headers.next(), host_headers.next()) {
        (_, Some(_)) => return Err("duplicate Host header\n"),
        (Some(value), None) => {
            let text = value.to_str().map_err(|_| "invalid Host header\n")?;
            if parse_authority_host(text).is_none() {
                return Err("invalid Host header\n");
            }
            Some(text)
        }
        (None, None) => None,
    };
    let uri_authority = match request.uri().authority() {
        Some(authority) => {
            let text = authority.as_str();
            if parse_authority_host(text).is_none() {
                return Err("invalid request authority\n");
            }
            Some(text)
        }
        None => None,
    };
    if let (Some(uri_auth), Some(hdr_auth)) = (uri_authority, host_header)
        && !authorities_match(uri_auth, hdr_auth)
    {
        return Err("mismatched Host and request authority\n");
    }
    match uri_authority.or(host_header) {
        Some(authority) => parse_authority_host(authority).ok_or("invalid Host header\n"),
        None if matches!(
            request.version(),
            http::Version::HTTP_11 | http::Version::HTTP_2
        ) =>
        {
            Err("missing Host header\n")
        }
        None => Ok(Cow::Borrowed("")),
    }
}

fn request_host(request: &Request<Option<Incoming>>) -> Option<Cow<'_, str>> {
    request_host_parts(request)
}

fn request_host_parts<B>(request: &Request<B>) -> Option<Cow<'_, str>> {
    let authority = request.uri().authority().map_or_else(
        || request.headers().get(HOST)?.to_str().ok(),
        |authority| Some(authority.as_str()),
    )?;
    parse_authority_host(authority)
}

const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

fn prepare_proxy_headers(
    headers: &mut HeaderMap,
    uri: &Uri,
    peer: Option<&Peer>,
    ips: Option<ClientIpInfo>,
    trusted_proxies_enabled: bool,
    client_ip_headers: &[HeaderName],
    secure: bool,
) -> Result<bool, header::InvalidHeaderValue> {
    let peer_was_trusted = ips.is_some_and(|info| info.trusted);
    let uri_host = uri
        .authority()
        .map(|authority| HeaderValue::from_str(authority.as_str()))
        .transpose()?;
    let host = uri_host.clone().or_else(|| headers.get(HOST).cloned());
    let trailers = header_has_token(headers, header::TE, "trailers");
    let te_nominated = strip_hop_by_hop_headers(headers);
    if trusted_proxies_enabled && !peer_was_trusted {
        for name in client_ip_headers {
            if *name != X_FORWARDED_FOR {
                headers.remove(name);
            }
        }
    }
    if let Some(host) = host {
        if uri_host.is_some() {
            headers.insert(HOST, host.clone());
        } else {
            headers.entry(HOST).or_insert_with(|| host.clone());
        }
        headers.insert(X_FORWARDED_HOST, host);
    } else {
        headers.remove(X_FORWARDED_HOST);
    }
    let preserve_proto = peer_was_trusted
        && single_header(headers, X_FORWARDED_PROTO)
            .is_some_and(|v| v.eq_ignore_ascii_case("http") || v.eq_ignore_ascii_case("https"));
    if !preserve_proto {
        headers.insert(
            X_FORWARDED_PROTO,
            HeaderValue::from_static(if secure { "https" } else { "http" }),
        );
    }
    if let Some(peer) = peer {
        if peer_was_trusted {
            if let Some(info) = ips
                && info.from_dedicated_header
            {
                // When a dedicated authoritative header (e.g. CF-Connecting-IP) provided
                // client_ip from a trusted proxy, rebuild X-Forwarded-For from the verified
                // client_ip instead of prepending potentially client-spoofed XFF entries.
                if info.client_ip != info.direct_ip {
                    let value = format!(
                        "{}, {}",
                        info.client_ip,
                        peer.forwarded_for.to_str().unwrap_or_default()
                    );
                    headers.insert(X_FORWARDED_FOR, HeaderValue::try_from(value)?);
                } else {
                    headers.insert(X_FORWARDED_FOR, peer.forwarded_for.clone());
                }
            } else {
                let mut combined = Vec::new();
                let mut saw_non_ascii = false;
                for value in headers.get_all(X_FORWARDED_FOR) {
                    let bytes = value.as_bytes();
                    if !bytes.is_ascii() {
                        saw_non_ascii = true;
                        break;
                    }
                    let trimmed = trim_ascii_ows(bytes);
                    if !trimmed.is_empty() {
                        if !combined.is_empty() {
                            combined.extend_from_slice(b", ");
                        }
                        combined.extend_from_slice(trimmed);
                    }
                }
                if saw_non_ascii {
                    if let Some(info) = ips
                        && info.client_ip != info.direct_ip
                    {
                        let value = format!(
                            "{}, {}",
                            info.client_ip,
                            peer.forwarded_for.to_str().unwrap_or_default()
                        );
                        headers.insert(X_FORWARDED_FOR, HeaderValue::try_from(value)?);
                    } else {
                        headers.insert(X_FORWARDED_FOR, peer.forwarded_for.clone());
                    }
                } else if !combined.is_empty() {
                    combined.extend_from_slice(b", ");
                    combined.extend_from_slice(peer.forwarded_for.as_bytes());
                    headers.insert(X_FORWARDED_FOR, HeaderValue::from_bytes(&combined)?);
                } else if let Some(info) = ips
                    && info.client_ip != info.direct_ip
                {
                    let value = format!(
                        "{}, {}",
                        info.client_ip,
                        peer.forwarded_for.to_str().unwrap_or_default()
                    );
                    headers.insert(X_FORWARDED_FOR, HeaderValue::try_from(value)?);
                } else {
                    headers.insert(X_FORWARDED_FOR, peer.forwarded_for.clone());
                }
            }
        } else {
            headers.insert(X_FORWARDED_FOR, peer.forwarded_for.clone());
        }
    } else {
        headers.remove(X_FORWARDED_FOR);
    }
    Ok(trailers && !te_nominated)
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) -> bool {
    let mut te_nominated = false;
    if headers.contains_key(CONNECTION) {
        let extra = headers
            .get_all(CONNECTION)
            .iter()
            .skip(1)
            .cloned()
            .collect::<Vec<_>>();
        let first = headers.remove(CONNECTION);
        for value in first.into_iter().chain(extra) {
            let raw = value.as_bytes();
            if raw.eq_ignore_ascii_case(b"keep-alive") {
                continue;
            }
            for raw_name in raw.split(|&b| b == b',') {
                let name = trim_ascii_ows(raw_name);
                if name.is_empty() {
                    continue;
                }
                if name.eq_ignore_ascii_case(b"te") {
                    te_nominated = true;
                } else if name.eq_ignore_ascii_case(b"keep-alive")
                    || name.eq_ignore_ascii_case(b"content-length")
                {
                    continue;
                } else if name.eq_ignore_ascii_case(b"close") {
                    headers.remove(HeaderName::from_static("close"));
                } else if let Ok(header_name) = HeaderName::from_bytes(name) {
                    headers.remove(header_name);
                }
            }
        }
    }
    static HOP_HEADERS: [HeaderName; 8] = [
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        UPGRADE,
    ];
    for name in &HOP_HEADERS {
        headers.remove(name);
    }
    te_nominated
}

fn add_configured_headers(headers: &mut HeaderMap, config: &SiteConfig) {
    for (name, value) in config.ordered_response_headers() {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) else {
            warn!(header = name, "ignoring invalid configured response header");
            continue;
        };
        headers.insert(name, value);
    }
}

pub fn text_response(status: StatusCode, text: &str) -> Response<Body> {
    let mut response = Response::new(Body::from_bytes(Bytes::copy_from_slice(text.as_bytes())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::static_files::safe_relative_path;
    use futures_util::StreamExt;
    use http_body_util::{Empty, Full};

    use super::*;

    fn site(host: &str) -> SiteConfig {
        SiteConfig {
            hosts: vec![host.to_owned()],
            tls: false,
            ..SiteConfig::default()
        }
    }

    #[tokio::test]
    async fn respond_takes_precedence_over_reverse_proxy() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let config = crate::caddyfile::parse(&format!(
            "http://health.test {{\n  reverse_proxy {addr}\n  respond /api* 403\n  respond /api/ready ok 201\n  respond /api/no-content ignored 204\n  header X-Health configured\n}}"
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (client, relay) = tokio::io::duplex(4096);
        let relay_task = tokio::spawn(serve_connection(relay, server, addr, false));
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let client_task = tokio::spawn(connection);
        let upstream_task = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|_| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            b"upstream",
                        ))))
                    }),
                )
                .await
                .unwrap();
        });
        for (method, path, status, length, expected) in [
            (Method::GET, "/API//./%72eady?probe=1", 201, Some("2"), "ok"),
            (Method::HEAD, "/api/ready", 201, Some("2"), ""),
            (Method::GET, "/api/unready", 403, Some("0"), ""),
            (Method::GET, "/api/no-content", 204, None, ""),
            (Method::GET, "/proxy", 200, Some("8"), "upstream"),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(HOST, "health.test")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let response = timeout(Duration::from_secs(5), sender.send_request(request))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()["x-health"], "configured");
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .map(|v| v.to_str().unwrap()),
                length
            );
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                expected
            );
        }
        drop(sender);
        client_task.await.unwrap().unwrap();
        relay_task.await.unwrap().unwrap();
        upstream_task.abort();
    }

    #[tokio::test]
    async fn http2_client_can_reach_http1_only_https_upstream() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = crate::caddyfile::parse(&format!(
            "http://relay.test {{ reverse_proxy https://localhost:{} }}",
            upstream.local_addr().unwrap().port(),
        ))
        .unwrap();
        let pem = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pem.cert.der().clone()).unwrap();
        let client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut upstream_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![pem.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(pem.signing_key.serialize_der()).into(),
            )
            .unwrap();
        upstream_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut server = Server::new(config).unwrap();
        Arc::get_mut(&mut server.clients).unwrap().client = Client::builder(TokioExecutor::new())
            .build(
                hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(client_tls)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .build(),
            );
        let (relay, client) = tokio::io::duplex(8192);
        let relay = tokio::spawn(serve_connection(
            relay,
            Arc::new(server),
            upstream.local_addr().unwrap(),
            false,
        ));
        let backend = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let io = TlsAcceptor::from(Arc::new(upstream_tls))
                .accept(socket)
                .await
                .unwrap();
            assert_eq!(io.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(io),
                    service_fn(|request: Request<Incoming>| async move {
                        assert_eq!(request.version(), http::Version::HTTP_11);
                        assert_eq!(request.uri().path(), "/h2-to-h1");
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            b"upstream",
                        ))))
                    }),
                )
                .await
                .unwrap();
        });
        timeout(Duration::from_secs(5), async {
            let (mut tx, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            let connection = tokio::spawn(conn);
            let response = tx
                .send_request(
                    Request::get("http://relay.test/h2-to-h1")
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "upstream"
            );
            connection.abort();
        })
        .await
        .unwrap();
        relay.abort();
        backend.abort();
    }

    #[tokio::test]
    async fn h2c_relay_preserves_grpc_streaming_and_trailers() {
        grpc_exchange(false).await;
    }

    #[tokio::test]
    async fn grpc_preserves_streaming_and_trailers_after_a_proxy_v2_header() {
        grpc_exchange(true).await;
    }

    async fn grpc_exchange(with_proxy: bool) {
        use futures_util::stream;
        use hyper::{client::conn::http2, server::conn::http2 as h2_server};
        use tokio::{net::TcpStream, sync::oneshot};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = frontend.local_addr().unwrap();
        let config = crate::caddyfile::parse(&format!(
            "http://grpc.test {{\n handle /test.Service/* {{\n reverse_proxy h2c://{} {}\n }}\n handle {{\n respond 404\n }}\n}}",
            upstream.local_addr().unwrap(),
            if with_proxy { "{ proxy_protocol v2 }" } else { "" },
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (continue_upload, upload) = oneshot::channel();
        let initial_message = Bytes::from_static(b"\0\0\0\0\x01a");
        let final_message = Bytes::from_static(b"\0\0\0\0\x01b");
        let (upload_a, upload_b) = (initial_message.clone(), final_message.clone());
        let (upstream_a, upstream_b) = (initial_message.clone(), final_message.clone());

        let (stream, peer) = tokio::join!(TcpStream::connect(addr), frontend.accept());
        let (relay, peer) = peer.unwrap();
        let addresses = Addresses {
            source: peer,
            destination: addr,
        };
        let relay_task = tokio::spawn(serve_connection_with_drain(
            relay,
            server,
            peer,
            false,
            crate::runtime::Connections {
                addresses: Some(addresses),
                ..Default::default()
            },
        ));
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            if with_proxy {
                assert_eq!(
                    proxy_protocol::read(&mut stream).await.unwrap(),
                    Some(addresses)
                );
            }
            let service = service_fn(move |request: Request<Incoming>| {
                let (upstream_a, upstream_b) = (upstream_a.clone(), upstream_b.clone());
                async move {
                    assert_eq!(request.version(), http::Version::HTTP_2);
                    assert_eq!(
                        request.uri().path_and_query().unwrap().as_str(),
                        "/test.Service/Tunnel?q=1"
                    );
                    assert_eq!(request.headers()[header::TE], "trailers");
                    assert_eq!(request.uri().authority().unwrap().as_str(), "grpc.test");
                    let frames =
                        stream::unfold((request.into_body(), 0), move |(mut body, step)| {
                            let (a, b) = (upstream_a.clone(), upstream_b.clone());
                            async move {
                                let frame = match step {
                                    0 | 1 => {
                                        let data = body
                                            .frame()
                                            .await
                                            .unwrap()
                                            .unwrap()
                                            .into_data()
                                            .unwrap();
                                        assert_eq!(data, if step == 0 { a } else { b });
                                        Frame::data(data)
                                    }
                                    2 => {
                                        while let Some(frame) = body.frame().await {
                                            assert!(frame.unwrap().into_data().unwrap().is_empty());
                                        }
                                        let mut trailers = HeaderMap::new();
                                        trailers
                                            .insert("grpc-status", HeaderValue::from_static("0"));
                                        Frame::trailers(trailers)
                                    }
                                    _ => return None,
                                };
                                Some((Ok::<_, Infallible>(frame), (body, step + 1)))
                            }
                        });
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header(header::CONTENT_TYPE, "application/grpc")
                            .body(StreamBody::new(frames))
                            .unwrap(),
                    )
                }
            });
            h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await
        });
        let (mut client, conn) =
            http2::handshake(TokioExecutor::new(), TokioIo::new(stream.unwrap()))
                .await
                .unwrap();
        let client_task = tokio::spawn(conn);
        timeout(Duration::from_secs(5), async {
            let frames = stream::iter([Ok::<_, Infallible>(Frame::data(upload_a))]).chain(
                stream::once(async move {
                    upload.await.unwrap();
                    Ok(Frame::data(upload_b))
                }),
            );
            let request = Request::post("https://grpc.test/test.Service/Tunnel?q=1")
                .version(http::Version::HTTP_2)
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(header::TE, "trailers")
                .body(StreamBody::new(frames.boxed()))
                .unwrap();
            let response = client.send_request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/grpc");
            let mut body = response.into_body();
            assert_eq!(
                body.frame().await.unwrap().unwrap().into_data().unwrap(),
                initial_message
            );
            continue_upload.send(()).unwrap();
            assert_eq!(
                body.frame().await.unwrap().unwrap().into_data().unwrap(),
                final_message
            );
            let trailers = body
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_trailers()
                .unwrap();
            assert_eq!(trailers["grpc-status"], "0");
            assert!(body.frame().await.is_none());
        })
        .await
        .unwrap();
        client_task.abort();
        relay_task.abort();
        upstream_task.abort();
    }

    async fn read_header(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 8192);
            bytes.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(bytes).unwrap().to_ascii_lowercase()
    }

    async fn websocket_exchange(accept: &'static str, expected: &'static str, with_proxy: bool) {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpStream,
        };

        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = frontend.local_addr().unwrap();
        let config = crate::caddyfile::parse(&format!(
            "http://ws.test {{\n handle_path /socket/* {{\n reverse_proxy {} {}\n }}\n handle {{\n respond 404\n }}\n}}",
            upstream.local_addr().unwrap(),
            if with_proxy { "{ proxy_protocol v1 }" } else { "" },
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        timeout(Duration::from_secs(5), async {
            let backend = async {
                let (mut stream, _) = upstream.accept().await.unwrap();
                if with_proxy {
                    let addresses = proxy_protocol::read(&mut stream).await.unwrap().unwrap();
                    assert_eq!(addresses.destination, address);
                }
                let request = read_header(&mut stream).await;
                assert!(request.starts_with("get /ws?mode=test http/1.1\r\n"));
                assert!(request.contains("\r\nconnection: upgrade\r\n"));
                assert!(request.contains("\r\nupgrade: websocket\r\n"));
                assert!(request.contains("\r\nhost: ws.test\r\n"));
                assert!(!request.contains("\r\nx-hop:"));
                let early_frame = [0x82, 0x02, b'o', b'k'];
                let mut reply = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes();
                reply.extend_from_slice(&early_frame);
                stream.write_all(&reply).await.unwrap();
                if expected == "101" {
                    let mut masked_frame = [0; 8];
                    stream.read_exact(&mut masked_frame).await.unwrap();
                    assert_eq!(masked_frame, [0x82, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
                    stream.write_all(&[0x82, 0x02, b'h', b'i']).await.unwrap();
                }
            };
            let relay = async {
                let (stream, peer) = frontend.accept().await.unwrap();
                let addresses = Addresses { source: peer, destination: address };
                serve_connection_with_drain(stream, server, peer, false, crate::runtime::Connections {addresses: Some(addresses), ..Default::default()}).await.unwrap();
            };
            let client = async {
                let mut stream = TcpStream::connect(address).await.unwrap();
                stream.write_all(b"GET /socket/ws?mode=test HTTP/1.1\r\nHost: ws.test\r\nConnection: keep-alive, UpGrAdE, X-Hop\r\nUpgrade: websocket\r\nX-Hop: strip-me\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
                let response = read_header(&mut stream).await;
                assert!(response.starts_with(&format!("http/1.1 {expected} ")), "{response}");
                if expected == "101" {
                    assert!(response.contains("\r\nupgrade: websocket\r\n"));
                    let mut frame = [0; 4];
                    stream.read_exact(&mut frame).await.unwrap();
                    assert_eq!(frame, [0x82, 0x02, b'o', b'k']);
                    stream.write_all(&[0x82, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]).await.unwrap();
                    stream.read_exact(&mut frame).await.unwrap();
                    assert_eq!(frame, [0x82, 0x02, b'h', b'i']);
                }
            };
            tokio::join!(backend, relay, client);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn websocket_upgrade_relays_frames_in_both_directions() {
        websocket_exchange("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "101", false).await;
    }

    #[tokio::test]
    async fn websocket_relays_frames_after_a_proxy_v1_header() {
        websocket_exchange("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "101", true).await;
    }

    #[tokio::test]
    async fn invalid_upstream_websocket_accept_does_not_upgrade() {
        websocket_exchange("invalid-accept", "502", false).await;
    }

    #[test]
    fn proxy_keeps_the_original_host_header() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("www.example.com"));
        let http = Upstream::new("http://127.0.0.1:9000").unwrap();
        let uri = Uri::from_static("/");
        prepare_proxy_headers(&mut headers, &uri, None, None, false, &[], false).unwrap();
        http.apply_host(&mut headers);
        assert_eq!(headers[HOST], "www.example.com");
        assert_eq!(headers[X_FORWARDED_HOST], "www.example.com");
        assert_eq!(headers["x-forwarded-proto"], "http");

        let mut headers = HeaderMap::new();
        headers.insert(X_FORWARDED_HOST, HeaderValue::from_static("untrusted"));
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("203.0.113.7"));
        prepare_proxy_headers(&mut headers, &uri, None, None, false, &[], true).unwrap();
        http.apply_host(&mut headers);
        assert!(!headers.contains_key(X_FORWARDED_HOST));
        assert!(!headers.contains_key(X_FORWARDED_FOR));
        assert_eq!(headers[HOST], "127.0.0.1:9000");
        assert_eq!(headers["x-forwarded-proto"], "https");
    }

    #[test]
    fn proxy_replaces_untrusted_x_forwarded_for() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("other"));
        let peer = Peer::new("198.51.100.4:1234".parse().unwrap()).unwrap();
        prepare_proxy_headers(
            &mut headers,
            &Uri::from_static("/"),
            Some(&peer),
            None,
            false,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            single_header(&headers, X_FORWARDED_FOR),
            Some("198.51.100.4")
        );
    }

    #[test]
    fn proxy_prepares_headers_before_applying_per_upstream_host() {
        let uri = Uri::from_static("http://public.example:8080/test");
        let peer = Peer::new("[2001:db8::1]:4321".parse().unwrap()).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("client.example"));
        headers.insert(CONNECTION, HeaderValue::from_static("x-drop, Close"));
        headers.append(CONNECTION, HeaderValue::from_static("Connection, tE"));
        headers.append(
            CONNECTION,
            HeaderValue::from_bytes(b"\xff, x-keep").unwrap(),
        );
        headers.insert(header::TE, HeaderValue::from_static("Trailers"));
        for name in ["close", "x-drop", "x-keep"] {
            headers.insert(name, HeaderValue::from_static("1"));
        }
        assert!(
            !prepare_proxy_headers(&mut headers, &uri, Some(&peer), None, false, &[], false)
                .unwrap()
        );
        assert!(!headers.contains_key(CONNECTION));
        assert!(!headers.contains_key(header::TE));
        assert!(!headers.contains_key("x-drop"));
        assert!(!headers.contains_key("close"));
        assert!(!headers.contains_key("x-keep"));
        assert_eq!(headers[X_FORWARDED_FOR], "2001:db8::1");
        assert_eq!(headers[X_FORWARDED_HOST], "public.example:8080");
        let http = Upstream::new("http://origin.example").unwrap();
        http.apply_host(&mut headers);
        assert_eq!(headers[HOST], "public.example:8080");
        Upstream::new("https://other.example:8443")
            .unwrap()
            .apply_host(&mut headers);
        assert_eq!(headers[HOST], "other.example:8443");
        assert_eq!(headers[X_FORWARDED_HOST], "public.example:8080");

        headers.insert(
            CONNECTION,
            HeaderValue::from_static("HOST, x-forwarded-proto"),
        );
        headers.insert(header::TE, HeaderValue::from_static("deflate, Trailers"));
        assert!(prepare_proxy_headers(&mut headers, &uri, None, None, false, &[], true).unwrap());
        assert_eq!(headers[HOST], "public.example:8080");
        assert_eq!(headers[X_FORWARDED_PROTO], "https");
        assert!(!headers.contains_key(header::TE));
    }

    #[test]
    fn proxy_cached_response_headers_preserve_replacement_order() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut config = site("*");
        config
            .response_headers
            .insert("X-Site".into(), "first".into());
        config
            .response_headers
            .insert("x-site".into(), "last".into());
        let server = Server::new(Config {
            sites: vec![config],
            ..Config::default()
        })
        .unwrap();
        let site = &server.sites[0];
        let mut headers = HeaderMap::new();
        headers.append("x-site", HeaderValue::from_static("one"));
        headers.append("x-site", HeaderValue::from_static("two"));
        let mut expected = headers.clone();
        add_configured_headers(&mut expected, &site.config);
        site.apply_proxy_response_headers(&mut headers);
        assert_eq!(headers, expected);
        assert_eq!(headers["x-site"], "last");
    }

    #[test]
    fn selects_exact_then_single_label_wildcard_then_catchall() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = Server::new(Config {
            sites: vec![site("*"), site("*.example.com"), site("APP.example.com")],
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            server.site("app.example.com", false).unwrap().config.hosts,
            ["APP.example.com"]
        );
        assert_eq!(
            server
                .site("other.example.com", false)
                .unwrap()
                .config
                .hosts,
            ["*.example.com"]
        );
        assert_eq!(
            server
                .site("multi.other.example.com", false)
                .unwrap()
                .config
                .hosts,
            ["*"]
        );
        assert!(server.site("app.example.com", true).is_none());
    }

    #[test]
    fn host_matching_does_not_cross_label_boundaries() {
        assert!(site("*.example.com").matches_host("www.example.com"));
        assert!(site("example.com").matches_host("example.com"));
        assert!(!site("*.example.com").matches_host("example.com"));
        assert!(!site("*.example.com").matches_host("notexample.com"));
    }

    #[test]
    fn host_matching_ignores_case_in_patterns_and_requests() {
        assert!(site("*.EXAMPLE.com").matches_host("www.example.com"));
        assert!(site("*.example.com").matches_host("WWW.EXAMPLE.COM"));
        assert!(site("EXAMPLE.com").matches_host("example.com"));
        assert!(site("example.com").matches_host("Example.Com"));
        assert!(site("*.example.com").matches_host("www.example.com."));
    }

    #[test]
    fn request_hosts_remove_ports_and_trailing_dots() {
        let request = Request::builder()
            .uri("/")
            .header(HOST, "www.example.com:8443")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(
            request_host_parts(&request).as_deref(),
            Some("www.example.com")
        );
        let request = Request::builder()
            .uri("/")
            .header(HOST, "WWW.example.com.")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(
            request_host_parts(&request).as_deref(),
            Some("www.example.com")
        );
    }

    #[test]
    fn hop_headers_and_nominated_headers_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-remove-me"),
        );
        headers.insert("x-remove-me", HeaderValue::from_static("private"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=30"));
        headers.insert("te", HeaderValue::from_static("trailers"));
        headers.insert("x-keep", HeaderValue::from_static("yes"));
        strip_hop_by_hop_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["x-keep"], "yes");
    }

    #[test]
    fn static_paths_reject_traversal_and_null_bytes() {
        for path in ["/../secret", "/a/../../secret", "/a%2f..%2fsecret", "/%00"] {
            assert_eq!(safe_relative_path(path), None);
        }
        assert_eq!(safe_relative_path("/"), Some(std::path::PathBuf::new()));
        assert_eq!(
            safe_relative_path("/a.txt"),
            Some(std::path::PathBuf::from("a.txt"))
        );
    }

    #[test]
    fn host_validation_blocks_spoofing_duplicates_and_wildcard_open_redirects() {
        // Zero-allocation borrow for lowercase ASCII host.
        let ok_req = Request::builder()
            .uri("/")
            .header(HOST, "api.example.com:8443")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let host = validate_request_host(&ok_req).unwrap();
        assert!(matches!(host, Cow::Borrowed("api.example.com")));

        // IPv6 bracketed host is lowercased; unclosed bracket is rejected.
        let v6_req = Request::builder()
            .uri("/")
            .header(HOST, "[2001:DB8::1]:8443")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(validate_request_host(&v6_req).unwrap(), "[2001:db8::1]");
        let bad_v6 = Request::builder()
            .uri("/")
            .header(HOST, "[2001:db8::1")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(validate_request_host(&bad_v6).is_err());

        // Missing Host on HTTP/1.1 is rejected; HTTP/1.0 allows empty host.
        let missing_h11 = Request::builder()
            .version(http::Version::HTTP_11)
            .uri("/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(validate_request_host(&missing_h11).is_err());
        let missing_h10 = Request::builder()
            .version(http::Version::HTTP_10)
            .uri("/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(validate_request_host(&missing_h10).unwrap(), "");

        // Duplicate Host headers rejected.
        let mut dup = Request::builder()
            .uri("/")
            .header(HOST, "a.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        dup.headers_mut()
            .append(HOST, HeaderValue::from_static("b.example.com"));
        assert!(validate_request_host(&dup).is_err());

        // Mismatched URI authority and Host header rejected.
        let mismatch = Request::builder()
            .uri("http://a.example.com/path")
            .header(HOST, "b.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(validate_request_host(&mismatch).is_err());

        // Malicious wildcard-label payloads rejected both by host validation and HostRoutes.
        let mut routes = HostRoutes::default();
        routes.insert("*.example.com", 0);
        for evil in [
            "3627733489/.example.com",
            "evil\\.example.com",
            "attacker@a.example.com",
            "bad host.example.com",
        ] {
            let req = Request::builder()
                .uri("/login")
                .header(HOST, evil)
                .body(Empty::<Bytes>::new())
                .unwrap();
            assert!(validate_request_host(&req).is_err(), "{evil}");
            assert_eq!(routes.matched(evil), None, "{evil}");
        }
        assert_eq!(routes.matched("sub-1.example.com"), Some(0));
    }

    #[test]
    fn strip_route_prefix_normalizes_non_canonical_paths_and_double_slashes() {
        for (input, expected) in [
            ("/api/secret", "/secret"),
            ("//api/secret", "/secret"),
            ("/./api/secret", "/secret"),
            ("/x/../api/secret", "/secret"),
            ("/api//foo", "/foo"),
            ("/api", "/"),
            ("/%61pi/item%201", "/item%201"),
        ] {
            let mut uri: Uri = input.parse().unwrap();
            strip_route_prefix(&mut uri, "/api").unwrap();
            assert_eq!(uri.path(), expected, "input={input}");
        }
    }

    #[test]
    fn path_matcher_handles_escaped_case_backtracking_and_glob_with_stars() {
        let escaped = PathMatcher::new("/API%2FTest").unwrap();
        assert!(escaped.matches("/api/test", "/API%2FTest"));
        assert!(escaped.matches("/api/test", "/api%2ftest"));
        assert!(!escaped.matches("/api/test", "/API/Test"));

        let backtrack = PathMatcher::new("/a/%*a/b").unwrap();
        assert!(backtrack.matches("/a/banana/b", "/a/banana/b"));
        assert!(backtrack.matches("/a/bananA/b", "/a/bananA/b"));

        let glob_q = PathMatcher::new("/v?/*").unwrap();
        assert!(glob_q.matches("/v1/items", "/v1/items"));
        assert!(!glob_q.matches("/v10/items", "/v10/items"));

        let glob_cls = PathMatcher::new("/v[12]/*").unwrap();
        assert!(glob_cls.matches("/v2/items", "/v2/items"));
        assert!(!glob_cls.matches("/v3/items", "/v3/items"));
    }

    #[test]
    fn empty_query_matcher_rejects_malformed_queries() {
        let empty = BTreeMap::new();
        assert!(query_matches(&empty, &Uri::from_static("/path")));
        assert!(query_matches(&empty, &Uri::from_static("/path?")));
        assert!(!query_matches(&empty, &Uri::from_static("/path?a=1;b=2")));
        assert!(!query_matches(&empty, &Uri::from_static("/path?a=%ZZ")));
    }

    #[test]
    fn response_headers_supports_independent_defaults_and_compound_defer_prefixes() {
        let ops = vec![
            crate::routes::ResponseHeader {
                name: "?X-A".into(),
                value: Some("default-a".into()),
                replacement: None,
            },
            crate::routes::ResponseHeader {
                name: "?X-B".into(),
                value: Some("default-b".into()),
                replacement: None,
            },
            crate::routes::ResponseHeader {
                name: ">+X-Added".into(),
                value: Some("two".into()),
                replacement: None,
            },
            crate::routes::ResponseHeader {
                name: ">-X-Remove".into(),
                value: None,
                replacement: None,
            },
        ];
        let compiled = ResponseHeaders::new(&ops, false, None).unwrap();
        assert!(compiled.defer);
        let mut headers = HeaderMap::new();
        headers.insert("x-a", HeaderValue::from_static("existing-a"));
        headers.insert("x-added", HeaderValue::from_static("one"));
        headers.insert("x-remove", HeaderValue::from_static("drop-me"));
        compiled.apply(&mut headers, |s| s.to_owned());
        assert_eq!(headers["x-a"], "existing-a");
        assert_eq!(headers["x-b"], "default-b");
        assert!(!headers.contains_key("x-remove"));
        let added: Vec<_> = headers
            .get_all("x-added")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(added, vec!["one", "two"]);
    }

    #[test]
    fn connection_header_cannot_strip_content_length() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("content-length, x-custom-hop"),
        );
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        headers.insert("x-custom-hop", HeaderValue::from_static("drop"));
        strip_hop_by_hop_headers(&mut headers);
        assert_eq!(headers[header::CONTENT_LENGTH], "42");
        assert!(!headers.contains_key("x-custom-hop"));
    }

    #[tokio::test]
    async fn cel_missing_header_does_not_500_and_rejected_regex_captures_do_not_leak() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = crate::caddyfile::parse(
            r#"
            http://cel.test {
                @guarded {
                    path_regexp cap ^/items/(\d+)$
                    expression `{header.X-Auth}.startsWith("Bearer ")`
                }
                handle @guarded {
                    respond "auth {re.cap.1}"
                }
                handle {
                    respond "fallback:{re.cap.1}"
                }
            }
            "#,
        )
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let req = Request::builder()
            .uri("/items/99")
            .header(HOST, "cel.test")
            .body(None)
            .unwrap();
        let resp = server
            .handle(req, None, false, &crate::runtime::Connections::default())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        // Capture from rejected @guarded route must NOT leak into fallback route.
        assert_eq!(body, "fallback:{re.cap.1}");
    }

    #[tokio::test]
    async fn error_routes_do_not_inherit_immediate_headers_and_route_chains_rewrites() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = crate::caddyfile::parse(
            r#"
            http://routes.test {
                route /chain/* {
                    rewrite /chain/* /mid{path}
                    rewrite /mid/chain/* /done
                    respond /done ok
                }
                handle /boom {
                    header Cache-Control "public, max-age=3600"
                    error "failed" 502
                }
                handle_errors 502 {
                    respond "err:{err.status_code}"
                }
            }
            "#,
        )
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let req1 = Request::builder()
            .uri("/chain/x")
            .header(HOST, "routes.test")
            .body(None)
            .unwrap();
        let resp1 = server
            .handle(req1, None, false, &crate::runtime::Connections::default())
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(resp1.into_body().collect().await.unwrap().to_bytes(), "ok");

        let req2 = Request::builder()
            .uri("/boom")
            .header(HOST, "routes.test")
            .body(None)
            .unwrap();
        let resp2 = server
            .handle(req2, None, false, &crate::runtime::Connections::default())
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::BAD_GATEWAY);
        assert!(!resp2.headers().contains_key(header::CACHE_CONTROL));
        assert_eq!(
            resp2.into_body().collect().await.unwrap().to_bytes(),
            "err:502"
        );
    }

    #[test]
    fn escaped_path_matcher_resists_redos_and_supports_glob_metachars_after_star() {
        // ReDoS pattern with 5 wildcards against 100-byte non-matching path must finish immediately.
        let matcher = PathMatcher::new("/%2f*a*a*a*a*a*b").unwrap();
        let evil = format!("/%2f{}c", "a".repeat(100));
        let start = Instant::now();
        assert!(!matcher.matches(&evil, &evil));
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "PathMode::Escaped took {:?}",
            start.elapsed()
        );

        // Glob metacharacters (?, *, [...]) immediately after * / %*
        let m_q = PathMatcher::new("/api%2f*v?").unwrap();
        assert!(m_q.matches("/api%2ftestv1", "/api%2ftestv1"));
        assert!(!m_q.matches("/api%2ftestv12", "/api%2ftestv12"));

        let m_star_q = PathMatcher::new("/api%2f*?").unwrap();
        assert!(m_star_q.matches("/api%2fabc", "/api%2fabc"));
        assert!(!m_star_q.matches("/api%2f", "/api%2f"));

        let m_double = PathMatcher::new("/a%2f**").unwrap();
        assert!(m_double.matches("/a%2fxyz", "/a%2fxyz"));

        let m_class = PathMatcher::new("/a%2f*[0-9]").unwrap();
        assert!(m_class.matches("/a%2ftest5", "/a%2ftest5"));
        assert!(!m_class.matches("/a%2ftestx", "/a%2ftestx"));
    }

    #[tokio::test]
    async fn handle_path_strips_encoded_dot_segments_encoded_slash_and_preserves_redirect_prefix_query()
     {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir =
            std::env::temp_dir().join(format!("raddy-handle-path-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/index.html"), "hi").unwrap();

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://hp.test {{
                handle_path /api/* {{
                    respond "{{path}}"
                }}
                handle_path /app/* {{
                    root * {}
                    file_server
                }}
            }}
            "#,
            dir.display()
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());

        for uri in [
            "/%2e/api/secret",
            "/x/%2e%2e/api/secret",
            "/api%2fsecret",
            "/api/secret",
        ] {
            let req = Request::builder()
                .uri(uri)
                .header(HOST, "hp.test")
                .body(None)
                .unwrap();
            let resp = server
                .handle(req, None, false, &crate::runtime::Connections::default())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "/secret", "uri={uri}");
        }

        // Directory redirect under handle_path /app/* must keep /app prefix AND ?foo=1 query!
        let req_redir = Request::builder()
            .uri("/app/sub?foo=1")
            .header(HOST, "hp.test")
            .body(None)
            .unwrap();
        let resp_redir = server
            .handle(
                req_redir,
                None,
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(resp_redir.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            resp_redir.headers().get(LOCATION).unwrap(),
            "/app/sub/?foo=1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn response_headers_set_then_add_ordered_rewrites_and_http2_host_validation() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = crate::caddyfile::parse(
            r#"
            http://edge.test {
                handle /hdr-static {
                    header {
                        X-Foo two
                        +X-Foo one
                    }
                    respond "ok"
                }
                handle /hdr-slow {
                    header {
                        X-Foo two
                        +X-Foo one
                        -X-Unused
                    }
                    respond "ok"
                }
                route /ordered/* {
                    rewrite /ordered/a /ordered/b
                    rewrite /ordered/a /ordered/c
                    respond "{path}"
                }
            }
            "#,
        )
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());

        // Set + Add on same header must produce identical output in static and slow paths.
        let r_static = server
            .handle(
                Request::builder()
                    .uri("/hdr-static")
                    .header(HOST, "edge.test")
                    .body(None)
                    .unwrap(),
                None,
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        let r_slow = server
            .handle(
                Request::builder()
                    .uri("/hdr-slow")
                    .header(HOST, "edge.test")
                    .body(None)
                    .unwrap(),
                None,
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        let vals_static: Vec<_> = r_static
            .headers()
            .get_all("x-foo")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        let vals_slow: Vec<_> = r_slow
            .headers()
            .get_all("x-foo")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(vals_static, vec!["two", "one"]);
        assert_eq!(vals_static, vals_slow);

        // Ordered route must re-evaluate matcher on consecutive rewrites with identical matchers.
        let r_ord = server
            .handle(
                Request::builder()
                    .uri("/ordered/a")
                    .header(HOST, "edge.test")
                    .body(None)
                    .unwrap(),
                None,
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_ord.into_body().collect().await.unwrap().to_bytes(),
            "/ordered/b"
        );

        // HTTP/2 request missing both :authority and Host must be rejected with 400.
        let h2_missing_host = Request::builder()
            .version(http::Version::HTTP_2)
            .uri("/hdr-static")
            .body(())
            .unwrap();
        assert!(validate_request_host(&h2_missing_host).is_err());
    }

    #[tokio::test]
    async fn upgraded_websocket_survives_past_stream_idle_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8_lossy(&buf);
            let key = text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap();
            let accept = websocket_accept(&key);
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
            let mut echo = [0u8; 64];
            let n = sock.read(&mut echo).await.unwrap();
            assert_eq!(&echo[..n], b"after-idle");
            sock.write_all(b"pong-idle").await.unwrap();
            let _ = sock.shutdown().await;
        });

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://wsidle.test {{
                reverse_proxy http://{origin_addr} {{
                    stream_idle_timeout 1s
                }}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(8192);
        let peer: SocketAddr = "127.0.0.1:43220".parse().unwrap();
        let connections = crate::runtime::Connections::default();
        let conn_task = tokio::spawn(serve_http1_with_drain(
            server_io,
            server,
            peer,
            false,
            connections.clone(),
        ));

        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: wsidle.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            resp.extend_from_slice(&tmp[..n]);
        }
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101 "),
            "{}",
            String::from_utf8_lossy(&resp)
        );

        // Stay completely idle longer than stream_idle_timeout (1s): upgraded WS must NOT time out!
        tokio::time::sleep(Duration::from_millis(1350)).await;
        client.write_all(b"after-idle").await.unwrap();
        let mut reply = [0u8; 64];
        let n = timeout(Duration::from_secs(2), client.read(&mut reply))
            .await
            .expect("WS tunnel should still be alive after idle period")
            .unwrap();
        assert_eq!(&reply[..n], b"pong-idle");
        drop(client);
        conn_task.await.unwrap().unwrap();
        origin_task.await.unwrap();
    }

    #[tokio::test]
    async fn http1_pool_early_response_during_open_upload_does_not_block_next_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            // Conn 1: receives POST headers, replies immediately with 200 OK (Content-Length: 5)
            // while client upload body is still open.
            let (mut s1, _) = origin.accept().await.unwrap();
            let mut b1 = Vec::new();
            let mut tmp = [0u8; 512];
            while !b1.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s1.read(&mut tmp).await.unwrap();
                b1.extend_from_slice(&tmp[..n]);
            }
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly")
                .await
                .unwrap();

            // Conn 2: serves second unrelated request immediately while Conn 1 upload is still open.
            let (mut s2, _) = origin.accept().await.unwrap();
            let mut b2 = Vec::new();
            while !b2.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s2.read(&mut tmp).await.unwrap();
                b2.extend_from_slice(&tmp[..n]);
            }
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
                .await
                .unwrap();
            // Keep s1 alive until test finishes
            let _ = s1.read(&mut tmp).await;
        });

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://upload.test {{
                reverse_proxy http://{origin_addr}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let peer: SocketAddr = "127.0.0.1:43221".parse().unwrap();

        // Client 1: opens streaming chunked POST and leaves body open after reading early 200 OK.
        let (mut c1, s_io1) = tokio::io::duplex(8192);
        let t1 = tokio::spawn(serve_http1_with_drain(
            s_io1,
            server.clone(),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        c1.write_all(
            b"POST /stream HTTP/1.1\r\nHost: upload.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
        )
        .await
        .unwrap();
        let mut r1 = Vec::new();
        let mut tmp = [0u8; 512];
        while !r1.ends_with(b"early") {
            let n = c1.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            r1.extend_from_slice(&tmp[..n]);
        }

        // Client 2: sends an unrelated GET while Client 1's upload is still open — must not block!
        let (mut c2, s_io2) = tokio::io::duplex(8192);
        let t2 = tokio::spawn(serve_http1_with_drain(
            s_io2,
            server,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        c2.write_all(b"GET /other HTTP/1.1\r\nHost: upload.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        timeout(Duration::from_secs(1), c2.read_to_end(&mut r2))
            .await
            .expect("second user must not stall behind first user's open upload")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&r2).ends_with("\r\n\r\nsecond"),
            "{}",
            String::from_utf8_lossy(&r2)
        );

        // Close Client 1 upload cleanly.
        let _ = c1.write_all(b"0\r\n\r\n").await;
        drop(c1);
        drop(c2);
        let _ = t2.await;
        let _ = t1.await;
        origin_task.abort();
    }

    #[tokio::test]
    async fn h2_keepalive_none_sends_no_ping_and_some_sends_ping() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn count_server_pings(interval: Option<u64>, observe: Duration) -> usize {
            let config = Config {
                h2_keepalive_interval_secs: interval,
                h2_keepalive_timeout_secs: 2,
                h2_max_frame_size: Some(32_768),
                ..Config::default()
            };
            let server = Arc::new(Server::new(config).unwrap());
            let (mut client, server_io) = tokio::io::duplex(16 * 1024);
            let drain = tokio_util::sync::CancellationToken::new();
            let connections = crate::runtime::Connections {
                drain: drain.clone(),
                ..crate::runtime::Connections::default()
            };
            let task = tokio::spawn(serve_http2_with_drain(
                server_io,
                server,
                "127.0.0.1:43300".parse().unwrap(),
                true,
                connections,
            ));

            // Send HTTP/2 client connection preface + empty SETTINGS frame.
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                .await
                .unwrap();

            let mut pings = 0usize;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let deadline = Instant::now() + observe;
            while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                match timeout(rem, client.read(&mut tmp)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&tmp[..n]);
                        while buf.len() >= 9 {
                            let len = ((buf[0] as usize) << 16)
                                | ((buf[1] as usize) << 8)
                                | (buf[2] as usize);
                            if buf.len() < 9 + len {
                                break;
                            }
                            let frame_type = buf[3];
                            let flags = buf[4];
                            // ACK server SETTINGS so server transitions to established idle state.
                            if frame_type == 0x04 && (flags & 0x01) == 0 {
                                let _ = client
                                    .write_all(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")
                                    .await;
                            }
                            // Frame type 0x06 without ACK flag = unsolicited server PING.
                            if frame_type == 0x06 && (flags & 0x01) == 0 {
                                pings += 1;
                                // Reply PING ACK cleanly.
                                let mut ack = vec![0, 0, 8, 0x06, 0x01, 0, 0, 0, 0];
                                ack.extend_from_slice(&buf[9..9 + len.min(8)]);
                                let _ = client.write_all(&ack).await;
                            }
                            buf.drain(..9 + len);
                        }
                    }
                    Ok(Err(_)) => break,
                }
            }
            drain.cancel();
            drop(client);
            let _ = task.await;
            pings
        }

        assert_eq!(
            count_server_pings(None, Duration::from_millis(1200)).await,
            0,
            "h2_keepalive_interval=None must send zero unsolicited PINGs"
        );
        assert!(
            count_server_pings(Some(1), Duration::from_millis(1600)).await >= 1,
            "h2_keepalive_interval=Some(1) must emit at least one PING"
        );
    }

    #[tokio::test]
    async fn trusted_proxies_resolves_right_to_left_anti_spoofing_placeholders_and_http_ip_matchers()
     {
        let trusted = crate::ip_set::IpSet::from_specs(&["cloudflare".to_owned()]).unwrap();
        let cf_and_xff = vec![
            HeaderName::from_static("cf-connecting-ip"),
            HeaderName::from_static("x-forwarded-for"),
        ];
        let xff_only = vec![HeaderName::from_static("x-forwarded-for")];

        // 1) Untrusted peer spoofing CF-Connecting-IP & XFF -> ignored!
        let mut spoofed = HeaderMap::new();
        spoofed.insert("cf-connecting-ip", HeaderValue::from_static("1.2.3.4"));
        spoofed.insert("x-forwarded-for", HeaderValue::from_static("5.6.7.8"));
        assert_eq!(
            resolve_client_ip(
                "198.51.100.7".parse().unwrap(),
                Some(&trusted),
                &spoofed,
                &cf_and_xff,
            ),
            ("198.51.100.7".parse().unwrap(), false)
        );

        // 2) Trusted Cloudflare peer with right-to-left XFF chain + garbage token stop
        let mut chain = HeaderMap::new();
        chain.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, garbage, 173.245.48.2"),
        );
        assert_eq!(
            resolve_client_ip(
                "173.245.48.1".parse().unwrap(),
                Some(&trusted),
                &chain,
                &xff_only,
            ),
            ("173.245.48.2".parse().unwrap(), true)
        );

        let mut valid_chain = HeaderMap::new();
        valid_chain.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 203.0.113.9, 173.245.48.2"),
        );
        assert_eq!(
            resolve_client_ip(
                "173.245.48.1".parse().unwrap(),
                Some(&trusted),
                &valid_chain,
                &xff_only,
            ),
            ("203.0.113.9".parse().unwrap(), true)
        );

        // 3) End-to-end HTTP remote_ip + client_ip routing + {client_ip}/{remote_host} placeholders
        let mut config = Config {
            trusted_proxies: vec!["cloudflare".to_owned()],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned(), "X-Forwarded-For".to_owned()],
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["ip.test".to_owned()],
            tls: false,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher {
                        remote_ip: vec!["cloudflare".to_owned()],
                        client_ip: vec!["185.10.0.0/16".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::Respond {
                        response: crate::config::RespondConfig {
                            path: None,
                            status: 200,
                            implicit_status: false,
                            body: "mobile:{client_ip}|direct:{remote_host}".to_owned(),
                            headers: Default::default(),
                            headers_ordered: Vec::new(),
                            close: false,
                        },
                    },
                },
                HttpRoute {
                    matcher: RequestMatcher::default(),
                    action: HttpAction::Respond {
                        response: crate::config::RespondConfig {
                            path: None,
                            status: 200,
                            implicit_status: false,
                            body: "default:{http.vars.client_ip}|direct:{http.request.remote.host}"
                                .to_owned(),
                            headers: Default::default(),
                            headers_ordered: Vec::new(),
                            close: false,
                        },
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(config).unwrap());

        // Trusted Cloudflare peer carrying mobile client IP -> matches mobile route + placeholders
        let cf_peer = Peer::new("173.245.48.1:50001".parse().unwrap()).unwrap();
        let req1 = Request::builder()
            .uri("/")
            .header(HOST, "ip.test")
            .header("cf-connecting-ip", "185.10.20.30")
            .body(None)
            .unwrap();
        let resp1 = server
            .handle(
                req1,
                Some(&cf_peer),
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp1.into_body().collect().await.unwrap().to_bytes(),
            "mobile:185.10.20.30|direct:173.245.48.1"
        );

        // Untrusted peer spoofing CF-Connecting-IP -> falls through to default with direct IP
        let direct_peer = Peer::new("198.51.100.9:50002".parse().unwrap()).unwrap();
        let req2 = Request::builder()
            .uri("/")
            .header(HOST, "ip.test")
            .header("cf-connecting-ip", "185.10.20.30")
            .body(None)
            .unwrap();
        let resp2 = server
            .handle(
                req2,
                Some(&direct_peer),
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp2.into_body().collect().await.unwrap().to_bytes(),
            "default:198.51.100.9|direct:198.51.100.9"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_websocket_upgrade_and_h2c_with_proxy_protocol_v2() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("raddy-server-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ws_sock = dir.join("ws.sock");
        let h2c_sock = dir.join("h2c.sock");

        // 1) Unix socket WebSocket backend expecting outgoing PROXY v2 header carrying real client IP!
        let ws_listener = tokio::net::UnixListener::bind(&ws_sock).unwrap();
        let ws_task = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut pp_v2 = [0u8; 28];
            sock.read_exact(&mut pp_v2).await.unwrap();
            assert_eq!(&pp_v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
            assert_eq!(pp_v2[12], 0x21);
            assert_eq!(pp_v2[13], 0x11);
            assert_eq!(u16::from_be_bytes([pp_v2[14], pp_v2[15]]), 12);
            assert_eq!(&pp_v2[16..20], &[203, 0, 113, 50]);
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.to_ascii_lowercase().contains("host: ws.unix.test\r\n"),
                "Host must be preserved over Unix WS upstream: {text}"
            );
            let key = text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap();
            let accept = websocket_accept(&key);
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
            let mut frame = [0u8; 64];
            let n = sock.read(&mut frame).await.unwrap();
            assert_eq!(&frame[..n], b"unix-ws-ping");
            sock.write_all(b"unix-ws-pong").await.unwrap();
            let _ = sock.shutdown().await;
        });

        // 2) Unix socket h2c backend expecting outgoing PROXY v2 header + HTTP/2 request!
        let h2c_listener = tokio::net::UnixListener::bind(&h2c_sock).unwrap();
        let h2c_task = tokio::spawn(async move {
            let (mut sock, _) = h2c_listener.accept().await.unwrap();
            let mut pp_v2 = [0u8; 28];
            sock.read_exact(&mut pp_v2).await.unwrap();
            assert_eq!(&pp_v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
            assert_eq!(pp_v2[12], 0x21);
            assert_eq!(pp_v2[13], 0x11);
            assert_eq!(u16::from_be_bytes([pp_v2[14], pp_v2[15]]), 12);
            assert_eq!(&pp_v2[16..20], &[203, 0, 113, 50]);
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(sock),
                    service_fn(|req: Request<Incoming>| async move {
                        let auth = req
                            .uri()
                            .authority()
                            .map(|a| a.as_str().to_owned())
                            .unwrap_or_default();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "h2c-unix:{auth}"
                        )))))
                    }),
                )
                .await;
        });

        let mut config = Config {
            trusted_proxies: vec!["cloudflare".to_owned()],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned()],
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["ws.unix.test".to_owned()],
            tls: true,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/ws".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("unix//{}", ws_sock.display())],
                        proxy: crate::config::ProxySettings {
                            proxy_protocol: Some(ProxyVersion::V2),
                            ..crate::config::ProxySettings::default()
                        },
                    },
                },
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/xhttp".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("h2c+unix//{}", h2c_sock.display())],
                        proxy: crate::config::ProxySettings {
                            proxy_protocol: Some(ProxyVersion::V2),
                            ..crate::config::ProxySettings::default()
                        },
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(config).unwrap());

        // Exercise WSS -> Unix socket with PROXY v2 carrying Cloudflare real client IP
        let cf_peer: SocketAddr = "173.245.48.1:51001".parse().unwrap();
        let connections = crate::runtime::Connections {
            addresses: Some(Addresses {
                source: cf_peer,
                destination: "127.0.0.1:443".parse().unwrap(),
            }),
            ..crate::runtime::Connections::default()
        };
        let (mut client, server_io) = tokio::io::duplex(8192);
        let conn_task = tokio::spawn(serve_http1_with_drain(
            server_io,
            server.clone(),
            cf_peer,
            true,
            connections.clone(),
        ));
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let ws_req = format!(
            "GET /ws HTTP/1.1\r\nHost: ws.unix.test\r\nCF-Connecting-IP: 203.0.113.50\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        client.write_all(ws_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut tmp).await.unwrap();
            resp.extend_from_slice(&tmp[..n]);
        }
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(
            resp_text.starts_with("HTTP/1.1 101 "),
            "expected 101 Switching Protocols, got: {resp_text}"
        );
        client.write_all(b"unix-ws-ping").await.unwrap();
        let mut pong = [0u8; 64];
        let n = client.read(&mut pong).await.unwrap();
        assert_eq!(&pong[..n], b"unix-ws-pong");
        drop(client);
        conn_task.await.unwrap().unwrap();
        ws_task.await.unwrap();

        // Exercise h2c -> Unix socket with PROXY v2 carrying Cloudflare real client IP
        let peer_struct = Peer::new(cf_peer).unwrap();
        let h2_req = Request::builder()
            .uri("/xhttp")
            .header(HOST, "ws.unix.test")
            .header("cf-connecting-ip", "203.0.113.50")
            .body(None)
            .unwrap();
        let h2_resp = server
            .handle(h2_req, Some(&peer_struct), true, &connections)
            .await
            .unwrap();
        assert_eq!(h2_resp.status(), StatusCode::OK);
        assert_eq!(
            h2_resp.into_body().collect().await.unwrap().to_bytes(),
            "h2c-unix:ws.unix.test"
        );
        h2c_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rewrite_proxy_addresses_preserves_ipv6_client_behind_ipv4_and_dual_stack_listeners() {
        let cf_v4: IpAddr = "173.245.48.1".parse().unwrap();
        let client_v6: IpAddr = "2001:db8::42".parse().unwrap();
        let ips_v6 = Some(ClientIpInfo {
            direct_ip: cf_v4,
            client_ip: client_v6,
            trusted: true,
            from_dedicated_header: false,
        });

        // 1) IPv6 client behind IPv4 listener (e.g. 0.0.0.0:443)
        let rewritten_v4_dst = rewrite_proxy_addresses(
            ips_v6,
            Some(Addresses {
                source: SocketAddr::new(cf_v4, 52000),
                destination: "127.0.0.1:443".parse().unwrap(),
            }),
        );
        let v1 = crate::proxy_protocol::encode(ProxyVersion::V1, rewritten_v4_dst);
        assert_eq!(v1.as_slice(), b"PROXY TCP6 2001:db8::42 :: 0 443\r\n");
        let v2 = crate::proxy_protocol::encode(ProxyVersion::V2, rewritten_v4_dst);
        assert_eq!(v2.as_slice().len(), 52); // 16-byte header + 36-byte IPv6 addresses
        assert_eq!(v2.as_slice()[12], 0x21); // v2 PROXY
        assert_eq!(v2.as_slice()[13], 0x21); // AF_INET6 | STREAM
        assert_eq!(
            &v2.as_slice()[16..32],
            &"2001:db8::42"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(&v2.as_slice()[32..48], &[0u8; 16]);

        // 2) IPv6 client behind dual-stack [::]:443 listener (IPv4-mapped IPv6 destination ::ffff:127.0.0.1)
        let rewritten_dual_dst = rewrite_proxy_addresses(
            ips_v6,
            Some(Addresses {
                source: "[::ffff:173.245.48.1]:52000".parse().unwrap(),
                destination: "[::ffff:127.0.0.1]:443".parse().unwrap(),
            }),
        );
        let v1_dual = crate::proxy_protocol::encode(ProxyVersion::V1, rewritten_dual_dst);
        assert_eq!(v1_dual.as_slice(), b"PROXY TCP6 2001:db8::42 :: 0 443\r\n");
        let v2_dual = crate::proxy_protocol::encode(ProxyVersion::V2, rewritten_dual_dst);
        assert_eq!(v2_dual.as_slice().len(), 52);
        assert_eq!(v2_dual.as_slice()[13], 0x21);

        // 3) IPv4 client behind pure IPv6 Cloudflare listener
        let cf_v6: IpAddr = "2400:cb00::1".parse().unwrap();
        let client_v4: IpAddr = "203.0.113.77".parse().unwrap();
        let ips_v4 = Some(ClientIpInfo {
            direct_ip: cf_v6,
            client_ip: client_v4,
            trusted: true,
            from_dedicated_header: false,
        });
        let rewritten_v6_dst = rewrite_proxy_addresses(
            ips_v4,
            Some(Addresses {
                source: SocketAddr::new(cf_v6, 52000),
                destination: "[2001:db8::1]:443".parse().unwrap(),
            }),
        );
        let v1_v4 = crate::proxy_protocol::encode(ProxyVersion::V1, rewritten_v6_dst);
        assert_eq!(
            v1_v4.as_slice(),
            b"PROXY TCP4 203.0.113.77 0.0.0.0 0 443\r\n"
        );
        let v2_v4 = crate::proxy_protocol::encode(ProxyVersion::V2, rewritten_v6_dst);
        assert_eq!(v2_v4.as_slice().len(), 28);
        assert_eq!(v2_v4.as_slice()[13], 0x11); // AF_INET | STREAM
    }

    #[test]
    fn extract_client_ip_accepts_ip_port_and_bracketed_ipv6_tokens() {
        let trusted = crate::ip_set::IpSet::from_cidrs(&["cloudflare".to_owned()], &[]).unwrap();
        let xff_only = vec![HeaderName::from_static("x-forwarded-for")];
        let cf_peer: IpAddr = "173.245.48.1".parse().unwrap();

        // IPv4:port client + trusted proxy with port
        let mut h1 = HeaderMap::new();
        h1.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.10:54321, 173.245.48.2:443"),
        );
        assert_eq!(
            resolve_client_ip(cf_peer, Some(&trusted), &h1, &xff_only),
            ("203.0.113.10".parse().unwrap(), true)
        );

        // [IPv6]:port client + trusted IPv6 proxy with port
        let mut h2 = HeaderMap::new();
        h2.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::9]:61234, [2400:cb00::1]:443"),
        );
        assert_eq!(
            resolve_client_ip(cf_peer, Some(&trusted), &h2, &xff_only),
            ("2001:db8::9".parse().unwrap(), true)
        );

        // Bracketed [IPv6] without port and IPv4-mapped [::ffff:x.x.x.x]:port
        let mut h3 = HeaderMap::new();
        h3.insert("x-forwarded-for", HeaderValue::from_static("[2001:db8::a]"));
        assert_eq!(
            resolve_client_ip(cf_peer, Some(&trusted), &h3, &xff_only),
            ("2001:db8::a".parse().unwrap(), true)
        );

        let mut h4 = HeaderMap::new();
        h4.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[::ffff:198.51.100.8]:8080"),
        );
        assert_eq!(
            resolve_client_ip(cf_peer, Some(&trusted), &h4, &xff_only),
            ("198.51.100.8".parse().unwrap(), true)
        );

        // Malformed port / bracketed IPv4 still stops walk safely
        let mut h5 = HeaderMap::new();
        h5.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.5, [203.0.113.6], 173.245.48.2:443"),
        );
        assert_eq!(
            resolve_client_ip(cf_peer, Some(&trusted), &h5, &xff_only),
            ("173.245.48.2".parse().unwrap(), true)
        );

        let mut h6 = HeaderMap::new();
        h6.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.5, 203.0.113.6:99999, 173.245.48.2"),
        );
        assert_eq!(
            resolve_client_ip(cf_peer, Some(&trusted), &h6, &xff_only),
            ("173.245.48.2".parse().unwrap(), true)
        );
    }

    #[tokio::test]
    async fn http_rate_limit_route_enforces_429_retry_after_trusted_client_ip_and_window_reset() {
        let mut config = Config {
            trusted_proxies: vec!["cloudflare".to_owned()],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned()],
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["rl.test".to_owned()],
            tls: false,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher::default(),
                    action: HttpAction::RateLimit(crate::routes::RateLimitConfig::simple(2, 1)),
                },
                HttpRoute {
                    matcher: RequestMatcher::default(),
                    action: HttpAction::Respond {
                        response: crate::config::RespondConfig {
                            path: None,
                            status: 200,
                            implicit_status: false,
                            body: "allowed".to_owned(),
                            headers: Default::default(),
                            headers_ordered: Vec::new(),
                            close: false,
                        },
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Server::new(config).unwrap();
        let cf_peer = Peer::new("173.245.48.1:45001".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        let make_req = |client_ip: &str| {
            Request::builder()
                .uri("/api")
                .header(HOST, "rl.test")
                .header("cf-connecting-ip", client_ip)
                .body(None)
                .unwrap()
        };

        // Client A: 2 allowed, 3rd rejected with 429 + Retry-After
        let rl_before = crate::metrics::global()
            .total_rate_limited
            .load(Ordering::Relaxed);
        let r1 = server
            .handle(make_req("203.0.113.10"), Some(&cf_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = server
            .handle(make_req("203.0.113.10"), Some(&cf_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let r3 = server
            .handle(make_req("203.0.113.10"), Some(&cf_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = r3
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .expect("Retry-After header");
        assert!(
            retry_after >= 1,
            "expected Retry-After >= 1, got {retry_after}"
        );
        assert!(
            crate::metrics::global()
                .total_rate_limited
                .load(Ordering::Relaxed)
                > rl_before
        );

        // Client B behind SAME Cloudflare peer is NOT affected by Client A's limit!
        let rb = server
            .handle(make_req("203.0.113.11"), Some(&cf_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(rb.status(), StatusCode::OK);

        // After sliding window decays (1.5s for 2 events / 1s window), Client A is allowed again
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let r4 = server
            .handle(make_req("203.0.113.10"), Some(&cf_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::OK);
    }

    #[test]
    fn access_log_json_format_escapes_control_chars_and_disables_fast_paths() {
        let line = format_access_log_line(
            1_734_139_200,
            "203.0.113.5",
            "GET",
            "ex\"ample.test",
            "/a\\b\r\n\x00c",
            200,
            1.2345,
            "HTTP/2.0",
        );
        assert!(line.ends_with('\n'));
        assert!(!line[..line.len() - 1].contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["ts"], 1_734_139_200);
        assert_eq!(parsed["client_ip"], "203.0.113.5");
        assert_eq!(parsed["method"], "GET");
        assert_eq!(parsed["host"], "ex\"ample.test");
        assert_eq!(parsed["path"], "/a\\b\r\n\0c");
        assert_eq!(parsed["status"], 200);
        assert_eq!(parsed["proto"], "HTTP/2.0");

        let mut cfg = Config {
            access_log: AccessLogMode::Stdout,
            ..Config::default()
        };
        cfg.sites.push(SiteConfig {
            hosts: vec!["log.test".to_owned()],
            tls: false,
            upstreams: vec!["http://127.0.0.1:8080".to_owned()],
            ..SiteConfig::default()
        });
        let server = Server::new(cfg).unwrap();
        assert!(!server.has_static_http);
        assert!(!server.has_fast_http_proxy);
        assert!(!server.has_fast_https_proxy);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(
            server
                .resolve_fast_proxy("log.test", "GET", "/", false, ip, ip)
                .is_none()
        );
    }

    #[tokio::test]
    async fn http_multi_upstream_passive_failover_cooldown_and_metrics_counters() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let live_task = tokio::spawn(async move {
            let (mut s, _) = live_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            for _ in 0..3 {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        });

        let mut config = Config::default();
        config.sites.push(SiteConfig {
            hosts: vec!["cooldown.test".to_owned()],
            tls: false,
            upstreams: vec![format!("http://{dead_addr}"), format!("http://{live_addr}")],
            proxy: ProxySettings {
                lb_policy: ProxyPolicy::First,
                lb_retries: 1,
                fail_duration_secs: Some(5),
                ..ProxySettings::default()
            },
            ..SiteConfig::default()
        });
        let server = Server::new(config).unwrap();
        let peer = Peer::new("127.0.0.1:45100".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        let ok_before = crate::metrics::global()
            .total_http_requests_2xx
            .load(Ordering::Relaxed);
        let err_before = crate::metrics::global()
            .total_upstream_errors
            .load(Ordering::Relaxed);

        let req1 = Request::builder()
            .uri("/1")
            .header(HOST, "cooldown.test")
            .body(None)
            .unwrap();
        let resp1 = server
            .handle(req1, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let _ = resp1.into_body().collect().await.unwrap();
        let err_after_1 = crate::metrics::global()
            .total_upstream_errors
            .load(Ordering::Relaxed);
        assert!(err_after_1 > err_before);

        // Request 2 skips dead upstream 0 in cooldown (zero new upstream errors, hits http1_pool!)
        let hits_before = crate::metrics::global()
            .total_pool_hits
            .load(Ordering::Relaxed);
        let req2 = Request::builder()
            .uri("/2")
            .header(HOST, "cooldown.test")
            .body(None)
            .unwrap();
        let resp2 = server
            .handle(req2, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let _ = resp2.into_body().collect().await.unwrap();
        assert_eq!(
            crate::metrics::global()
                .total_upstream_errors
                .load(Ordering::Relaxed),
            err_after_1
        );
        assert!(
            crate::metrics::global()
                .total_pool_hits
                .load(Ordering::Relaxed)
                > hits_before
        );

        // Even if ALL upstreams are in cooldown, recovery attempt still succeeds!
        let proxy = server.sites[0].proxy.as_ref().unwrap();
        for u in &proxy.upstreams {
            u.mark_passive_unhealthy(Duration::from_secs(60));
        }
        let req3 = Request::builder()
            .uri("/3")
            .header(HOST, "cooldown.test")
            .body(None)
            .unwrap();
        let resp3 = server
            .handle(req3, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp3.status(), StatusCode::OK);
        let _ = resp3.into_body().collect().await.unwrap();
        assert!(!proxy.upstreams[1].is_in_cooldown(monotonic_ms()));
        assert!(
            crate::metrics::global()
                .total_http_requests_2xx
                .load(Ordering::Relaxed)
                >= ok_before + 3
        );
        live_task.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_upgrade_holds_per_ip_limit_until_tunnel_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            // Connection 1: WebSocket echo tunnel
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8_lossy(&buf);
            let key = text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap();
            let accept = websocket_accept(&key);
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            s.write_all(reply.as_bytes()).await.unwrap();
            let mut frame = [0u8; 32];
            let n = s.read(&mut frame).await.unwrap();
            assert_eq!(&frame[..n], b"ping");
            s.write_all(b"pong").await.unwrap();
            // Wait until client closes the tunnel, then close upstream half too.
            let _ = s.read(&mut frame).await;
            drop(s);

            // Connection 2: normal HTTP request after WS closes
            let (mut s2, _) = backend.accept().await.unwrap();
            let mut req2 = [0u8; 1024];
            let _ = s2.read(&mut req2).await.unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = probe.local_addr().unwrap();
        drop(probe);

        let mut config = Config {
            http_addr,
            max_connections_per_ip: 1,
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["ws.limit.test".to_owned()],
            tls: false,
            upstreams: vec![format!("http://{backend_addr}")],
            ..SiteConfig::default()
        });

        let mut runtime = crate::runtime::Runtime::new();
        runtime.apply(config).await.unwrap();

        // 1) Open WebSocket tunnel (consumes the sole per-IP slot for 127.0.0.1)
        let mut ws = TcpStream::connect(http_addr).await.unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        ws.write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: ws.limit.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = ws.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            resp.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101 "));
        // Exchange a frame so serve_http1_with_drain has exited and only the WS task holds per_ip
        ws.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        ws.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");

        // 2) Second connection from 127.0.0.1 MUST be rejected while WS tunnel is open!
        let rejected_before = crate::metrics::global()
            .total_per_ip_rejected
            .load(Ordering::Relaxed);
        let mut extra = TcpStream::connect(http_addr).await.unwrap();
        let _ = extra
            .write_all(b"GET / HTTP/1.1\r\nHost: ws.limit.test\r\nConnection: close\r\n\r\n")
            .await;
        let mut extra_buf = Vec::new();
        let _ = extra.read_to_end(&mut extra_buf).await;
        assert!(
            extra_buf.is_empty(),
            "second connection should be rejected while WS tunnel holds per-IP slot, got: {:?}",
            String::from_utf8_lossy(&extra_buf)
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while crate::metrics::global()
            .total_per_ip_rejected
            .load(Ordering::Relaxed)
            == rejected_before
        {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // 3) Closing WS tunnel releases the per-IP slot so a subsequent request succeeds!
        drop(ws);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut c3 = TcpStream::connect(http_addr).await.unwrap();
            let _ = c3
                .write_all(
                    b"GET /after HTTP/1.1\r\nHost: ws.limit.test\r\nConnection: close\r\n\r\n",
                )
                .await;
            let mut out = Vec::new();
            let _ = c3.read_to_end(&mut out).await;
            if String::from_utf8_lossy(&out).ends_with("\r\n\r\nok") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "per-IP slot was not released after WS tunnel closed"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        backend_task.await.unwrap();
        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn hung_upstream_timeout_triggers_passive_failover_cooldown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Upstream 0 accepts TCP and hangs without replying (triggers UpstreamTimeout)
        let hung = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_addr = hung.local_addr().unwrap();
        let hung_task = tokio::spawn(async move {
            let (_s, _) = hung.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let live_task = tokio::spawn(async move {
            let (mut s, _) = live.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlive")
                .await
                .unwrap();
        });

        let mut config = Config::default();
        config.sites.push(SiteConfig {
            hosts: vec!["hung.test".to_owned()],
            tls: false,
            upstreams: vec![format!("http://{hung_addr}"), format!("http://{live_addr}")],
            proxy: ProxySettings {
                lb_policy: ProxyPolicy::First,
                response_header_timeout_secs: Some(1),
                fail_duration_secs: Some(10),
                ..ProxySettings::default()
            },
            ..SiteConfig::default()
        });
        let server = Server::new(config).unwrap();
        let peer = Peer::new("127.0.0.1:45200".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        // Request 1 hits hung upstream 0 -> 504 -> marks upstream 0 in passive cooldown
        let r1 = server
            .handle(
                Request::builder()
                    .uri("/1")
                    .header(HOST, "hung.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(
            server.sites[0].proxy.as_ref().unwrap().upstreams[0].is_in_cooldown(monotonic_ms())
        );

        // Request 2 skips hung upstream 0 and immediately succeeds on live upstream 1
        let t0 = Instant::now();
        let r2 = server
            .handle(
                Request::builder()
                    .uri("/2")
                    .header(HOST, "hung.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert_eq!(r2.into_body().collect().await.unwrap().to_bytes(), "live");
        hung_task.abort();
        live_task.await.unwrap();
    }

    #[tokio::test]
    async fn header_up_placeholders_and_cloudflare_anti_spoofing_for_h2c_and_websocket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) h2c upstream echoing received headers
        let h2c_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2c_addr = h2c_listener.local_addr().unwrap();
        let h2c_task = tokio::spawn(async move {
            let (sock, _) = h2c_listener.accept().await.unwrap();
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(sock),
                    service_fn(|req: Request<Incoming>| async move {
                        let get = |name: &str| {
                            req.headers()
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("<missing>")
                                .to_owned()
                        };
                        let summary = format!(
                            "real={}|xff={}|proto={}|cf={}|up={}|hdr={}|meta={}:{}:{}",
                            get("x-real-ip"),
                            get("x-forwarded-for"),
                            get("x-forwarded-proto"),
                            get("cf-connecting-ip"),
                            get("x-up"),
                            get("x-echo"),
                            req.method(),
                            req.uri().path(),
                            get("x-scheme"),
                        );
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(summary))))
                    }),
                )
                .await;
        });

        // 2) WebSocket upstream verifying header_up X-Real-IP {client_ip} & untrusted CF strip
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_task = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8_lossy(&buf);
            let lower = text.to_ascii_lowercase();
            assert!(
                lower.contains("x-real-ip: 203.0.113.88\r\n"),
                "WS missing expanded X-Real-IP: {text}"
            );
            assert!(
                lower.contains("x-forwarded-for: 203.0.113.88\r\n"),
                "WS missing expanded XFF override: {text}"
            );
            assert!(
                lower.contains("x-forwarded-proto: https\r\n"),
                "WS should preserve trusted X-Forwarded-Proto: {text}"
            );
            let key = text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap();
            let accept = websocket_accept(&key);
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let mut config = Config {
            trusted_proxies: vec!["cloudflare".to_owned()],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned(), "X-Forwarded-For".to_owned()],
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["cf.headers.test".to_owned()],
            tls: false,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/h2c-default".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("h2c://{h2c_addr}")],
                        proxy: ProxySettings {
                            header_up: vec![
                                ProxyHeader {
                                    name: "X-Real-IP".to_owned(),
                                    value: Some("{client_ip}".to_owned()),
                                },
                                ProxyHeader {
                                    name: "X-Up".to_owned(),
                                    value: Some("{upstream_hostport}".to_owned()),
                                },
                                ProxyHeader {
                                    name: "X-Echo".to_owned(),
                                    value: Some("{http.request.header.X-Custom}".to_owned()),
                                },
                                ProxyHeader {
                                    name: "X-Scheme".to_owned(),
                                    value: Some("{scheme}".to_owned()),
                                },
                            ],
                            header_down: vec![ProxyHeader {
                                name: "X-Client-Echo".to_owned(),
                                value: Some("{client_ip}@{upstream_hostport}".to_owned()),
                            }],
                            ..ProxySettings::default()
                        },
                    },
                },
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/ws".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("http://{ws_addr}")],
                        proxy: ProxySettings {
                            header_up: vec![
                                ProxyHeader {
                                    name: "X-Real-IP".to_owned(),
                                    value: Some("{client_ip}".to_owned()),
                                },
                                ProxyHeader {
                                    name: "X-Forwarded-For".to_owned(),
                                    value: Some("{client_ip}".to_owned()),
                                },
                            ],
                            ..ProxySettings::default()
                        },
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(config).unwrap());
        let conns = crate::runtime::Connections::default();

        // A) Trusted Cloudflare peer sending CF-Connecting-IP WITHOUT X-Forwarded-For + X-Forwarded-Proto: https
        let cf_peer = Peer::new("173.245.48.1:50001".parse().unwrap()).unwrap();
        let req_cf = Request::builder()
            .uri("/h2c-default")
            .header(HOST, "cf.headers.test")
            .header("cf-connecting-ip", "203.0.113.88")
            .header("x-forwarded-proto", "https")
            .header("x-custom", "hello-cf")
            .body(None)
            .unwrap();
        let resp_cf = server
            .handle(req_cf, Some(&cf_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp_cf.status(), StatusCode::OK);
        assert_eq!(
            resp_cf
                .headers()
                .get("x-client-echo")
                .and_then(|v| v.to_str().ok()),
            Some(format!("203.0.113.88@{h2c_addr}").as_str())
        );
        let body_cf = String::from_utf8(
            resp_cf
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            body_cf,
            format!(
                "real=203.0.113.88|xff=203.0.113.88, 173.245.48.1|proto=https|cf=203.0.113.88|up={h2c_addr}|hdr=hello-cf|meta=GET:/h2c-default:http"
            )
        );

        // B) Untrusted direct peer spoofing CF-Connecting-IP & X-Forwarded-Proto -> CF stripped, proto overwritten!
        let direct_peer = Peer::new("198.51.100.77:50002".parse().unwrap()).unwrap();
        let req_spoof = Request::builder()
            .uri("/h2c-default")
            .header(HOST, "cf.headers.test")
            .header("cf-connecting-ip", "1.2.3.4")
            .header("x-forwarded-for", "1.2.3.4")
            .header("x-forwarded-proto", "https")
            .header("x-custom", "direct")
            .body(None)
            .unwrap();
        let resp_spoof = server
            .handle(req_spoof, Some(&direct_peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp_spoof.status(), StatusCode::OK);
        let body_spoof = String::from_utf8(
            resp_spoof
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            body_spoof,
            format!(
                "real=198.51.100.77|xff=198.51.100.77|proto=http|cf=<missing>|up={h2c_addr}|hdr=direct|meta=GET:/h2c-default:http"
            )
        );

        // C) WebSocket upgrade behind Cloudflare expands {client_ip} in header_up
        let (mut ws_client, ws_server_io) = tokio::io::duplex(8192);
        let ws_conn = tokio::spawn(serve_http1_with_drain(
            ws_server_io,
            server.clone(),
            "173.245.48.1:50003".parse().unwrap(),
            false,
            conns.clone(),
        ));
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        ws_client
            .write_all(
                format!(
                    "GET /ws HTTP/1.1\r\nHost: cf.headers.test\r\nCF-Connecting-IP: 203.0.113.88\r\nX-Forwarded-Proto: https\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut ws_resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !ws_resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = ws_client.read(&mut tmp).await.unwrap();
            ws_resp.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&ws_resp).starts_with("HTTP/1.1 101 "));
        drop(ws_client);
        ws_conn.await.unwrap().unwrap();
        ws_task.await.unwrap();
        h2c_task.abort();
    }

    #[tokio::test]
    async fn streaming_response_survives_past_request_timeout_when_stream_idle_unset_or_off() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Backend sends headers immediately, pauses 1.3s (> request_timeout 1s), then sends chunk 2.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await.unwrap();
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nfirst\r\n",
                )
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(1300)).await;
                s.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await.unwrap();
            }
        });

        let mut config = Config {
            request_timeout_secs: 1,
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["stream.idle.test".to_owned()],
            tls: false,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/unset".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("http://{addr}")],
                        proxy: ProxySettings {
                            stream_idle_timeout_secs: None,
                            ..ProxySettings::default()
                        },
                    },
                },
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/off".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("http://{addr}")],
                        proxy: ProxySettings {
                            stream_idle_timeout_secs: Some(0),
                            ..ProxySettings::default()
                        },
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Server::new(config).unwrap();
        let peer = Peer::new("127.0.0.1:45300".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        for path in ["/unset", "/off"] {
            let resp = server
                .handle(
                    Request::builder()
                        .uri(path)
                        .header(HOST, "stream.idle.test")
                        .body(None)
                        .unwrap(),
                    Some(&peer),
                    false,
                    &conns,
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "path={path}");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "firstsecond", "path={path}");
        }
        // Also verify active upload progress extends an explicit `stream_idle_timeout = 1s`
        let duplex_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let duplex_addr = duplex_listener.local_addr().unwrap();
        let duplex_backend = tokio::spawn(async move {
            let (mut s, _) = duplex_listener.accept().await.unwrap();
            let mut hdr = Vec::new();
            let mut tmp = [0u8; 256];
            while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).await.unwrap();
                hdr.extend_from_slice(&tmp[..n]);
            }
            // Immediately respond with 200 headers while client continues uploading slowly for 1.4s
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let split = hdr.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let mut received = hdr[split..].to_vec();
            while received.len() < 7 {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&tmp[..n]);
            }
            s.write_all(&received[..7]).await.unwrap();
        });

        let mut duplex_cfg = Config {
            request_timeout_secs: 5,
            ..Config::default()
        };
        duplex_cfg.sites.push(SiteConfig {
            hosts: vec!["duplex.idle.test".to_owned()],
            tls: false,
            upstreams: vec![format!("http://{duplex_addr}")],
            proxy: ProxySettings {
                stream_idle_timeout_secs: Some(1),
                ..ProxySettings::default()
            },
            ..SiteConfig::default()
        });
        let duplex_server = Arc::new(Server::new(duplex_cfg).unwrap());
        let (mut dc, ds) = tokio::io::duplex(8192);
        let dconn = tokio::spawn(serve_http1_with_drain(
            ds,
            duplex_server,
            "127.0.0.1:45301".parse().unwrap(),
            false,
            conns,
        ));
        dc.write_all(
            b"POST /up HTTP/1.1\r\nHost: duplex.idle.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\na",
        )
        .await
        .unwrap();
        // Read response headers before slow upload finishes
        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 256];
        while !resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = dc.read(&mut tmp).await.unwrap();
            resp_buf.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&resp_buf).starts_with("HTTP/1.1 200 OK\r\n"));
        for &b in b"bcdefg" {
            tokio::time::sleep(Duration::from_millis(220)).await;
            dc.write_all(&[b]).await.unwrap();
        }
        dc.read_to_end(&mut resp_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_buf).ends_with("\r\n\r\nabcdefg"));
        drop(dc);
        dconn.await.unwrap().unwrap();
        duplex_backend.await.unwrap();
        backend_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn header_up_host_upstream_hostport_works_on_unix_and_h2c_unix_upstreams() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::path::PathBuf::from(format!("/tmp/raddy-uphost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let h1_sock = dir.join("h1.sock");
        let h2_sock = dir.join("h2.sock");

        let h1_listener = tokio::net::UnixListener::bind(&h1_sock).unwrap();
        let h1_task = tokio::spawn(async move {
            let (mut s, _) = h1_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.to_ascii_lowercase().contains("host: localhost\r\n"),
                "Unix HTTP/1.1 Host must expand {{upstream_hostport}} to localhost: {req}"
            );
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nh1-ok")
                .await
                .unwrap();
        });

        let h2_listener = tokio::net::UnixListener::bind(&h2_sock).unwrap();
        let h2_task = tokio::spawn(async move {
            let (sock, _) = h2_listener.accept().await.unwrap();
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(sock),
                    service_fn(|req: Request<Incoming>| async move {
                        let auth = req
                            .uri()
                            .authority()
                            .map(|a| a.as_str().to_owned())
                            .unwrap_or_default();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "h2:{auth}"
                        )))))
                    }),
                )
                .await;
        });

        let mut config = Config::default();
        config.sites.push(SiteConfig {
            hosts: vec!["unix.hostport.test".to_owned()],
            tls: false,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/h1".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("unix//{}", h1_sock.display())],
                        proxy: ProxySettings {
                            header_up: vec![ProxyHeader {
                                name: "Host".to_owned(),
                                value: Some("{upstream_hostport}".to_owned()),
                            }],
                            ..ProxySettings::default()
                        },
                    },
                },
                HttpRoute {
                    matcher: RequestMatcher {
                        paths: vec!["/h2".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("h2c+unix//{}", h2_sock.display())],
                        proxy: ProxySettings {
                            header_up: vec![ProxyHeader {
                                name: "Host".to_owned(),
                                value: Some("{upstream_hostport}".to_owned()),
                            }],
                            ..ProxySettings::default()
                        },
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Server::new(config).unwrap();
        let peer = Peer::new("127.0.0.1:45400".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        let r1 = server
            .handle(
                Request::builder()
                    .uri("/h1")
                    .header(HOST, "unix.hostport.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.into_body().collect().await.unwrap().to_bytes(), "h1-ok");

        let r2 = server
            .handle(
                Request::builder()
                    .uri("/h2")
                    .header(HOST, "unix.hostport.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(
            r2.into_body().collect().await.unwrap().to_bytes(),
            "h2:localhost"
        );

        h1_task.await.unwrap();
        h2_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_up_client_host_placeholder_preserved_before_https_upstream_apply_host() {
        // Defense-in-depth: dynamic HeaderOperation::new rejects raw CRLF even without Config::validate
        assert!(
            HeaderOperation::new(&ProxyHeader {
                name: "X-Bad".to_owned(),
                value: Some("{client_ip}\r\nInjected: 1".to_owned()),
            })
            .is_err()
        );

        let upstream = Upstream::new("https://origin.internal:8443").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("public.example:443"));
        let uri = Uri::from_static("/items?a=1");

        // Snapshot pre-apply_host headers (matching Server::proxy)
        let orig_headers = headers.clone();
        upstream.apply_host(&mut headers);
        assert_eq!(headers[HOST], "origin.internal:8443");

        let ops = vec![
            HeaderOperation::new(&ProxyHeader {
                name: "X-Client-Host".to_owned(),
                value: Some("{host}".to_owned()),
            })
            .unwrap(),
            HeaderOperation::new(&ProxyHeader {
                name: "X-Orig-Host-Header".to_owned(),
                value: Some("{http.request.header.Host}".to_owned()),
            })
            .unwrap(),
            HeaderOperation::new(&ProxyHeader {
                name: "X-Upstream".to_owned(),
                value: Some("{upstream_hostport}".to_owned()),
            })
            .unwrap(),
        ];
        let ctx = ProxyPlaceholderCtx {
            method: &Method::GET,
            uri: &uri,
            headers: Some(&orig_headers),
            ips: None,
            secure: true,
            upstream_hostport: upstream.authority.as_str(),
        };
        HeaderOperation::apply_all_with(&ops, &mut headers, Some(&ctx));
        assert_eq!(headers["x-client-host"], "public.example");
        assert_eq!(headers["x-orig-host-header"], "public.example:443");
        assert_eq!(headers["x-upstream"], "origin.internal:8443");
    }

    #[tokio::test]
    async fn multi_zone_rate_limit_ipv6_prefix_custom_header_matcher_and_handle_errors_429() {
        let config = crate::caddyfile::parse(
            r#"
            http://rl-multi.test {
                rate_limit {
                    zone ipv6_subnet {
                        key {client_ip}
                        ipv6_prefix 64
                        events 2
                        window 10s
                    }
                    zone api_key {
                        match {
                            path /api/*
                        }
                        key {http.request.header.X-API-Key}
                        events 1
                        window 10s
                    }
                    jitter 0.1
                    log_key
                }
                respond "ok" 200
                handle_errors 429 {
                    respond "custom-rate-limited" 429
                }
            }
            "#,
        )
        .unwrap();
        let server = Server::new(config).unwrap();
        assert!(!server.has_fast_http_proxy);
        assert!(!server.has_static_http);
        let conns = crate::runtime::Connections::default();

        // 1. Two distinct IPv6 peers inside the SAME /64 share the `ipv6_subnet` quota (events=2)
        let v6_a = Peer::new("[2001:db8:abcd:1::10]:40001".parse().unwrap()).unwrap();
        let v6_b = Peer::new("[2001:db8:abcd:1::99]:40002".parse().unwrap()).unwrap();
        let v6_other = Peer::new("[2001:db8:abcd:2::10]:40003".parse().unwrap()).unwrap();

        let make_req = |path: &str, api_key: Option<&str>| {
            let mut b = Request::builder().uri(path).header(HOST, "rl-multi.test");
            if let Some(k) = api_key {
                b = b.header("x-api-key", k);
            }
            b.body(None).unwrap()
        };

        let r1 = server
            .handle(make_req("/health", None), Some(&v6_a), false, &conns)
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = server
            .handle(make_req("/health", None), Some(&v6_b), false, &conns)
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        // 3rd request from same /64 triggers 429 routed through handle_errors 429 preserving Retry-After
        let rl_before = crate::metrics::global()
            .total_rate_limited
            .load(Ordering::Relaxed);
        let r3 = server
            .handle(make_req("/health", None), Some(&v6_b), false, &conns)
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = r3
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .expect("handle_errors 429 must preserve Retry-After");
        assert!(retry_after >= 1);
        let r3_body = r3.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(r3_body, "custom-rate-limited");
        assert!(
            crate::metrics::global()
                .total_rate_limited
                .load(Ordering::Relaxed)
                > rl_before
        );

        // Different /64 is NOT blocked by `ipv6_subnet`
        let r_other = server
            .handle(make_req("/health", None), Some(&v6_other), false, &conns)
            .await
            .unwrap();
        assert_eq!(r_other.status(), StatusCode::OK);

        // 2. Per-zone `match { path /api/* }` + custom `key {http.request.header.X-API-Key}` (events=1)
        let ip1 = Peer::new("198.51.100.1:41001".parse().unwrap()).unwrap();
        let ip2 = Peer::new("198.51.100.2:41002".parse().unwrap()).unwrap();

        // /health is NOT matched by `api_key` zone even with same X-API-Key
        let h1 = server
            .handle(
                make_req("/health", Some("key-alpha")),
                Some(&ip1),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(h1.status(), StatusCode::OK);

        // First /api/data with key-alpha succeeds
        let a1 = server
            .handle(
                make_req("/api/data", Some("key-alpha")),
                Some(&ip1),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(a1.status(), StatusCode::OK);

        // Second /api/data with SAME key-alpha from a DIFFERENT IP is blocked by `api_key` zone
        let a2 = server
            .handle(
                make_req("/api/data", Some("key-alpha")),
                Some(&ip2),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(a2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(a2.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(
            a2.into_body().collect().await.unwrap().to_bytes(),
            "custom-rate-limited"
        );

        // /api/data with a DIFFERENT key-beta from ip2 succeeds
        let b1 = server
            .handle(
                make_req("/api/data", Some("key-beta")),
                Some(&ip2),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(b1.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn waf_blocks_owasp_probes_supports_detection_only_exclude_path_and_handle_errors() {
        let config = crate::caddyfile::parse(
            r#"
            http://waf-block.test {
                waf {
                    preset owasp
                    exclude_path /xhttp/*
                }
                respond "clean" 200
                handle_errors 403 {
                    respond "custom-waf-denied" 403
                }
            }
            http://waf-detect.test {
                waf {
                    mode detection_only
                    preset owasp
                }
                respond "allowed-in-detect" 200
            }
            http://fast-no-waf.test {
                reverse_proxy 127.0.0.1:9
            }
            "#,
        )
        .unwrap();
        let server = Server::new(config).unwrap();
        let peer = Peer::new("203.0.113.50:50001".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        // Site without WAF/RateLimit remains fast-path eligible; WAF sites delegate cleanly
        assert!(server.has_fast_http_proxy);
        let ip = peer.address.ip();
        assert!(
            server
                .resolve_fast_proxy("fast-no-waf.test", "GET", "/", false, ip, ip)
                .is_some()
        );
        assert!(
            server
                .resolve_fast_proxy("waf-block.test", "GET", "/", false, ip, ip)
                .is_none()
        );

        // Clean request passes
        let clean = server
            .handle(
                Request::builder()
                    .uri("/items?page=1")
                    .header(HOST, "waf-block.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(clean.status(), StatusCode::OK);
        assert_eq!(
            clean.into_body().collect().await.unwrap().to_bytes(),
            "clean"
        );

        // OWASP probes: SQLi, XSS, LFI, RCE, scanner User-Agent all blocked (403 via handle_errors)
        let probes: &[(&str, Option<(&str, &str)>)] = &[
            (
                "/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users",
                None,
            ),
            ("/comment?body=%3Cscript%3Ealert(1)%3C/script%3E", None),
            ("/download?file=../../../../etc/passwd", None),
            ("/run?cmd=;cat%20/etc/passwd", None),
            ("/", Some(("user-agent", "sqlmap/1.7.2#stable"))),
        ];
        for (uri, extra_header) in probes {
            let blocked_before = crate::metrics::global()
                .total_waf_blocked
                .load(Ordering::Relaxed);
            let mut req = Request::builder().uri(*uri).header(HOST, "waf-block.test");
            if let Some((k, v)) = extra_header {
                req = req.header(*k, *v);
            }
            let resp = server
                .handle(req.body(None).unwrap(), Some(&peer), false, &conns)
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for probe {uri}"
            );
            assert_eq!(
                resp.into_body().collect().await.unwrap().to_bytes(),
                "custom-waf-denied"
            );
            assert!(
                crate::metrics::global()
                    .total_waf_blocked
                    .load(Ordering::Relaxed)
                    > blocked_before
            );
        }

        // exclude_path /xhttp/* bypasses WAF even with SQLi query
        let bypassed = server
            .handle(
                Request::builder()
                    .uri("/xhttp/tunnel?q=1%20UNION%20SELECT%201,2%20FROM%20users")
                    .header(HOST, "waf-block.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(bypassed.status(), StatusCode::OK);

        // DetectionOnly allows request and increments total_waf_detected
        let detected_before = crate::metrics::global()
            .total_waf_detected
            .load(Ordering::Relaxed);
        let det = server
            .handle(
                Request::builder()
                    .uri("/search?q=1%20UNION%20SELECT%201,2%20FROM%20users")
                    .header(HOST, "waf-detect.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(det.status(), StatusCode::OK);
        assert_eq!(
            det.into_body().collect().await.unwrap().to_bytes(),
            "allowed-in-detect"
        );
        assert!(
            crate::metrics::global()
                .total_waf_detected
                .load(Ordering::Relaxed)
                > detected_before
        );
    }

    #[tokio::test]
    async fn waf_body_inspection_replays_clean_body_blocks_sqli_handles_limits_and_skips_ws_grpc() {
        use futures_util::stream;
        use http_body_util::StreamBody;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://waf-body-skip.test {{
                waf {{
                    preset owasp
                    inspect_body on
                    max_body_bytes 32
                    body_limit_action skip
                    exclude_path /xhttp/*
                }}
                reverse_proxy {addr}
            }}
            http://waf-body-reject.test {{
                waf {{
                    preset owasp
                    inspect_body on
                    max_body_bytes 32
                    body_limit_action reject
                }}
                reverse_proxy {addr}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        assert!(!server.has_fast_http_proxy);

        // Echo upstream: echoes request body bytes back; upgrades WebSocket cleanly
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = upstream.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|req: Request<Incoming>| async move {
                                if header_has_token(req.headers(), UPGRADE, "websocket") {
                                    let key = req
                                        .headers()
                                        .get(SEC_WEBSOCKET_KEY)
                                        .unwrap()
                                        .to_str()
                                        .unwrap()
                                        .to_owned();
                                    let accept = websocket_accept(&key);
                                    tokio::spawn(async move {
                                        if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                            let mut io = TokioIo::new(upgraded);
                                            let mut buf = [0u8; 64];
                                            if let Ok(n) =
                                                tokio::io::AsyncReadExt::read(&mut io, &mut buf)
                                                    .await
                                            {
                                                let _ = tokio::io::AsyncWriteExt::write_all(
                                                    &mut io,
                                                    &buf[..n],
                                                )
                                                .await;
                                                let _ = tokio::io::AsyncWriteExt::shutdown(&mut io)
                                                    .await;
                                            }
                                        }
                                    });
                                    let mut resp = Response::new(Full::new(Bytes::new()));
                                    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                                    resp.headers_mut()
                                        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
                                    resp.headers_mut()
                                        .insert(UPGRADE, HeaderValue::from_static("websocket"));
                                    resp.headers_mut().insert(
                                        SEC_WEBSOCKET_ACCEPT,
                                        HeaderValue::from_str(&accept).unwrap(),
                                    );
                                    return Ok::<_, Infallible>(resp);
                                }
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                Ok::<_, Infallible>(Response::new(Full::new(body)))
                            }),
                        )
                        .with_upgrades()
                        .await;
                });
            }
        });

        // Helper to send a single request over a fresh duplex HTTP/1.1 connection
        let send_full = |host: &'static str,
                         method: Method,
                         uri: &'static str,
                         content_type: &'static str,
                         payload: Bytes| {
            let server = server.clone();
            async move {
                let (client, relay) = tokio::io::duplex(64 * 1024);
                let relay_task = tokio::spawn(serve_connection(relay, server, addr, false));
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client))
                        .await
                        .unwrap();
                let conn_task = tokio::spawn(conn);
                let req = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(HOST, host)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(Full::new(payload))
                    .unwrap();
                let resp = timeout(Duration::from_secs(5), sender.send_request(req))
                    .await
                    .unwrap()
                    .unwrap();
                let status = resp.status();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                drop(sender);
                let _ = conn_task.await;
                let _ = relay_task.await;
                (status, bytes)
            }
        };

        // 1. Clean JSON POST body is inspected AND replayed byte-for-byte to upstream
        let clean_json = Bytes::from_static(br#"{"user":"alice","ok":true}"#);
        let (status, echoed) = send_full(
            "waf-body-skip.test",
            Method::POST,
            "/api/user",
            "application/json",
            clean_json.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(echoed, clean_json);

        // 2. SQLi in JSON POST body is blocked with 403
        let sqli_json = Bytes::from_static(br#"{"q":"1 UNION SELECT 1"}"#);
        let (status, _) = send_full(
            "waf-body-skip.test",
            Method::POST,
            "/api/search",
            "application/json",
            sqli_json,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 3. SQLi in form POST body is blocked with 403
        let sqli_form = Bytes::from_static(b"q=1+UNION+SELECT+1");
        let (status, _) = send_full(
            "waf-body-skip.test",
            Method::POST,
            "/api/search",
            "application/x-www-form-urlencoded",
            sqli_form,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 4. Oversized body (> 32 bytes) with `body_limit_action reject` -> 413 Payload Too Large
        let oversized =
            Bytes::from_static(br#"{"msg":"this payload definitely exceeds thirty two bytes"}"#);
        let blocked_before = crate::metrics::global()
            .total_waf_blocked
            .load(Ordering::Relaxed);
        let (status, _) = send_full(
            "waf-body-reject.test",
            Method::POST,
            "/api/large",
            "application/json",
            oversized.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            crate::metrics::global()
                .total_waf_blocked
                .load(Ordering::Relaxed)
                > blocked_before
        );

        // 5. Chunked multi-frame body exceeding max_body_bytes (32) with `body_limit_action skip`
        //    preserves ALL prefix + remaining stream bytes cleanly byte-for-byte!
        {
            let chunks: Vec<Result<Frame<Bytes>, Infallible>> = vec![
                Ok(Frame::data(Bytes::from_static(
                    b"{\"chunk1\":\"aaaaaaaa\",",
                ))),
                Ok(Frame::data(Bytes::from_static(b"\"chunk2\":\"bbbbbbbb\","))),
                Ok(Frame::data(Bytes::from_static(b"\"chunk3\":\"cccccccc\"}"))),
            ];
            let expected = Bytes::from_static(
                b"{\"chunk1\":\"aaaaaaaa\",\"chunk2\":\"bbbbbbbb\",\"chunk3\":\"cccccccc\"}",
            );
            let (client, relay) = tokio::io::duplex(64 * 1024);
            let relay_task = tokio::spawn(serve_connection(relay, server.clone(), addr, false));
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            let conn_task = tokio::spawn(conn);
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/chunked")
                .header(HOST, "waf-body-skip.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(StreamBody::new(stream::iter(chunks)))
                .unwrap();
            let resp = timeout(Duration::from_secs(5), sender.send_request(req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let echoed = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(echoed, expected);
            drop(sender);
            let _ = conn_task.await;
            let _ = relay_task.await;
        }

        // 6. application/grpc is NEVER buffered or rejected even on `waf-body-reject.test` with
        //    max_body_bytes=32 and an oversized payload containing SQLi-like bytes
        let grpc_payload = Bytes::from_static(
            b"\x00\x00\x00\x00\x30grpc-binary-payload-1-UNION-SELECT-from-users-over-32-bytes",
        );
        let (status, echoed) = send_full(
            "waf-body-reject.test",
            Method::POST,
            "/pkg.Svc/Call",
            "application/grpc",
            grpc_payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(echoed, grpc_payload);

        // 7. WebSocket upgrade is NEVER buffered and relays cleanly through WAF
        {
            let (client, relay) = tokio::io::duplex(64 * 1024);
            let relay_task = tokio::spawn(serve_connection(relay, server.clone(), addr, false));
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            let conn_task = tokio::spawn(conn.with_upgrades());
            let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
            let req = Request::builder()
                .method(Method::GET)
                .uri("/ws")
                .header(HOST, "waf-body-reject.test")
                .header(CONNECTION, "Upgrade")
                .header(UPGRADE, "websocket")
                .header(SEC_WEBSOCKET_KEY, ws_key)
                .header(SEC_WEBSOCKET_VERSION, "13")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = timeout(Duration::from_secs(5), sender.send_request(req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
            let upgraded = timeout(Duration::from_secs(5), hyper::upgrade::on(resp))
                .await
                .unwrap()
                .unwrap();
            let mut io = TokioIo::new(upgraded);
            tokio::io::AsyncWriteExt::write_all(&mut io, b"ws-ping")
                .await
                .unwrap();
            let mut echoed = vec![0u8; 7];
            tokio::io::AsyncReadExt::read_exact(&mut io, &mut echoed)
                .await
                .unwrap();
            assert_eq!(&echoed, b"ws-ping");
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut io).await;
            drop(io);
            drop(sender);
            let _ = conn_task.await;
            relay_task.abort();
        }

        // 8. exclude_path /xhttp/* skips body inspection too
        let (status, echoed) = send_full(
            "waf-body-skip.test",
            Method::POST,
            "/xhttp/stream",
            "application/json",
            Bytes::from_static(br#"{"q":"1 UNION SELECT 1"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(echoed, Bytes::from_static(br#"{"q":"1 UNION SELECT 1"}"#));

        upstream_task.abort();
    }

    #[tokio::test]
    async fn rate_limit_composite_remote_ip_placeholder_isolates_clients_and_paths() {
        let config = crate::caddyfile::parse(
            r#"
            http://rl-remote-ip.test {
                rate_limit {
                    zone per_remote_path {
                        key "{http.request.remote.ip}:{path}"
                        events 1
                        window 10s
                    }
                }
                respond "ok" 200
            }
            "#,
        )
        .unwrap();
        let server = Server::new(config).unwrap();
        let conns = crate::runtime::Connections::default();
        let peer_a = Peer::new("198.51.100.10:51001".parse().unwrap()).unwrap();
        let peer_b = Peer::new("198.51.100.20:51002".parse().unwrap()).unwrap();

        let make_req = |path: &str| {
            Request::builder()
                .uri(path)
                .header(HOST, "rl-remote-ip.test")
                .body(None)
                .unwrap()
        };

        // Client A hits /one -> allowed; 2nd hit on /one -> 429
        assert_eq!(
            server
                .handle(make_req("/one"), Some(&peer_a), false, &conns)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            server
                .handle(make_req("/one"), Some(&peer_a), false, &conns)
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // Client A hits /two -> distinct bucket -> allowed!
        assert_eq!(
            server
                .handle(make_req("/two"), Some(&peer_a), false, &conns)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Client B hits /one -> distinct remote IP bucket (NOT collapsed with Client A!) -> allowed!
        assert_eq!(
            server
                .handle(make_req("/one"), Some(&peer_b), false, &conns)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn waf_detection_only_body_limit_reject_detects_without_blocking_and_preserves_body() {
        use futures_util::stream;
        use http_body_util::StreamBody;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://waf-detect-limit.test {{
                waf {{
                    mode detection_only
                    preset owasp
                    inspect_body on
                    max_body_bytes 32
                    body_limit_action reject
                }}
                reverse_proxy {addr}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());

        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = upstream.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|req: Request<Incoming>| async move {
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                Ok::<_, Infallible>(Response::new(Full::new(body)))
                            }),
                        )
                        .await;
                });
            }
        });

        // 1. Oversized Content-Length body in DetectionOnly must NOT 413; must detect & forward intact
        {
            let oversized = Bytes::from_static(
                br#"{"msg":"oversized fixed-length payload over 32 bytes in detect mode"}"#,
            );
            let detected_before = crate::metrics::global()
                .total_waf_detected
                .load(Ordering::Relaxed);
            let (client, relay) = tokio::io::duplex(64 * 1024);
            let relay_task = tokio::spawn(serve_connection(relay, server.clone(), addr, false));
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            let conn_task = tokio::spawn(conn);
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/detect-fixed")
                .header(HOST, "waf-detect-limit.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(oversized.clone()))
                .unwrap();
            let resp = timeout(Duration::from_secs(5), sender.send_request(req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let echoed = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(echoed, oversized);
            assert!(
                crate::metrics::global()
                    .total_waf_detected
                    .load(Ordering::Relaxed)
                    > detected_before
            );
            drop(sender);
            let _ = conn_task.await;
            let _ = relay_task.await;
        }

        // 2. Oversized chunked multi-frame body in DetectionOnly must NOT 413; preserves prefix + tail
        {
            let chunks: Vec<Result<Frame<Bytes>, Infallible>> = vec![
                Ok(Frame::data(Bytes::from_static(b"{\"part1\":\"11111111\","))),
                Ok(Frame::data(Bytes::from_static(b"\"part2\":\"22222222\","))),
                Ok(Frame::data(Bytes::from_static(b"\"part3\":\"33333333\"}"))),
            ];
            let expected = Bytes::from_static(
                b"{\"part1\":\"11111111\",\"part2\":\"22222222\",\"part3\":\"33333333\"}",
            );
            let detected_before = crate::metrics::global()
                .total_waf_detected
                .load(Ordering::Relaxed);
            let (client, relay) = tokio::io::duplex(64 * 1024);
            let relay_task = tokio::spawn(serve_connection(relay, server.clone(), addr, false));
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            let conn_task = tokio::spawn(conn);
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/detect-chunked")
                .header(HOST, "waf-detect-limit.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(StreamBody::new(stream::iter(chunks)))
                .unwrap();
            let resp = timeout(Duration::from_secs(5), sender.send_request(req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let echoed = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(echoed, expected);
            assert!(
                crate::metrics::global()
                    .total_waf_detected
                    .load(Ordering::Relaxed)
                    > detected_before
            );
            drop(sender);
            let _ = conn_task.await;
            let _ = relay_task.await;
        }

        upstream_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn h2c_unix_server_proxy_scales_out_while_streaming_upstream_body_holds_permits() {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use hyper::{client::conn::http2 as h2_client, server::conn::http2 as h2_server};
        use tokio::sync::mpsc;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-server-h2c-unix-scale-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("upstream.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        type HoldSenders =
            Arc<std::sync::Mutex<Vec<mpsc::Sender<Result<Frame<Bytes>, Infallible>>>>>;

        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let hold_senders: HoldSenders = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hold_bg = hold_senders.clone();

        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let hold = hold_bg.clone();
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder.max_concurrent_streams(2);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |req: Request<Incoming>| {
                                let hold = hold.clone();
                                async move {
                                    if req.uri().path() == "/quick" {
                                        return Ok::<_, Infallible>(Response::new(
                                            Full::new(Bytes::from(format!("quick-{conn_id}")))
                                                .map_err(|e| match e {})
                                                .boxed(),
                                        ));
                                    }
                                    let (tx, mut rx) =
                                        mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                                    tx.send(Ok(Frame::data(Bytes::from(format!(
                                        "stream-{conn_id}"
                                    )))))
                                    .await
                                    .unwrap();
                                    hold.lock().unwrap().push(tx);
                                    let s = stream::poll_fn(move |cx| rx.poll_recv(cx));
                                    Ok::<_, Infallible>(Response::new(BodyExt::boxed(
                                        StreamBody::new(s),
                                    )))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let config = crate::caddyfile::parse(&format!(
            "http://xhttp.test {{ reverse_proxy h2c+unix//{} {{ max_streams_per_conn auto }} }}",
            sock_path.display()
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let peer_addr: SocketAddr = "127.0.0.1:45123".parse().unwrap();
        let (relay, client) = tokio::io::duplex(64 * 1024);
        let relay_task = tokio::spawn(serve_connection(relay, server, peer_addr, false));
        let (mut tx, conn) = h2_client::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        // 1. Warm up conn1 so SETTINGS_MAX_CONCURRENT_STREAMS=2 is active
        let r0 = tx
            .send_request(
                Request::get("http://xhttp.test/quick")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::OK);
        assert_eq!(
            r0.into_body().collect().await.unwrap().to_bytes(),
            "quick-1"
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 1);

        // 2. Open 2 held-open streaming responses through Server::proxy -> UpstreamBody
        let mut r1 = tx
            .send_request(
                Request::get("http://xhttp.test/stream/1")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r1.body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            "stream-1"
        );
        let mut r2 = tx
            .send_request(
                Request::get("http://xhttp.test/stream/2")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r2.body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            "stream-1"
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 1);

        // 3. While r1 & r2 bodies remain open in UpstreamBody, request #3 MUST scale to conn2!
        let r3 = timeout(
            Duration::from_secs(2),
            tx.send_request(
                Request::get("http://xhttp.test/quick")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            ),
        )
        .await
        .expect("request #3 must scale to conn2 while UpstreamBody holds conn1 permits")
        .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(
            r3.into_body().collect().await.unwrap().to_bytes(),
            "quick-2"
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 2);

        // 4. Close streaming bodies r1 & r2 -> permits released cleanly -> request #4 reuses pool
        hold_senders.lock().unwrap().clear();
        let _ = r1.into_body().collect().await.unwrap();
        let _ = r2.into_body().collect().await.unwrap();
        let r4 = timeout(
            Duration::from_secs(2),
            tx.send_request(
                Request::get("http://xhttp.test/quick")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(r4.status(), StatusCode::OK);
        assert_eq!(
            r4.into_body().collect().await.unwrap().to_bytes(),
            "quick-1"
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 2);

        drop(tx);
        conn_task.abort();
        relay_task.abort();
        upstream_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pass2_security_and_protocol_regression_suite() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        // 1. Critical #2: obs-text in X-Forwarded-For behind trusted_proxies must NOT spoof 127.0.0.1
        {
            let mut headers = HeaderMap::new();
            headers.append(X_FORWARDED_FOR, HeaderValue::from_static("127.0.0.1"));
            headers.append(
                X_FORWARDED_FOR,
                HeaderValue::from_bytes(b"\x80, 198.51.100.9").unwrap(),
            );
            let trusted = crate::ip_set::IpSet::from_specs(&["10.0.0.0/8".to_owned()]).unwrap();
            let direct: IpAddr = "10.0.0.5".parse().unwrap();
            let (client_ip, was_trusted) =
                resolve_client_ip(direct, Some(&trusted), &headers, &[X_FORWARDED_FOR]);
            assert!(was_trusted);
            assert_eq!(client_ip, "198.51.100.9".parse::<IpAddr>().unwrap());
            let peer = Peer::new("10.0.0.5:44000".parse().unwrap()).unwrap();
            let ips = Some(ClientIpInfo {
                direct_ip: direct,
                client_ip,
                trusted: was_trusted,
                from_dedicated_header: false,
            });
            prepare_proxy_headers(
                &mut headers,
                &Uri::from_static("/"),
                Some(&peer),
                ips,
                true,
                &[X_FORWARDED_FOR],
                true,
            )
            .unwrap();
            assert_eq!(headers[X_FORWARDED_FOR], "198.51.100.9, 10.0.0.5");
        }

        // 2. High #4: obs-text in Connection header must NOT bypass hop-by-hop stripping or TE nomination
        {
            let mut headers = HeaderMap::new();
            headers.insert(
                CONNECTION,
                HeaderValue::from_bytes(b"X-Secret, te, \x80").unwrap(),
            );
            headers.insert("x-secret", HeaderValue::from_static("leak"));
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
            assert!(header_has_token(&headers, CONNECTION, "te"));
            let te_nominated = strip_hop_by_hop_headers(&mut headers);
            assert!(te_nominated);
            assert!(!headers.contains_key("x-secret"));
            assert!(!headers.contains_key(CONNECTION));
        }

        // 3. High #3: handle_path traversal (/api/x/../../api/admin) cannot bypass inner ACL,
        //    and /./api/%252fsecret does not double-decode %252f
        {
            let config = crate::caddyfile::parse(
                r#"
                http://acl.test {
                    handle_path /api/* {
                        handle /admin/* {
                            respond "forbidden" 403
                        }
                        handle {
                            respond "{path}" 200
                        }
                    }
                }
                "#,
            )
            .unwrap();
            let server = Server::new(config).unwrap();
            let conns = crate::runtime::Connections::default();
            let peer = Peer::new("127.0.0.1:45001".parse().unwrap()).unwrap();
            let r_bypass = server
                .handle(
                    Request::builder()
                        .uri("/api/x/../../api/admin/users")
                        .header(HOST, "acl.test")
                        .body(None)
                        .unwrap(),
                    Some(&peer),
                    false,
                    &conns,
                )
                .await
                .unwrap();
            assert_eq!(r_bypass.status(), StatusCode::FORBIDDEN);

            let r_double = server
                .handle(
                    Request::builder()
                        .uri("/./api/%252fsecret")
                        .header(HOST, "acl.test")
                        .body(None)
                        .unwrap(),
                    Some(&peer),
                    false,
                    &conns,
                )
                .await
                .unwrap();
            assert_eq!(r_double.status(), StatusCode::OK);
            assert_eq!(
                r_double.into_body().collect().await.unwrap().to_bytes(),
                "/%252fsecret"
            );
        }

        // 4. High #5: pre-handshake slowloris times out cleanly on both serve_connection & serve_http2
        {
            let config =
                crate::caddyfile::parse("http://slow.test { respond \"ok\" 200 }").unwrap();
            let server = Arc::new(Server::new(config).unwrap());
            let peer: SocketAddr = "127.0.0.1:45002".parse().unwrap();

            let (_client1, srv1) = tokio::io::duplex(256);
            let err1 = serve_connection_with_drain_timeout(
                srv1,
                server.clone(),
                peer,
                false,
                crate::runtime::Connections::default(),
                Some(Duration::from_millis(60)),
            )
            .await
            .unwrap_err();
            assert!(err1.to_string().contains("timed out"), "got: {err1}");

            let (mut client2, srv2) = tokio::io::duplex(256);
            tokio::io::AsyncWriteExt::write_all(&mut client2, b"PRI ")
                .await
                .unwrap();
            let err2 = serve_http2_with_drain_timeout(
                srv2,
                server,
                peer,
                true,
                crate::runtime::Connections::default(),
                Some(Duration::from_millis(60)),
            )
            .await
            .unwrap_err();
            assert!(err2.to_string().contains("timed out"), "got: {err2}");
        }

        // 5. Medium #10 & Low #11: 503 all-unhealthy upstream & 400 invalid WS upgrade flow
        //    through handle_errors, and `{err.message}` has no trailing `\n` breaking headers!
        {
            let config = crate::caddyfile::parse(
                r#"
                http://err.test {
                    reverse_proxy 127.0.0.1:9
                    handle_errors 503 {
                        header X-Err "{err.message}"
                        respond "handled:{err.status_code}" 503
                    }
                    handle_errors 400 {
                        header X-Err "{err.message}"
                        respond "handled:{err.status_code}" 400
                    }
                }
                "#,
            )
            .unwrap();
            let server = Server::new(config).unwrap();
            // Mark the sole upstream unhealthy -> 503
            if let Some(proxy) = &server.sites[0].proxy {
                proxy.upstreams[0].healthy.store(false, Ordering::Relaxed);
            }
            for route in &server.sites[0].routes {
                if let Action::Proxy(proxy) = &route.action {
                    proxy.upstreams[0].healthy.store(false, Ordering::Relaxed);
                }
            }
            let conns = crate::runtime::Connections::default();
            let peer = Peer::new("127.0.0.1:45003".parse().unwrap()).unwrap();

            let r503 = server
                .handle(
                    Request::builder()
                        .uri("/down")
                        .header(HOST, "err.test")
                        .body(None)
                        .unwrap(),
                    Some(&peer),
                    false,
                    &conns,
                )
                .await
                .unwrap();
            assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(r503.headers()["x-err"], "no healthy upstream available");
            assert_eq!(
                r503.into_body().collect().await.unwrap().to_bytes(),
                "handled:503"
            );

            let r400 = server
                .handle(
                    Request::builder()
                        .uri("/ws")
                        .header(HOST, "err.test")
                        .header(CONNECTION, "Upgrade")
                        .header(UPGRADE, "websocket")
                        .body(None)
                        .unwrap(),
                    Some(&peer),
                    false,
                    &conns,
                )
                .await
                .unwrap();
            assert_eq!(r400.status(), StatusCode::BAD_REQUEST);
            assert_eq!(r400.headers()["x-err"], "invalid WebSocket upgrade");
            assert_eq!(
                r400.into_body().collect().await.unwrap().to_bytes(),
                "handled:400"
            );
        }

        // 6. Medium #7: upstream Connection: close with Content-Length: 0 must NOT recycle socket
        {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = upstream.local_addr().unwrap();
            let accepts = Arc::new(AtomicUsize::new(0));
            let accepts_bg = accepts.clone();
            let up_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut sock, _) = upstream.accept().await.unwrap();
                    accepts_bg.fetch_add(1, Ordering::Relaxed);
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                        .await
                        .unwrap();
                    tokio::io::AsyncWriteExt::write_all(
                        &mut sock,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                }
            });
            let config = crate::caddyfile::parse(&format!(
                "http://close.test {{ reverse_proxy {up_addr} }}"
            ))
            .unwrap();
            let server = Server::new(config).unwrap();
            let conns = crate::runtime::Connections::default();
            let peer = Peer::new("127.0.0.1:45004".parse().unwrap()).unwrap();
            for _ in 0..2 {
                let r = server
                    .handle(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/submit")
                            .header(HOST, "close.test")
                            .body(None)
                            .unwrap(),
                        Some(&peer),
                        false,
                        &conns,
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
            }
            assert_eq!(accepts.load(Ordering::Relaxed), 2);
            up_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn upload_progress_tracks_activity_and_stops_cleanly_with_and_without_stream_idle_timeout()
     {
        // 1. With tracking enabled: record_activity extends deadline; stop_tracking freezes updates.
        let t0 = monotonic_ms();
        let progress = Arc::new(UploadProgress::new(t0, true));
        assert!(progress.tracking.load(Ordering::Relaxed));
        assert_eq!(progress.last_activity_ms(), t0);

        tokio::time::sleep(Duration::from_millis(15)).await;
        progress.note_progress();
        let t1 = progress.last_activity_ms();
        assert!(
            t1 >= t0 + 10,
            "expected activity timestamp advance: {t0} -> {t1}"
        );

        progress.stop_tracking();
        assert!(!progress.tracking.load(Ordering::Relaxed));
        tokio::time::sleep(Duration::from_millis(15)).await;
        progress.note_progress();
        assert_eq!(
            progress.last_activity_ms(),
            t1,
            "stopped tracker must ignore subsequent note_progress calls"
        );

        // 2. With tracking disabled (no header timeout & no stream_idle_timeout): note_progress is a no-op.
        let untracked = UploadProgress::new(0, false);
        assert_eq!(untracked.last_activity_ms(), 0);
        untracked.note_progress();
        assert_eq!(untracked.last_activity_ms(), 0);

        // 3. response_deadline extends while UploadProgress records activity, then expires when idle.
        let p = Arc::new(UploadProgress::new(monotonic_ms(), true));
        let p_bg = p.clone();
        let ticker = tokio::spawn(async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                p_bg.note_progress();
            }
        });
        let ok = response_deadline(
            async {
                tokio::time::sleep(Duration::from_millis(110)).await;
                Ok::<_, BoxError>("done")
            },
            Some(Duration::from_millis(70)),
            p.last_activity_ms(),
            Some(p.as_ref()),
        )
        .await;
        assert_eq!(ok.unwrap(), "done");
        ticker.await.unwrap();

        let idle_p = Arc::new(UploadProgress::new(monotonic_ms(), true));
        let timed_out = response_deadline(
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok::<_, BoxError>("too-late")
            },
            Some(Duration::from_millis(50)),
            idle_p.last_activity_ms(),
            Some(idle_p.as_ref()),
        )
        .await;
        assert!(timed_out.unwrap_err().is::<UpstreamTimeout>());
    }

    #[tokio::test]
    async fn header_up_ip_only_fast_path_snapshot_path_and_safe_cf_xff() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let service = service_fn(|req: Request<Incoming>| async move {
                let hdr = |name: &str| {
                    req.headers()
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned()
                };
                let body = format!(
                    "real={}|remote={}|xff={}|custom={}|uri={}",
                    hdr("x-real-ip"),
                    hdr("x-remote"),
                    hdr("x-forwarded-for"),
                    hdr("x-copied"),
                    hdr("x-orig-uri"),
                );
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
            });
            for _ in 0..2 {
                let (sock, _) = upstream.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(sock), service)
                        .await;
                });
            }
        });

        let config = crate::caddyfile::parse(&format!(
            r#"
{{
    trusted_proxies 173.245.48.0/20
    client_ip_headers CF-Connecting-IP X-Forwarded-For
}}
http://ip-only.test {{
    reverse_proxy http://{up_addr} {{
        header_up X-Real-IP {{client_ip}}
        header_up X-Remote {{remote_host}}
    }}
}}
http://snapshot.test {{
    reverse_proxy http://{up_addr} {{
        header_up X-Real-IP {{client_ip}}
        header_up X-Copied {{http.request.header.X-Custom}}
        header_up X-Orig-Uri {{http.request.uri}}
    }}
}}
"#
        ))
        .unwrap();
        let server = Server::new(config).unwrap();
        let conns = crate::runtime::Connections::default();
        let cf_peer = Peer::new("173.245.48.10:55100".parse().unwrap()).unwrap();

        // 1. IP-only fast path + spoofed XFF behind CF-Connecting-IP must NOT leak spoofed XFF
        let r1 = server
            .handle(
                Request::builder()
                    .uri("/a?k=1")
                    .header(HOST, "ip-only.test")
                    .header("CF-Connecting-IP", "198.51.100.22")
                    .header("X-Forwarded-For", "6.6.6.6")
                    .body(None)
                    .unwrap(),
                Some(&cf_peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let b1 =
            String::from_utf8(r1.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(
            b1,
            "real=198.51.100.22|remote=173.245.48.10|xff=198.51.100.22, 173.245.48.10|custom=|uri="
        );

        // 2. Full header/URI snapshot path
        let r2 = server
            .handle(
                Request::builder()
                    .uri("/snap?x=2")
                    .header(HOST, "snapshot.test")
                    .header("CF-Connecting-IP", "198.51.100.33")
                    .header("X-Custom", "hello-snap")
                    .body(None)
                    .unwrap(),
                Some(&cf_peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let b2 =
            String::from_utf8(r2.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(
            b2,
            "real=198.51.100.33|remote=|xff=198.51.100.33, 173.245.48.10|custom=hello-snap|uri=/snap?x=2"
        );
        up_task.await.unwrap();
    }

    #[tokio::test]
    async fn catchall_tls_serves_unknown_empty_sni_and_custom_400_error() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-catchall-test-{}",
            std::process::id() ^ (monotonic_ms() as u32)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let known_gen =
            rcgen::generate_simple_self_signed(vec!["known.example.test".to_owned()]).unwrap();
        let catchall_gen =
            rcgen::generate_simple_self_signed(vec!["default.example.test".to_owned()]).unwrap();
        let known_cert = dir.join("known.crt");
        let known_key = dir.join("known.key");
        let catchall_cert = dir.join("catchall.crt");
        let catchall_key = dir.join("catchall.key");
        std::fs::write(&known_cert, known_gen.cert.pem()).unwrap();
        std::fs::write(&known_key, known_gen.signing_key.serialize_pem()).unwrap();
        std::fs::write(&catchall_cert, catchall_gen.cert.pem()).unwrap();
        std::fs::write(&catchall_key, catchall_gen.signing_key.serialize_pem()).unwrap();

        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_port = https_listener.local_addr().unwrap().port();
        drop(https_listener);

        let config = crate::caddyfile::parse(&format!(
            r#"
{{
    https_port {https_port}
    tls_alpn_mode nginx
}}
https://known.example.test:{https_port} {{
    tls {} {}
    respond "known-ok" 200
}}
https://*:{https_port} {{
    tls {} {}
    handle_errors 400 {{
        respond "custom-400" 400
    }}
    respond "catchall-ok" 403
}}
"#,
            known_cert.display(),
            known_key.display(),
            catchall_cert.display(),
            catchall_key.display(),
        ))
        .unwrap();

        let server = Arc::new(Server::new(config).unwrap());
        let stop = tokio_util::sync::CancellationToken::new();
        let (endpoints, _) = server.prepare_tls_endpoints(None, &stop).await.unwrap();
        let (_, view, acceptor) = endpoints.into_iter().next().unwrap();

        // Check catchall TLS handshake with unknown SNI
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn({
            let view = view.clone();
            let acceptor = acceptor.clone();
            async move {
                for _ in 0..3 {
                    let (sock, peer) = listener.accept().await.unwrap();
                    let view = view.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        view.serve_socket(
                            sock,
                            peer,
                            Some(acceptor),
                            crate::runtime::Connections::default(),
                        )
                        .await;
                    });
                }
            }
        });

        let provider = rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone();
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(provider)))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg.clone()));

        // 1) Unknown SNI succeeds with catchall cert and returns catchall 403
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("unknown-probe.test").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            let peer_cert = tls.get_ref().1.peer_certificates().unwrap()[0].as_ref();
            assert_eq!(peer_cert, catchall_gen.cert.der().as_ref());
            tokio::io::AsyncWriteExt::write_all(
                &mut tls,
                b"GET / HTTP/1.1\r\nHost: unknown-probe.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut tls, &mut resp).await;
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.contains("403") && text.ends_with("catchall-ok"),
                "{text:?}"
            );
        }

        // 2) Empty SNI (IP literal disables SNI in rustls client) succeeds with catchall cert!
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let ip_sni = rustls::pki_types::ServerName::IpAddress(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into(),
            );
            let mut tls = connector.connect(ip_sni, tcp).await.unwrap();
            let peer_cert = tls.get_ref().1.peer_certificates().unwrap()[0].as_ref();
            assert_eq!(peer_cert, catchall_gen.cert.der().as_ref());
            tokio::io::AsyncWriteExt::write_all(
                &mut tls,
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut tls, &mut resp).await;
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.contains("403") && text.ends_with("catchall-ok"),
                "{text:?}"
            );
        }

        // 3) Known SNI gets known cert and 200 known-ok
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("known.example.test").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            let peer_cert = tls.get_ref().1.peer_certificates().unwrap()[0].as_ref();
            assert_eq!(peer_cert, known_gen.cert.der().as_ref());
            tokio::io::AsyncWriteExt::write_all(
                &mut tls,
                b"GET / HTTP/1.1\r\nHost: known.example.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut tls, &mut resp).await;
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.contains("200") && text.ends_with("known-ok"),
                "{text:?}"
            );
        }

        // 4) Missing Host (400) dispatches through catchall site's handle_errors 400
        let r400 = view
            .handle(
                Request::builder().uri("/").body(None).unwrap(),
                None,
                true,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(r400.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            r400.into_body().collect().await.unwrap().to_bytes(),
            "custom-400"
        );

        stop.cancel();
        srv_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upstream_https_skip_verify_custom_ca_and_dynamic_sni() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-up-ssl-test-{}",
            std::process::id() ^ (monotonic_ms() as u32)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let generated =
            rcgen::generate_simple_self_signed(vec!["backend.internal".to_owned()]).unwrap();
        let ca_path = dir.join("backend-ca.pem");
        std::fs::write(&ca_path, generated.cert.pem()).unwrap();

        let certs = vec![generated.cert.der().clone()];
        let key = rustls::pki_types::PrivateKeyDer::try_from(generated.signing_key.serialize_der())
            .unwrap();
        let mut up_tls_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        up_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let up_acceptor = TlsAcceptor::from(Arc::new(up_tls_cfg));

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (sock, _) = upstream.accept().await.unwrap();
                let acceptor = up_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(sock).await {
                        let sni = tls.get_ref().1.server_name().unwrap_or("<none>").to_owned();
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let sni = sni.clone();
                            async move {
                                let host = req
                                    .headers()
                                    .get(HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                                    "sni={sni}|host={host}"
                                )))))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                });
            }
        });

        let config = crate::caddyfile::parse(&format!(
            r#"
http://strict.test {{
    reverse_proxy https://{up_addr}
}}
http://skip-dyn.test {{
    reverse_proxy https://{up_addr} {{
        transport http {{
            tls_insecure_skip_verify
            tls_server_name {{http.request.host}}
        }}
        header_up Host {{http.request.host}}
    }}
}}
http://custom-ca.test {{
    reverse_proxy https://{up_addr} {{
        tls_trusted_ca_certs {}
        tls_server_name backend.internal
    }}
}}
"#,
            ca_path.display()
        ))
        .unwrap();
        let server = Server::new(config).unwrap();
        let conns = crate::runtime::Connections::default();
        let peer = Peer::new("127.0.0.1:55200".parse().unwrap()).unwrap();

        // 1) Default strict verification rejects self-signed upstream with 502
        let r_strict = server
            .handle(
                Request::builder()
                    .uri("/")
                    .header(HOST, "strict.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_strict.status(), StatusCode::BAD_GATEWAY);

        // 2) tls_insecure_skip_verify + dynamic tls_server_name {http.request.host}
        let r_skip = server
            .handle(
                Request::builder()
                    .uri("/")
                    .header(HOST, "skip-dyn.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_skip.status(), StatusCode::OK);
        assert_eq!(
            r_skip.into_body().collect().await.unwrap().to_bytes(),
            "sni=skip-dyn.test|host=skip-dyn.test"
        );

        // 3) tls_trusted_ca_certs + static tls_server_name backend.internal
        let r_ca = server
            .handle(
                Request::builder()
                    .uri("/")
                    .header(HOST, "custom-ca.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_ca.status(), StatusCode::OK);
        assert_eq!(
            r_ca.into_body().collect().await.unwrap().to_bytes(),
            format!("sni=backend.internal|host={up_addr}")
        );

        up_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_probe_parity_min_version_tickets_off_and_nginx_alpn() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-probe-parity-test-{}",
            std::process::id() ^ (monotonic_ms() as u32)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let generated =
            rcgen::generate_simple_self_signed(vec!["probe.example.test".to_owned()]).unwrap();
        let cert = dir.join("probe.crt");
        let key = dir.join("probe.key");
        std::fs::write(&cert, generated.cert.pem()).unwrap();
        std::fs::write(&key, generated.signing_key.serialize_pem()).unwrap();

        let build_acceptor = |extra_global: &str| {
            let extra_global = extra_global.to_owned();
            let cert = cert.clone();
            let key = key.clone();
            async move {
                let cfg = crate::caddyfile::parse(&format!(
                    "{{ {extra_global} }}\nhttps://probe.example.test:8443 {{ tls {} {}\n respond \"ok\" 200 }}",
                    cert.display(),
                    key.display()
                ))
                .unwrap();
                let server = Arc::new(Server::new(cfg).unwrap());
                let stop = tokio_util::sync::CancellationToken::new();
                let (mut eps, _) = server.prepare_tls_endpoints(None, &stop).await.unwrap();
                stop.cancel();
                eps.pop().unwrap().2
            }
        };

        let provider = rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone();

        // 1) tls_alpn_mode nginx: rejects unknown ALPN with no_application_protocol alert
        //    (matching nginx 1.21.4+), succeeds without ALPN, and negotiates http/1.0 & http/0.9.
        let nginx_acceptor =
            build_acceptor("tls_alpn_mode nginx\n tls_min_version 1.3\n tls_session_tickets off")
                .await;
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let srv = tokio::spawn(async move { nginx_acceptor.accept(server_io).await });
            let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(provider.clone())))
                .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"unknown-probe-alpn".to_vec()];
            let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = rustls::pki_types::ServerName::try_from("probe.example.test").unwrap();
            assert!(
                conn.connect(sni, client_io).await.is_err(),
                "nginx ALPN mode must send no_application_protocol on unknown ALPN"
            );
            let _ = srv.await;
        }
        {
            let nginx_acceptor = build_acceptor("tls_alpn_mode nginx").await;
            for proto in [b"http/1.0".as_slice(), b"http/0.9".as_slice()] {
                let (client_io, server_io) = tokio::io::duplex(16384);
                let acc = nginx_acceptor.clone();
                let srv = tokio::spawn(async move { acc.accept(server_io).await });
                let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(
                        provider.clone(),
                    )))
                    .with_no_client_auth();
                client_cfg.alpn_protocols = vec![proto.to_vec()];
                let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
                let sni = rustls::pki_types::ServerName::try_from("probe.example.test").unwrap();
                let tls = conn.connect(sni, client_io).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(proto));
                assert!(srv.await.unwrap().is_ok());
            }
        }
        // 1b) tls_alpn_mode permissive: unknown ALPN succeeds without alert & yields no ALPN
        let permissive_acceptor = build_acceptor("tls_alpn_mode permissive").await;
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let srv = tokio::spawn(async move { permissive_acceptor.accept(server_io).await });
            let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(provider.clone())))
                .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"unknown-probe-alpn".to_vec()];
            let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = rustls::pki_types::ServerName::try_from("probe.example.test").unwrap();
            let tls = conn
                .connect(sni, client_io)
                .await
                .expect("permissive ALPN mode must not abort on unknown ALPN");
            assert_eq!(tls.get_ref().1.alpn_protocol(), None);
            assert!(srv.await.unwrap().is_ok());
        }

        // 2) tls_min_version 1.3 rejects TLS 1.2-only client
        let tls13_acceptor = build_acceptor("tls_min_version 1.3").await;
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let srv = tokio::spawn(async move { tls13_acceptor.accept(server_io).await });
            let client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(provider.clone())))
                .with_no_client_auth();
            let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = rustls::pki_types::ServerName::try_from("probe.example.test").unwrap();
            assert!(
                conn.connect(sni, client_io).await.is_err(),
                "TLS 1.2 client must be rejected when tls_min_version is 1.3"
            );
            let _ = srv.await;
        }

        // 3) tls_alpn_mode strict rejects unknown ALPN
        let strict_acceptor = build_acceptor("tls_alpn_mode strict").await;
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let srv = tokio::spawn(async move { strict_acceptor.accept(server_io).await });
            let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DangerousSkipVerify(provider)))
                .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"unknown-probe-alpn".to_vec()];
            let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let sni = rustls::pki_types::ServerName::try_from("probe.example.test").unwrap();
            assert!(
                conn.connect(sni, client_io).await.is_err(),
                "strict ALPN mode must reject unknown ALPN"
            );
            let _ = srv.await;
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn respond_headers_request_id_and_per_route_access_log() {
        let config = crate::caddyfile::parse(
            r#"
{
    access_log stdout
}
http://s3.test {
    @secret path /secret/*
    handle @secret {
        access_log off
        respond "quiet" 200
    }
    respond 403 {
        header Content-Type application/xml
        header x-amz-request-id {request_id}
        body "<Error><Code>AccessDenied</Code><RequestId>{request_id}</RequestId><Host>{host}</Host></Error>"
    }
}
"#,
        )
        .unwrap();
        let server = Server::new(config).unwrap();
        let conns = crate::runtime::Connections::default();

        // 1) S3-style 403 with matching 32-hex request_id in header and XML body
        let (resp, should_log) = server
            .handle_inner(
                Request::builder()
                    .uri("/denied")
                    .header(HOST, "s3.test")
                    .body(None)
                    .unwrap(),
                None,
                false,
                &conns,
                None,
            )
            .await;
        assert!(should_log, "default route must keep access_log enabled");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.headers()["content-type"], "application/xml");
        let req_id = resp.headers()["x-amz-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(req_id.len(), 32);
        assert!(
            req_id
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
        );
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            body,
            format!(
                "<Error><Code>AccessDenied</Code><RequestId>{req_id}</RequestId><Host>s3.test</Host></Error>"
            )
        );

        // 2) Secret route suppresses access_log
        let (secret_resp, secret_log) = server
            .handle_inner(
                Request::builder()
                    .uri("/secret/tunnel")
                    .header(HOST, "s3.test")
                    .body(None)
                    .unwrap(),
                None,
                false,
                &conns,
                None,
            )
            .await;
        assert_eq!(secret_resp.status(), StatusCode::OK);
        assert!(
            !secret_log,
            "access_log off on secret route must disable logging"
        );
    }

    #[test]
    fn route_access_log_override_preserves_http1_fast_path_for_unlogged_routes() {
        let config = crate::caddyfile::parse(
            r#"
{
    access_log off
}
http://fast.test:8080 {
    @logged path /audit/*
    handle @logged {
        access_log on
        reverse_proxy http://127.0.0.1:9001
    }
    reverse_proxy http://127.0.0.1:9002
}
"#,
        )
        .unwrap();
        let server = Server::new(config).unwrap();
        assert!(
            server.has_fast_http_proxy,
            "site with a single access_log-on route must keep fast HTTP/1 proxy enabled"
        );
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(
            server
                .resolve_fast_proxy("fast.test", "GET", "/normal", false, ip, ip)
                .is_some(),
            "unlogged route must use fast HTTP/1 proxy"
        );
        assert!(
            server
                .resolve_fast_proxy("fast.test", "GET", "/audit/hit", false, ip, ip)
                .is_none(),
            "logged route must fall back to hyper so access_log is emitted"
        );
    }

    #[tokio::test]
    async fn connection_and_request_future_sizes_stay_bounded() {
        let config = crate::caddyfile::parse("http://size.test:8080 { respond ok }").unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let conns = crate::runtime::Connections::default();
        let (io, _other) = tokio::io::duplex(64);
        let req = Request::builder()
            .uri("/")
            .header(HOST, "size.test")
            .body(None)
            .unwrap();
        let handle_fut = server.handle(req, None, false, &conns);
        let handle_size = std::mem::size_of_val(&handle_fut);
        drop(handle_fut);

        let provider = rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone();
        let rc = rcgen::generate_simple_self_signed(vec!["size.test".to_owned()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rc.signing_key.serialize_der().into());
        let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rc.cert.der().clone()], key)
            .unwrap();
        let acceptor = HttpTlsAcceptor::new(Arc::new(tls_cfg), TlsAlpnMode::Strict);
        let tls_fut = server.clone().serve_tls(io, peer, acceptor, conns);
        let tls_size = std::mem::size_of_val(&tls_fut);
        drop(tls_fut);

        eprintln!("future sizes: handle={handle_size}B serve_tls={tls_size}B");
        assert!(
            tls_size <= 3584,
            "serve_tls future regressed to {tls_size} bytes (limit 3584)"
        );
        assert!(
            handle_size <= 2048,
            "Server::handle future regressed to {handle_size} bytes (limit 2048)"
        );
    }

    #[tokio::test]
    async fn nginx_profile_http1_preserves_respond_header_case_order_server_http10_and_8k_uri() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = crate::caddyfile::parse(
            r#"
{
    profile nginx-1.28-openssl-3
}
http://order.test:8080 {
    @route path /routed
    handle @route {
        header x-Route-Beta beta
        header X-route-alpha alpha
        respond "routed" 200
    }
    respond 403 {
        header Content-Type application/xml
        header x-Amz-Second two
        header X-amz-first one
        body "denied"
    }
}
"#,
        )
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let peer: SocketAddr = "127.0.0.1:51234".parse().unwrap();

        // 1) Respond block preserves exact header case & order + HTTP/1.0 -> HTTP/1.1 + Connection: close
        let (mut c1, s1) = tokio::io::duplex(8192);
        let t1 = tokio::spawn(serve_http1_with_drain(
            s1,
            server.clone(),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        c1.write_all(b"GET /denied HTTP/1.0\r\nHost: order.test\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut out1 = Vec::new();
        c1.read_to_end(&mut out1).await.unwrap();
        let txt1 = String::from_utf8(out1).unwrap();
        let lines1: Vec<&str> = txt1.split("\r\n").collect();
        assert_eq!(lines1[0], "HTTP/1.1 403 Forbidden", "{txt1}");
        assert_eq!(lines1[1], "Server: nginx", "{txt1}");
        assert!(lines1[2].starts_with("Date: "), "{txt1}");
        assert_eq!(lines1[3], "Content-Type: application/xml", "{txt1}");
        assert_eq!(lines1[4], "Content-Length: 6", "{txt1}");
        assert_eq!(lines1[5], "Connection: close", "{txt1}");
        assert_eq!(lines1[6], "x-Amz-Second: two", "{txt1}");
        assert_eq!(lines1[7], "X-amz-first: one", "{txt1}");
        assert_eq!(lines1[8], "", "{txt1}");
        assert_eq!(lines1[9], "denied", "{txt1}");
        t1.await.unwrap().unwrap();

        // 2) Route `header` directive preserves exact case & order
        let (mut c2, s2) = tokio::io::duplex(8192);
        let t2 = tokio::spawn(serve_http1_with_drain(
            s2,
            server.clone(),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        c2.write_all(b"GET /routed HTTP/1.1\r\nHost: order.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out2 = Vec::new();
        c2.read_to_end(&mut out2).await.unwrap();
        let txt2 = String::from_utf8(out2).unwrap();
        let idx_beta = txt2.find("x-Route-Beta: beta\r\n").unwrap();
        let idx_alpha = txt2.find("X-route-alpha: alpha\r\n").unwrap();
        assert!(idx_beta < idx_alpha, "{txt2}");
        t2.await.unwrap().unwrap();

        // 3) > 8192 byte URI returns 414 + Connection: close
        let (mut c3, s3) = tokio::io::duplex(32 * 1024);
        let t3 = tokio::spawn(serve_http1_with_drain(
            s3,
            server.clone(),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        let long_req = format!(
            "GET /{} HTTP/1.1\r\nHost: order.test\r\n\r\n",
            "x".repeat(8200)
        );
        c3.write_all(long_req.as_bytes()).await.unwrap();
        let mut out3 = Vec::new();
        c3.read_to_end(&mut out3).await.unwrap();
        let txt3 = String::from_utf8(out3).unwrap();
        assert!(
            txt3.starts_with("HTTP/1.1 414 Request-URI Too Large\r\n"),
            "{txt3}"
        );
        assert!(txt3.contains("Connection: close\r\n"), "{txt3}");
        drop(c3);
        let _ = t3.await;

        // 4) server_header off strips upstream Server header
        let off_cfg = crate::caddyfile::parse(
            r#"
{
    profile nginx-1.28-openssl-3
    server_header off
}
http://off.test:8080 {
    respond "ok" 200
}
"#,
        )
        .unwrap();
        let off_server = Arc::new(Server::new(off_cfg).unwrap());
        let (mut c4, s4) = tokio::io::duplex(8192);
        let t4 = tokio::spawn(serve_http1_with_drain(
            s4,
            off_server,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        c4.write_all(b"GET / HTTP/1.1\r\nHost: off.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out4 = Vec::new();
        c4.read_to_end(&mut out4).await.unwrap();
        let txt4 = String::from_utf8(out4).unwrap();
        assert!(!txt4.to_ascii_lowercase().contains("\r\nserver:"), "{txt4}");
        t4.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn h2_upload_throughput_exceeds_25mbps_over_80ms_rtt_for_nginx_and_default_profiles() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_delay_direction<R, W>(mut reader: R, mut writer: W, one_way_delay: Duration)
        where
            R: tokio::io::AsyncRead + Unpin + Send + 'static,
            W: tokio::io::AsyncWrite + Unpin + Send + 'static,
        {
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let deliver_at = tokio::time::Instant::now() + one_way_delay;
                            if tx.send((deliver_at, buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            tokio::spawn(async move {
                while let Some((deliver_at, data)) = rx.recv().await {
                    tokio::time::sleep_until(deliver_at).await;
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
            });
        }

        // Start a local HTTP/1.1 upstream sink that drains the full POST body and returns 200 OK.
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let service = service_fn(|mut req: Request<Incoming>| async move {
                        let mut total = 0usize;
                        while let Some(frame) = req.body_mut().frame().await {
                            let Ok(frame) = frame else {
                                break;
                            };
                            if let Some(data) = frame.data_ref() {
                                total += data.len();
                            }
                        }
                        Ok::<_, hyper::Error>(Response::new(Body::from_bytes(Bytes::from(
                            format!("{total}"),
                        ))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(sock), service)
                        .await;
                });
            }
        });

        for profile_line in ["", "profile nginx-1.28-openssl-3\n"] {
            let cfg_text = format!(
                "{{\n    auto_https off\n    {profile_line}}}\nhttp://upload.test:8080 {{\n    reverse_proxy {upstream_addr}\n}}\n"
            );
            let cfg = crate::caddyfile::parse(&cfg_text).unwrap();
            let server = Arc::new(Server::new(cfg).unwrap());
            let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_listener.local_addr().unwrap();
            let server_clone = server.clone();
            let srv_accept = tokio::spawn(async move {
                if let Ok((sock, peer)) = srv_listener.accept().await {
                    let _ = sock.set_nodelay(true);
                    let _ = serve_http2_with_drain(
                        sock,
                        server_clone,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                }
            });

            // Establish a 40ms-each-way (80ms RTT) TCP relay between client and server.
            let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay_addr = relay_listener.local_addr().unwrap();
            let relay_task = tokio::spawn(async move {
                if let Ok((client_side, _)) = relay_listener.accept().await {
                    let _ = client_side.set_nodelay(true);
                    let server_side = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
                    let _ = server_side.set_nodelay(true);
                    let (cr, cw) = client_side.into_split();
                    let (sr, sw) = server_side.into_split();
                    spawn_delay_direction(cr, sw, Duration::from_millis(40)).await;
                    spawn_delay_direction(sr, cw, Duration::from_millis(40)).await;
                }
            });

            let stream = tokio::net::TcpStream::connect(relay_addr).await.unwrap();
            let _ = stream.set_nodelay(true);
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .adaptive_window(true)
                .handshake(TokioIo::new(stream))
                .await
                .unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            // Warm up SETTINGS / preface round-trip so we measure upload transfer throughput cleanly.
            let warm_req = Request::builder()
                .method("POST")
                .uri("http://upload.test/warm")
                .body(Body::from_bytes(Bytes::from_static(b"ok")))
                .unwrap();
            let warm_resp = sender.send_request(warm_req).await.unwrap();
            assert_eq!(warm_resp.status(), StatusCode::OK);

            // Stream 16 MiB POST body across the 80ms RTT relay.
            struct ChannelBody(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, BoxError>>);
            impl hyper::body::Body for ChannelBody {
                type Data = Bytes;
                type Error = BoxError;
                fn poll_frame(
                    mut self: Pin<&mut Self>,
                    cx: &mut TaskContext<'_>,
                ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
                    self.0.poll_recv(cx)
                }
            }
            const UPLOAD_BYTES: usize = 16 * 1024 * 1024;
            const CHUNK_SIZE: usize = 64 * 1024;
            let (tx, rx) =
                tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, BoxError>>(64);
            tokio::spawn(async move {
                let chunk = Bytes::from(vec![b'u'; CHUNK_SIZE]);
                for _ in 0..(UPLOAD_BYTES / CHUNK_SIZE) {
                    if tx
                        .send(Ok(hyper::body::Frame::data(chunk.clone())))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let body = Body::Boxed(ChannelBody(rx).boxed());
            let start = std::time::Instant::now();
            let req = Request::builder()
                .method("POST")
                .uri("http://upload.test/upload")
                .header(http::header::CONTENT_LENGTH, UPLOAD_BYTES.to_string())
                .body(body)
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let elapsed = start.elapsed();
            assert_eq!(
                std::str::from_utf8(&resp_bytes).unwrap(),
                UPLOAD_BYTES.to_string()
            );
            let mbps = (UPLOAD_BYTES as f64) / (1024.0 * 1024.0) / elapsed.as_secs_f64();
            assert!(
                mbps >= 25.0,
                "H2 upload throughput {mbps:.2} MiB/s < 25 MiB/s for profile={profile_line:?} (elapsed={elapsed:?})"
            );

            drop(sender);
            conn_task.abort();
            relay_task.abort();
            srv_accept.abort();
        }
        upstream_task.abort();
    }

    #[tokio::test]
    async fn b11_core_health_decoy_and_active_session_grace() {
        // Spawn an h2c upstream core that serves initial XHTTP bytes cleanly, then closes.
        let core_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let core_addr = core_listener.local_addr().unwrap();
        let core_stop = tokio_util::sync::CancellationToken::new();
        let core_stop_task = core_stop.clone();
        let core_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = core_stop_task.cancelled() => break,
                    accepted = core_listener.accept() => {
                        let Ok((sock, _)) = accepted else { break; };
                        let _ = sock.set_nodelay(true);
                        let stop_conn = core_stop_task.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(|req: Request<Incoming>| async move {
                                let path = req.uri().path().to_owned();
                                let stream = futures_util::stream::unfold(0u8, move |step| {
                                    let p = path.clone();
                                    async move {
                                        if step == 0 {
                                            Some((
                                                Ok::<_, BoxError>(Frame::data(Bytes::from(
                                                    format!("core-chunk-0:{p}"),
                                                ))),
                                                1,
                                            ))
                                        } else {
                                            tokio::time::sleep(Duration::from_secs(10)).await;
                                            None
                                        }
                                    }
                                });
                                let body = Body::Boxed(
                                    http_body_util::BodyExt::boxed(StreamBody::new(stream)),
                                );
                                Ok::<_, Infallible>(Response::new(body))
                            });
                            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(sock), svc);
                            tokio::select! {
                                _ = conn => {}
                                _ = stop_conn.cancelled() => {}
                            }
                        });
                    }
                }
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    xhttp_resumption {{
        path_prefix /xhttp
        session_idle_timeout 60s
        stall_reconnect 4s
    }}
}}
http://b11.test:8080 {{
    s3_decoy {{
        region us-east-1
        server_header AmazonS3
    }}
    reverse_proxy h2c://{core_addr} {{
        core_health {{
            ping_interval 1s
            ping_timeout 1s
            fall 1
            rise 1
            secret_paths /xhttp
            decoy_mode s3_403
            restart_grace 5s
        }}
    }}
}}
"#
        ))
        .unwrap();

        let server = Arc::new(Server::new(cfg).unwrap());
        let bg_stop = tokio_util::sync::CancellationToken::new();
        server.spawn_b6_to_b15_tasks(&bg_stop);
        let conns = crate::runtime::Connections::default();
        let peer = Peer::new("198.51.100.10:50000".parse().unwrap()).unwrap();

        // Wait briefly for initial healthy h2c ping, then open an active B6 session.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let req1 = Request::get("http://b11.test/xhttp/sess-live-000001")
            .header(HOST, "b11.test")
            .body(None)
            .unwrap();
        let resp1 = server
            .handle(req1, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1
                .headers()
                .get(crate::xhttp_session::HEADER_SESSION)
                .and_then(|v| v.to_str().ok()),
            Some("sess-live-000001")
        );
        let mut body1 = resp1.into_body();
        let first_frame = tokio::time::timeout(Duration::from_secs(2), body1.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(first_frame.starts_with(b"core-chunk-0:"));
        let first_len = first_frame.len();
        drop(body1);

        // Shut down the core and unbind the listener so core_health flips false immediately.
        let before_decoys = crate::metrics::global()
            .core_down_decoy_responses
            .load(Ordering::Relaxed);
        core_stop.cancel();
        core_task.abort();
        drop(core_task);
        tokio::time::sleep(Duration::from_millis(1200)).await;

        // 1) New non-session request on secret_paths gets immediate S3 403 decoy (never 502).
        let started = std::time::Instant::now();
        let req_new = Request::get("http://b11.test/xhttp/new-probe-000001")
            .header(HOST, "b11.test")
            .body(None)
            .unwrap();
        let resp_decoy = server
            .handle(req_new, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(resp_decoy.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp_decoy
                .headers()
                .get(header::SERVER)
                .and_then(|v| v.to_str().ok()),
            Some("AmazonS3")
        );
        assert!(
            crate::metrics::global()
                .core_down_decoy_responses
                .load(Ordering::Relaxed)
                > before_decoys
        );

        // 2) Active B6 session remains alive in session table and replays buffered bytes from offset 0!
        let req_resume = Request::get("http://b11.test/xhttp/sess-live-000001")
            .header(HOST, "b11.test")
            .header(crate::xhttp_session::HEADER_OFFSET, "0")
            .body(None)
            .unwrap();
        let resp_resume = server
            .handle(req_resume, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp_resume.status(), StatusCode::OK);
        let mut body2 = resp_resume.into_body();
        let replay = tokio::time::timeout(Duration::from_secs(2), body2.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(&replay[..first_len], &first_frame[..]);

        bg_stop.cancel();
    }

    static GLOBAL_TEST_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn b7_client_reports_hmac_and_b13_probe_masking_and_b15_s3_decoy() {
        let _guard = GLOBAL_TEST_GUARD.lock().await;

        struct ResetGlobals;
        impl Drop for ResetGlobals {
            fn drop(&mut self) {
                let _ = crate::client_reports::global()
                    .configure(&crate::client_reports::ClientReportsConfig::default());
                crate::probe_detector::ProbeDetector::global()
                    .configure(crate::probe_detector::ProbeDetectorConfig::default());
            }
        }
        let _reset = ResetGlobals;

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    access_log stdout
    client_reports {
        path /_raddy/report
        hmac_secret b7-super-secret-key
    }
    probe_detector {
        sni_pair_window 50ms
        path_enum_threshold 10
        mask_duration 60s
        protected_paths /xhttp
    }
}
http://decoy.test:8080 {
    s3_decoy {
        region eu-west-1
        server_header AmazonS3
    }
    @xhttp path /xhttp/*
    respond @xhttp "real-xhttp" 200
}
"#,
        )
        .unwrap();
        crate::client_reports::global()
            .configure(&cfg.client_reports)
            .unwrap();
        crate::probe_detector::ProbeDetector::global().configure(cfg.probe_detector.clone());

        let server = Arc::new(Server::new(cfg).unwrap());
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let server_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = srv_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&server_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        let client = reqwest::Client::new();
        // 1) Invalid HMAC on /_raddy/report must NOT return 401 — falls through to S3 decoy 403!
        let bad_resp = client
            .post(format!("http://{srv_addr}/_raddy/report"))
            .header("host", "decoy.test")
            .header(crate::client_reports::HEADER_REPORT_TS, "1700000000")
            .header(crate::client_reports::HEADER_REPORT_SIG, "0000bad")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            bad_resp
                .headers()
                .get("server")
                .and_then(|v| v.to_str().ok()),
            Some("AmazonS3")
        );

        // 2) Valid HMAC on /_raddy/report returns 204 No Content!
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let body_str = r#"{"entry":"edge-1","sni":"decoy.test","transport":"xhttp","asn":12389,"outcome":"stall","stall_kb":16,"rtt_ms":42}"#;
        let msg = format!("{now_ts}.{body_str}");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"b7-super-secret-key");
        let tag = ring::hmac::sign(&key, msg.as_bytes());
        let sig_hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let ok_resp = client
            .post(format!("http://{srv_addr}/_raddy/report"))
            .header("host", "decoy.test")
            .header(crate::client_reports::HEADER_REPORT_TS, &now_ts)
            .header(crate::client_reports::HEADER_REPORT_SIG, sig_hex)
            .body(body_str)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::NO_CONTENT);

        // 3) B15 S3 decoy route returns AccessDenied XML on non-xhttp path.
        let s3_resp = client
            .get(format!("http://{srv_addr}/bucket/object.txt"))
            .header("host", "decoy.test")
            .send()
            .await
            .unwrap();
        assert_eq!(s3_resp.status(), StatusCode::FORBIDDEN);
        assert!(s3_resp.headers().contains_key("x-amz-request-id"));
        assert!(s3_resp.headers().contains_key("x-amz-id-2"));
        let s3_xml = s3_resp.text().await.unwrap();
        assert!(s3_xml.contains("AccessDenied"));

        // 4) B13 active probe detection: before trigger /xhttp/test returns 200; after SNI+no-SNI
        //    pair within window, subnet 127.0.0.0/24 is masked into S3 decoy 403 on /xhttp/test!
        let before = client
            .get(format!("http://{srv_addr}/xhttp/test"))
            .header("host", "decoy.test")
            .send()
            .await
            .unwrap();
        assert_eq!(before.status(), StatusCode::OK);

        let peer_ip: IpAddr = "127.0.0.1".parse().unwrap();
        crate::probe_detector::ProbeDetector::global().record_tls_hello(
            peer_ip,
            srv_addr,
            Some("decoy.test"),
            &[b"h2"],
            false,
        );
        crate::probe_detector::ProbeDetector::global().record_tls_hello(
            peer_ip,
            srv_addr,
            None,
            &[b"h2"],
            false,
        );
        let after = client
            .get(format!("http://{srv_addr}/xhttp/test"))
            .header("host", "decoy.test")
            .send()
            .await
            .unwrap();
        assert_eq!(after.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            after.headers().get("server").and_then(|v| v.to_str().ok()),
            Some("AmazonS3")
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn b10_mesh_forwarding_with_b6_continuity_across_entries() {
        // Exit upstream returning client IP seen + XHTTP data.
        let seen_ips = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_ips_srv = Arc::clone(&seen_ips);
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = up_listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_ips_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            if let Some(xff) = req
                                .headers()
                                .get("x-forwarded-for")
                                .and_then(|v| v.to_str().ok())
                            {
                                seen.lock().unwrap().push(xff.to_owned());
                            }
                            Ok::<_, Infallible>(Response::new(Body::from_bytes(
                                Bytes::from_static(b"mesh-xhttp-payload"),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        // Start Exit node HTTP listener.
        let exit_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_listener.local_addr().unwrap();
        let exit_cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    xhttp_resumption {{
        path_prefix /xhttp
        session_idle_timeout 60s
    }}
    mesh {{
        node_id exit-a
        shared_secret mesh-secret-123
        marker_header x-padding
    }}
}}
http://edge.test:8080 {{
    reverse_proxy h2c://{up_addr}
}}
"#
        ))
        .unwrap();
        let exit_server = Arc::new(Server::new(exit_cfg).unwrap());
        let exit_clone = Arc::clone(&exit_server);
        let exit_task = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = exit_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&exit_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        // Entry A and Entry B both point peer exit-a -> exit_addr.
        let entry_cfg = |node_id: &str| {
            crate::caddyfile::parse(&format!(
                r#"
{{
    auto_https off
    mesh {{
        node_id {node_id}
        shared_secret mesh-secret-123
        marker_header x-padding
        peer exit-a h2c://{exit_addr}
    }}
}}
http://edge.test:8080 {{
    respond "entry-local-fallback" 200
}}
"#
            ))
            .unwrap()
        };
        let entry_a = Arc::new(Server::new(entry_cfg("entry-a")).unwrap());
        let entry_b = Arc::new(Server::new(entry_cfg("entry-b")).unwrap());

        let marker = crate::mesh::encode_route_marker(
            "exit-a",
            "mesh-secret-123",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let conns = crate::runtime::Connections::default();
        let peer_client = Peer::new("203.0.113.77:41000".parse().unwrap()).unwrap();

        // Request 1 hits Entry A with signed X-Padding -> forwards to Exit -> creates B6 session!
        let req1 = Request::get("http://edge.test/xhttp/mesh-sess-000001")
            .header(HOST, "edge.test")
            .header("x-padding", &marker)
            .body(None)
            .unwrap();
        let resp1 = entry_a
            .handle(req1, Some(&peer_client), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body1[..], b"mesh-xhttp-payload");

        // Request 2 switches to Entry B with the same session & X-Raddy-Offset: 5 -> resumes seamlessly on Exit!
        let req2 = Request::get("http://edge.test/xhttp/mesh-sess-000001")
            .header(HOST, "edge.test")
            .header("x-padding", &marker)
            .header(crate::xhttp_session::HEADER_OFFSET, "5")
            .body(None)
            .unwrap();
        let resp2 = entry_b
            .handle(req2, Some(&peer_client), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"xhttp-payload");
        assert!(
            seen_ips
                .lock()
                .unwrap()
                .iter()
                .any(|ip| ip.contains("203.0.113.77")),
            "Exit must attribute original client IP via signed mesh header"
        );

        exit_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn b6_post_before_get_establishes_session_and_streams_downlink() {
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let seen_methods = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_methods_srv = Arc::clone(&seen_methods);
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = up_listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_methods_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            seen.lock().unwrap().push(req.method().to_string());
                            if *req.method() == Method::POST {
                                let mut got = Vec::new();
                                if let Some(Ok(frame)) = req.body_mut().frame().await
                                    && let Some(data) = frame.data_ref()
                                {
                                    got.extend_from_slice(data);
                                }
                                assert_eq!(&got, b"hello-up");
                                Ok::<_, Infallible>(Response::new(Body::from_bytes(
                                    Bytes::from_static(b"ack-up"),
                                )))
                            } else {
                                Ok::<_, Infallible>(Response::new(Body::from_bytes(
                                    Bytes::from_static(b"downlink-after-post"),
                                )))
                            }
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    xhttp_resumption {{
        path_prefix /xhttp
        session_idle_timeout 60s
    }}
}}
http://postfirst.test:8080 {{
    reverse_proxy h2c://{up_addr}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let conns = crate::runtime::Connections::default();
        let peer = Peer::new("203.0.113.15:50001".parse().unwrap()).unwrap();

        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let server_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, addr)) = srv_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&server_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        addr,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        let client = reqwest::Client::new();
        let post_resp = client
            .post(format!("http://{srv_addr}/xhttp/sess-post-first-01"))
            .header("host", "postfirst.test")
            .body("hello-up")
            .send()
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);

        let get_req = Request::get("http://postfirst.test/xhttp/sess-post-first-01")
            .header(HOST, "postfirst.test")
            .body(None)
            .unwrap();
        let get_resp = server
            .handle(get_req, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let body = get_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"downlink-after-post");
        let methods = seen_methods.lock().unwrap().clone();
        assert!(methods.contains(&"POST".to_owned()));
        assert!(methods.contains(&"GET".to_owned()));

        srv_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn b11_pre_ping_dead_core_returns_s3_403_not_200() {
        let unused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = unused_listener.local_addr().unwrap();
        drop(unused_listener);

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    xhttp_resumption {{
        path_prefix /xhttp
        session_idle_timeout 60s
    }}
}}
http://preping.test:8080 {{
    s3_decoy {{
        region us-east-1
        server_header AmazonS3
    }}
    reverse_proxy h2c://{dead_addr} {{
        core_health {{
            ping_interval 60s
            ping_timeout 1s
            fall 1
            rise 1
            secret_paths /xhttp
            decoy_mode s3_403
        }}
    }}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        // Intentional: DO NOT spawn background core_health loop — `core_healthy` is still `true`!
        let conns = crate::runtime::Connections::default();
        let peer = Peer::new("203.0.113.55:44444".parse().unwrap()).unwrap();
        let req = Request::get("http://preping.test/xhttp/new-sess-preping")
            .header(HOST, "preping.test")
            .body(None)
            .unwrap();
        let resp = server
            .handle(req, Some(&peer), false, &conns)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(header::SERVER)
                .and_then(|v| v.to_str().ok()),
            Some("AmazonS3")
        );
    }

    #[tokio::test]
    async fn b13_path_enum_with_access_log_off_and_no_false_positive_on_tls_drop() {
        let _guard = GLOBAL_TEST_GUARD.lock().await;
        struct ResetProbe;
        impl Drop for ResetProbe {
            fn drop(&mut self) {
                crate::probe_detector::ProbeDetector::global()
                    .configure(crate::probe_detector::ProbeDetectorConfig::default());
            }
        }
        let _reset = ResetProbe;

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    access_log off
    probe_detector {
        sni_pair_window 1ms
        path_enum_threshold 3
        path_enum_window 60s
        mask_duration 60s
        protected_paths /xhttp
    }
}
http://probeoff.test:8080 {
    s3_decoy {
        region eu-west-1
        server_header AmazonS3
    }
    @xhttp path /xhttp/*
    respond @xhttp "real-xhttp" 200
    @s3bad path /s3-bad
    s3_decoy @s3bad {
        region eu-west-1
    }
    respond 404
}
"#,
        )
        .unwrap();
        crate::probe_detector::ProbeDetector::global().configure(cfg.probe_detector.clone());
        let server = Arc::new(Server::new(cfg).unwrap());
        let conns = crate::runtime::Connections::default();

        // 1) Valid TLS ClientHello followed by acceptor failure / TSPU drop must NOT record malformed=true.
        let rc = rcgen::generate_simple_self_signed(vec!["probeoff.test".to_owned()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rc.signing_key.serialize_der().into());
        let provider = Arc::new(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .as_ref()
                .clone(),
        );
        let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rc.cert.der().clone()], key)
            .unwrap();
        let acceptor = HttpTlsAcceptor::new(Arc::new(tls_cfg), TlsAlpnMode::Strict);

        for _ in 0..3 {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let s = Arc::clone(&server);
            let acc = acceptor.clone();
            let tls_peer: SocketAddr = "198.51.100.11:51000".parse().unwrap();
            let srv_task = tokio::spawn(async move {
                s.serve_tls(
                    server_io,
                    tls_peer,
                    acc,
                    crate::runtime::Connections::default(),
                )
                .await;
            });
            // Send valid TLS 1.2/1.3 ClientHello bytes with SNI, then drop immediately (simulating TSPU RST/EOF mid-handshake).
            use tokio::io::AsyncWriteExt;
            let mut client_io = client_io;
            let client_hello = make_test_client_hello("probeoff.test", b"h2");
            client_io.write_all(&client_hello).await.unwrap();
            drop(client_io);
            let _ = srv_task.await;
        }
        assert!(
            !crate::probe_detector::ProbeDetector::global()
                .is_masked("198.51.100.11".parse().unwrap(), "/xhttp/live"),
            "valid ClientHello followed by handshake drop must not trigger bad_hello masking"
        );

        // 2) Legitimate 400 (S3 AuthorizationHeaderMalformed) must NOT trigger malformed-HTTP masking.
        let s3_peer = Peer::new("198.51.100.22:52000".parse().unwrap()).unwrap();
        for _ in 0..4 {
            let req = Request::get("http://probeoff.test/s3-bad?X-Amz-Algorithm=AWS4-HMAC-SHA256")
                .header(HOST, "probeoff.test")
                .body(None)
                .unwrap();
            let resp = server
                .handle(req, Some(&s3_peer), false, &conns)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        assert!(
            !crate::probe_detector::ProbeDetector::global()
                .is_masked("198.51.100.22".parse().unwrap(), "/xhttp/live"),
            "decoy responses must not self-trigger malformed masking"
        );

        // 3) Distinct 404 path enumeration MUST still trigger masking even with `access_log off`.
        let enum_peer = Peer::new("198.51.100.42:53000".parse().unwrap()).unwrap();
        for p in ["/enum-1", "/enum-2", "/enum-3"] {
            let req = Request::get(format!("http://probeoff.test{p}"))
                .header(HOST, "probeoff.test")
                .body(None)
                .unwrap();
            let resp = server
                .handle(req, Some(&enum_peer), false, &conns)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
        assert!(
            crate::probe_detector::ProbeDetector::global()
                .is_masked("198.51.100.42".parse().unwrap(), "/xhttp/secret"),
            "path_enum must trigger when access_log is off"
        );
        let masked_resp = server
            .handle(
                Request::get("http://probeoff.test/xhttp/secret")
                    .header(HOST, "probeoff.test")
                    .body(None)
                    .unwrap(),
                Some(&enum_peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(masked_resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn b9_h2_padding_bytes_on_wire_and_outcome_telemetry_without_blocking_telemetry() {
        let _guard = GLOBAL_TEST_GUARD.lock().await;
        struct ResetTelemetry;
        impl Drop for ResetTelemetry {
            fn drop(&mut self) {
                crate::blocking_telemetry::global()
                    .configure(&crate::config::BlockingTelemetryConfig::default());
            }
        }
        let _reset = ResetTelemetry;

        let rc = rcgen::generate_simple_self_signed(vec!["shape.test".to_owned()]).unwrap();
        let dir = std::env::temp_dir().join(format!("raddy-b9-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, rc.cert.pem()).unwrap();
        std::fs::write(&key_path, rc.signing_key.serialize_pem()).unwrap();

        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            if let Ok((sock, _)) = up_listener.accept().await {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Body::from_bytes(Bytes::from_static(
                        b"hello-shaped-h2-payload",
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(sock), svc)
                    .await;
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    blocking_telemetry off
    packet_shaping {{
        rule pad32 {{
            subnets 127.0.0.0/8
            fraction 1.0
            h2_padding_bytes 32
            initial_window_bytes 0
        }}
    }}
}}
https://shape.test:8443 {{
    tls {} {}
    reverse_proxy {up_addr}
}}
"#,
            cert_path.display(),
            key_path.display()
        ))
        .unwrap();
        crate::blocking_telemetry::global().configure(&cfg.blocking_telemetry);
        assert!(!crate::blocking_telemetry::is_enabled());

        let server = Arc::new(Server::new(cfg).unwrap());
        assert!(server.needs_conn_monitor());

        let provider = Arc::new(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .as_ref()
                .clone(),
        );
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(rc.signing_key.serialize_der().into());
        let mut srv_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rc.cert.der().clone()], key_der)
            .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = HttpTlsAcceptor::new(Arc::new(srv_tls_cfg), TlsAlpnMode::Strict);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            if let Ok((sock, peer)) = listener.accept().await {
                server_clone
                    .serve_socket(
                        sock,
                        peer,
                        Some(acceptor),
                        crate::runtime::Connections::default(),
                    )
                    .await;
            }
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(rc.cert.der().clone()).unwrap();
        let mut cli_tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        cli_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cli_tls_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("shape.test").unwrap();
        let mut tls_client = connector.connect(sni, tcp).await.unwrap();

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Send HTTP/2 preface + empty SETTINGS + GET / HEADERS on stream 1.
        let mut req_bytes = Vec::new();
        req_bytes.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        req_bytes.extend_from_slice(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]);
        let mut hpack = vec![0x82, 0x84, 0x87, 0x41, 0x0a];
        hpack.extend_from_slice(b"shape.test");
        req_bytes.extend_from_slice(&[
            0x00,
            0x00,
            hpack.len() as u8,
            0x01,
            0x05,
            0x00,
            0x00,
            0x00,
            0x01,
        ]);
        req_bytes.extend_from_slice(&hpack);
        tls_client.write_all(&req_bytes).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut saw_data = false;
        for _ in 0..16 {
            let mut fh = [0u8; 9];
            tls_client.read_exact(&mut fh).await.unwrap();
            let flen = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
            let ftype = fh[3];
            let fflags = fh[4];
            let mut payload = vec![0u8; flen];
            if flen > 0 {
                tls_client.read_exact(&mut payload).await.unwrap();
            }
            if ftype == 0x04 && (fflags & 0x01) == 0 {
                // ACK server SETTINGS cleanly
                tls_client
                    .write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0])
                    .await
                    .unwrap();
                tls_client.flush().await.unwrap();
            }
            if ftype == 0x00 {
                assert_eq!(
                    fflags & 0x08,
                    0,
                    "ShapedH2FrameStream must not inject uncounted wire-level DATA PADDED flag (RFC 9113 §6.9.1)"
                );
                assert_eq!(&payload[..], b"hello-shaped-h2-payload");
                saw_data = true;
                if (fflags & 0x01) != 0 {
                    break;
                }
            }
        }
        assert!(saw_data, "expected H2 DATA frame on wire");
        let _ = tls_client.shutdown().await;
        drop(tls_client);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
        up_task.abort();

        let mut prom = String::new();
        crate::shaping::global_telemetry().render_prometheus(&mut prom);
        assert!(
            prom.contains(r#"raddy_shaping_outcome_total{variant="pad32",outcome="completed"}"#),
            "raddy_shaping_outcome_total must record completed outcome even with blocking_telemetry off: {prom}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn b7_accepted_report_never_logs_client_ip_in_access_log() {
        let _guard = GLOBAL_TEST_GUARD.lock().await;
        struct ResetReports;
        impl Drop for ResetReports {
            fn drop(&mut self) {
                let _ = crate::client_reports::global()
                    .configure(&crate::client_reports::ClientReportsConfig::default());
            }
        }
        let _reset = ResetReports;

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    access_log stdout
    client_reports {
        path /_raddy/report
        hmac_secret b7-no-ip-log-secret
    }
}
http://reportlog.test:8080 {
    respond "decoy" 403
}
"#,
        )
        .unwrap();
        crate::client_reports::global()
            .configure(&cfg.client_reports)
            .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let peer = Peer::new("198.51.100.99:55000".parse().unwrap()).unwrap();

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let body_str = r#"{"entry":"edge-1","sni":"reportlog.test","transport":"xhttp","asn":12389,"outcome":"ok"}"#;
        let msg = format!("{now_ts}.{body_str}");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"b7-no-ip-log-secret");
        let tag = ring::hmac::sign(&key, msg.as_bytes());
        let sig_hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        // Valid HMAC -> 204 NO_CONTENT and should_log = false (client IP is never written to access_log).
        let (client_io, server_io) = tokio::io::duplex(8192);
        let log_flags = Arc::new(std::sync::Mutex::new(Vec::<(u16, bool)>::new()));
        let log_flags_srv = Arc::clone(&log_flags);
        let server_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let s = Arc::clone(&server_clone);
                let flags = Arc::clone(&log_flags_srv);
                let peer_val = peer.clone();
                let conns_val = crate::runtime::Connections::default();
                async move {
                    let (resp, should_log) = s
                        .handle_inner(req.map(Some), Some(&peer_val), false, &conns_val, None)
                        .await;
                    flags
                        .lock()
                        .unwrap()
                        .push((resp.status().as_u16(), should_log));
                    Ok::<_, Infallible>(resp)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), svc)
                .await;
        });

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let ok_req = Request::post("/_raddy/report")
            .header(HOST, "reportlog.test")
            .header(crate::client_reports::HEADER_REPORT_TS, &now_ts)
            .header(crate::client_reports::HEADER_REPORT_SIG, &sig_hex)
            .body(Body::from_bytes(Bytes::from_static(body_str.as_bytes())))
            .unwrap();
        let ok_resp = sender.send_request(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::NO_CONTENT);

        // Invalid HMAC -> silently falls through to decoy 403 and logs normally (should_log = true).
        let bad_req = Request::post("/_raddy/report")
            .header(HOST, "reportlog.test")
            .header(crate::client_reports::HEADER_REPORT_TS, &now_ts)
            .header(crate::client_reports::HEADER_REPORT_SIG, "0000bad")
            .body(Body::from_bytes(Bytes::from_static(body_str.as_bytes())))
            .unwrap();
        let bad_resp = sender.send_request(bad_req).await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

        drop(sender);
        let _ = conn_task.await;
        let _ = srv_task.await;

        let recorded = log_flags.lock().unwrap().clone();
        assert_eq!(recorded, vec![(204, false), (403, true)]);
    }

    fn make_test_client_hello(sni: &str, alpn: &[u8]) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI extension (0x0000)
        let host = sni.as_bytes();
        let sni_list_len = (1 + 2 + host.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);
        // ALPN extension (0x0010)
        let alpn_list_len = (1 + alpn.len()) as u16;
        let alpn_ext_len = 2 + alpn_list_len;
        exts.extend_from_slice(&[0x00, 0x10]);
        exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
        exts.extend_from_slice(&alpn_list_len.to_be_bytes());
        exts.push(alpn.len() as u8);
        exts.extend_from_slice(alpn);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[tokio::test]
    async fn multiple_xhttp_managers_render_single_aggregated_prometheus_block() {
        let _guard = GLOBAL_TEST_GUARD.lock().await;
        struct ClearExtra;
        impl Drop for ClearExtra {
            fn drop(&mut self) {
                crate::metrics::global().set_extra_prom_renderers(Vec::new());
            }
        }
        let _clear = ClearExtra;

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
}
http://site1.test:8080 {
    xhttp_resumption {
        path_prefix /x1
        session_idle_timeout 60s
    }
    respond "one" 200
}
http://site2.test:8080 {
    xhttp_resumption {
        path_prefix /x2
        session_idle_timeout 60s
    }
    respond "two" 200
}
"#,
        )
        .unwrap();
        let server = Server::new(cfg).unwrap();
        let mgr1 = server.sites[0].xhttp_sessions.as_ref().unwrap();
        let mgr2 = server.sites[1].xhttp_sessions.as_ref().unwrap();
        let (_s1, _rx1) = mgr1.create_session("sess-site-000001").unwrap();
        assert!(mgr1.push_downlink_chunk("sess-site-000001", Bytes::from_static(b"12345")));
        let (_s2, _rx2) = mgr2.create_session("sess-site-000002").unwrap();
        assert!(mgr2.push_downlink_chunk("sess-site-000002", Bytes::from_static(b"abcdef")));

        server.register_runtime_metrics();
        let prom = crate::metrics::global().render_prometheus();
        assert_eq!(
            prom.matches("# HELP raddy_xhttp_sessions_active").count(),
            1,
            "duplicate # HELP header emitted:\n{prom}"
        );
        assert_eq!(
            prom.matches("# TYPE raddy_xhttp_sessions_active").count(),
            1,
            "duplicate # TYPE header emitted:\n{prom}"
        );
        assert!(
            prom.contains("raddy_xhttp_sessions_active 2\n"),
            "expected summed sessions_active=2:\n{prom}"
        );
        assert!(
            prom.contains("raddy_xhttp_ring_bytes 11\n"),
            "expected summed ring_bytes=11:\n{prom}"
        );
    }

    #[tokio::test]
    async fn high01_keepalive_timeout_stream_disarms_on_in_flight_and_upgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) Idle between completed requests fires synthetic EOF after idle_timeout.
        let (mut client, server_side) = tokio::io::duplex(1024);
        let state = Arc::new(KeepaliveState::default());
        let mut ks = KeepaliveTimeoutStream::new(
            server_side,
            Some(Duration::from_secs(5)),
            Some(Duration::from_millis(60)),
            state.clone(),
        );
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        assert!(ks.read(&mut buf).await.unwrap() > 0);
        ks.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // With in_flight == 0 and upgraded == false, idle read returns 0 (EOF) after ~60ms.
        let n = timeout(Duration::from_millis(400), ks.read(&mut buf))
            .await
            .expect("idle timeout should fire")
            .unwrap();
        assert_eq!(n, 0, "idle keep-alive stream must close on timeout");

        // 2) Active in_flight streaming response must NEVER be killed by idle_timeout.
        let (mut client2, server_side2) = tokio::io::duplex(1024);
        let state2 = Arc::new(KeepaliveState::default());
        let mut ks2 = KeepaliveTimeoutStream::new(
            server_side2,
            Some(Duration::from_secs(5)),
            Some(Duration::from_millis(50)),
            state2.clone(),
        );
        client2
            .write_all(b"GET /sse HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(ks2.read(&mut buf).await.unwrap() > 0);
        let guard = KeepaliveInFlightGuard::new(state2.clone());
        ks2.write_all(b"HTTP/1.1 200 OK\r\n\r\ndata: ping\n\n")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(120), ks2.read(&mut buf))
                .await
                .is_err(),
            "in-flight streaming response must not receive synthetic EOF"
        );
        drop(guard);
        let n2 = timeout(Duration::from_millis(400), ks2.read(&mut buf))
            .await
            .expect("idle timeout should arm once in-flight guard drops")
            .unwrap();
        assert_eq!(n2, 0);

        // 3) Upgraded (101 Switching Protocols) stream is permanently disarmed.
        let (mut client3, server_side3) = tokio::io::duplex(1024);
        let state3 = Arc::new(KeepaliveState::default());
        let mut ks3 = KeepaliveTimeoutStream::new(
            server_side3,
            Some(Duration::from_secs(5)),
            Some(Duration::from_millis(50)),
            state3.clone(),
        );
        client3
            .write_all(b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        assert!(ks3.read(&mut buf).await.unwrap() > 0);
        let ws_guard = KeepaliveInFlightGuard::new(state3.clone());
        ws_guard.mark_upgraded();
        drop(ws_guard);
        ks3.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(120), ks3.read(&mut buf))
                .await
                .is_err(),
            "upgraded WebSocket stream must never receive synthetic EOF"
        );
        client3.write_all(b"ws-frame").await.unwrap();
        let n3 = ks3.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n3], b"ws-frame");

        // 4) keepalive_timeout_secs == Some(0) disables idle timeout (None).
        let cfg = crate::config::Config {
            keepalive_timeout_secs: Some(0),
            ..Default::default()
        };
        let srv = Server::new(cfg).unwrap();
        assert_eq!(srv.keepalive_timeout(), None);
    }

    #[tokio::test]
    async fn bench_bug1_https_tls_server_name_omits_duplicate_host_on_h2_and_keeps_host_on_h1() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["bench.test".to_owned()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();

        let make_acceptor = |alpn: Vec<Vec<u8>>| {
            let mut cfg = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
                .unwrap();
            cfg.alpn_protocols = alpn;
            tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
        };

        // Upstream 1: HTTP/2 TLS origin rejecting duplicate `host` header alongside `:authority`.
        let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let h2_acceptor = make_acceptor(vec![b"h2".to_vec()]);
        let h2_task = tokio::spawn(async move {
            let (sock, _) = h2_listener.accept().await.unwrap();
            let tls = h2_acceptor.accept(sock).await.unwrap();
            let svc = service_fn(move |req: Request<Incoming>| async move {
                let has_host_hdr = req.headers().contains_key(HOST);
                let auth = req
                    .uri()
                    .authority()
                    .map(|a| a.as_str().to_owned())
                    .unwrap_or_default();
                let status = if has_host_hdr {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                };
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Body::from_bytes(Bytes::from(format!(
                            "h2|auth={auth}|dup_host={has_host_hdr}"
                        ))))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        // Upstream 2: HTTP/1.1-only TLS origin requiring a `Host` header.
        let h1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h1_acceptor = make_acceptor(vec![b"http/1.1".to_vec()]);
        let h1_task = tokio::spawn(async move {
            let (sock, _) = h1_listener.accept().await.unwrap();
            let tls = h1_acceptor.accept(sock).await.unwrap();
            let svc = service_fn(move |req: Request<Incoming>| async move {
                let host_hdr = req
                    .headers()
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let status = if host_hdr.is_empty() {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                };
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Body::from_bytes(Bytes::from(format!("h1|host={host_hdr}"))))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
http://h2up.test {{
    reverse_proxy https://{h2_addr} {{
        tls_insecure_skip_verify
        tls_server_name bench.test
    }}
}}
http://h1up.test {{
    reverse_proxy https://{h1_addr} {{
        tls_insecure_skip_verify
        tls_server_name bench.test
    }}
}}
"#
        ))
        .unwrap();
        let server = Server::new(cfg).unwrap();
        let conns = crate::runtime::Connections::default();
        let peer = Peer::new("127.0.0.1:54321".parse().unwrap()).unwrap();

        let r_h2 = server
            .handle(
                Request::get("http://h2up.test/")
                    .header(HOST, "h2up.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_h2.status(), StatusCode::OK);
        let b_h2 = r_h2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b_h2, format!("h2|auth={h2_addr}|dup_host=false"));

        let r_h1 = server
            .handle(
                Request::get("http://h1up.test/")
                    .header(HOST, "h1up.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_h1.status(), StatusCode::OK);
        let b_h1 = r_h1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b_h1, format!("h1|host={h1_addr}"));

        h2_task.abort();
        h1_task.abort();
    }

    #[tokio::test]
    async fn high02_xhttp_enforces_waf_rate_limit_and_strips_uplink_content_length() {
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let saw_cl = Arc::new(AtomicBool::new(false));
        let saw_cl_srv = Arc::clone(&saw_cl);
        let received_up = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let received_up_srv = Arc::clone(&received_up);
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = up_listener.accept().await else {
                    break;
                };
                let saw_cl = Arc::clone(&saw_cl_srv);
                let rec = Arc::clone(&received_up_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        let saw_cl = Arc::clone(&saw_cl);
                        let rec = Arc::clone(&rec);
                        async move {
                            if *req.method() == Method::POST {
                                if req.headers().contains_key(header::CONTENT_LENGTH) {
                                    saw_cl.store(true, Ordering::Release);
                                }
                                while let Some(Ok(frame)) = req.body_mut().frame().await {
                                    if let Some(data) = frame.data_ref() {
                                        let mut g = rec.lock().unwrap();
                                        g.extend_from_slice(data);
                                        if g.len() >= 11 {
                                            break;
                                        }
                                    }
                                }
                                Ok::<_, Infallible>(Response::new(Body::Empty))
                            } else {
                                Ok::<_, Infallible>(Response::new(Body::from_bytes(
                                    Bytes::from_static(b"ok"),
                                )))
                            }
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    xhttp_resumption {{
        path_prefix /xhttp
        session_idle_timeout 60s
    }}
}}
http://xhttp-sec.test:8080 {{
    waf {{
        mode on
        preset owasp
    }}
    rate_limit {{
        zone xhttp_lim {{
            key {{client_ip}}
            events 3
            window 60s
        }}
    }}
    reverse_proxy h2c://{up_addr} {{
        header_down X-Xhttp-Down "yes"
    }}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let server_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = srv_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&server_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        let client = reqwest::Client::new();
        // 1) SQLi on /xhttp/* must be blocked by WAF (403) before reaching XHTTP handler!
        let sqli = client
            .get(format!(
                "http://{srv_addr}/xhttp/valid-session-id-01?id=1%20UNION%20SELECT%201,2,3"
            ))
            .header("host", "xhttp-sec.test")
            .send()
            .await
            .unwrap();
        assert_eq!(sqli.status(), StatusCode::FORBIDDEN);

        // 2) Two packet-up POSTs with Content-Length: 5 must NOT leak Content-Length onto
        //    the streaming upstream POST and must both arrive cleanly + carry header_down!
        let p0 = client
            .post(format!("http://{srv_addr}/xhttp/valid-session-id-02/0"))
            .header("host", "xhttp-sec.test")
            .body("hello")
            .send()
            .await
            .unwrap();
        assert_eq!(p0.status(), StatusCode::OK);
        assert_eq!(
            p0.headers()
                .get("x-xhttp-down")
                .and_then(|v| v.to_str().ok()),
            Some("yes")
        );
        let p1 = client
            .post(format!("http://{srv_addr}/xhttp/valid-session-id-02/1"))
            .header("host", "xhttp-sec.test")
            .body("world")
            .send()
            .await
            .unwrap();
        assert_eq!(p1.status(), StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !saw_cl.load(Ordering::Acquire),
            "streaming XHTTP uplink POST must strip Content-Length"
        );
        assert_eq!(&*received_up.lock().unwrap(), b"helloworld");

        // 3) 4th request exceeds rate_limit (3/60s) -> 429 Too Many Requests!
        let rl1 = client
            .post(format!("http://{srv_addr}/xhttp/valid-session-id-02/2"))
            .header("host", "xhttp-sec.test")
            .body("!")
            .send()
            .await
            .unwrap();
        assert_eq!(rl1.status(), StatusCode::OK);
        let rl_block = client
            .post(format!("http://{srv_addr}/xhttp/valid-session-id-02/3"))
            .header("host", "xhttp-sec.test")
            .body("!")
            .send()
            .await
            .unwrap();
        assert_eq!(rl_block.status(), StatusCode::TOO_MANY_REQUESTS);

        srv_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn high12_waf_process_partial_blocks_malicious_prefix_and_replays_benign_oversized_body()
    {
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = up_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| async move {
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, Infallible>(Response::new(Body::from_bytes(Bytes::from(format!(
                            "len={}",
                            bytes.len()
                        )))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        let mut cfg = crate::caddyfile::parse(&format!(
            r#"
http://partial.test:8080 {{
    waf {{
        mode on
        preset owasp
        inspect_body on
        max_body_bytes 128
    }}
    reverse_proxy http://{up_addr}
}}
"#
        ))
        .unwrap();
        // Explicitly set ProcessPartial (also the new default) so this test is self-contained.
        for route in &mut cfg.sites[0].routes {
            if let crate::routes::HttpAction::Waf(waf) = &mut route.action {
                waf.body_limit_action = crate::waf::WafBodyLimitAction::ProcessPartial;
            }
        }
        let server = Arc::new(Server::new(cfg).unwrap());
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let server_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = srv_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&server_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        let client = reqwest::Client::new();
        // 1) Oversized (512-byte) body with SQLi payload inside first 128 bytes -> BLOCKED (403)!
        let mut attack = b"q=1+UNION+SELECT+1&pad=".to_vec();
        attack.resize(512, b'a');
        let blocked = client
            .post(format!("http://{srv_addr}/submit"))
            .header("host", "partial.test")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(attack)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        // 2) Oversized (512-byte) benign body -> inspected partially and replayed losslessly!
        let benign = vec![b'b'; 512];
        let allowed = client
            .post(format!("http://{srv_addr}/submit"))
            .header("host", "partial.test")
            .header("content-type", "text/plain")
            .body(benign)
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(allowed.text().await.unwrap(), "len=512");

        srv_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn high15_disabled_s3_decoy_and_med08_custom_listen_redirect_port() {
        let cfg = crate::config::Config {
            http_addr: "127.0.0.1:80".parse().unwrap(),
            https_addr: "127.0.0.1:443".parse().unwrap(),
            redirect_http: true,
            sites: vec![
                crate::config::SiteConfig {
                    hosts: vec!["s3off.test".to_owned()],
                    tls: false,
                    routes: vec![
                        crate::routes::HttpRoute {
                            matcher: Default::default(),
                            action: crate::routes::HttpAction::S3Decoy(
                                crate::s3_decoy::S3DecoyConfig {
                                    enabled: false,
                                    ..Default::default()
                                },
                            ),
                        },
                        crate::routes::HttpRoute {
                            matcher: Default::default(),
                            action: crate::routes::HttpAction::Respond {
                                response: crate::config::RespondConfig {
                                    path: None,
                                    status: 200,
                                    implicit_status: false,
                                    body: "passed-through".to_owned(),
                                    close: false,
                                    headers: Default::default(),
                                    headers_ordered: Vec::new(),
                                },
                            },
                        },
                    ],
                    ..Default::default()
                },
                crate::config::SiteConfig {
                    hosts: vec!["customport.test".to_owned()],
                    tls: true,
                    listen: Some("127.0.0.1:8443".parse().unwrap()),
                    routes: vec![crate::routes::HttpRoute {
                        matcher: Default::default(),
                        action: crate::routes::HttpAction::Respond {
                            response: crate::config::RespondConfig {
                                path: None,
                                status: 200,
                                implicit_status: false,
                                body: "ok".to_owned(),
                                close: false,
                                headers: Default::default(),
                                headers_ordered: Vec::new(),
                            },
                        },
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let server = Server::new(cfg).unwrap();
        let conns = crate::runtime::Connections::default();
        let peer = Peer::new("127.0.0.1:50000".parse().unwrap()).unwrap();

        // Disabled Action::S3Decoy must NOT block with 403!
        let r1 = server
            .handle(
                Request::get("http://s3off.test/")
                    .header(HOST, "s3off.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(
            r1.into_body().collect().await.unwrap().to_bytes(),
            "passed-through"
        );

        // HTTP->HTTPS redirect for site with custom listen :8443 must target :8443!
        let r2 = server
            .handle(
                Request::get("http://customport.test/hello?a=1")
                    .header(HOST, "customport.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            r2.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("https://customport.test:8443/hello?a=1")
        );
    }

    #[tokio::test]
    async fn xhttp_stream_up_survives_immediate_200_headers_and_header_only_session_path() {
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let seen_paths = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
        let seen_paths_srv = Arc::clone(&seen_paths);
        let uploaded = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let uploaded_srv = Arc::clone(&uploaded);

        // Mock Xray-like h2c upstream that flushes `200 OK` headers IMMEDIATELY on `stream-up`
        // POST while continuing to read request DATA frames in a background task.
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = up_listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_paths_srv);
                let up_bytes = Arc::clone(&uploaded_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen = Arc::clone(&seen);
                        let up_bytes = Arc::clone(&up_bytes);
                        async move {
                            seen.lock()
                                .unwrap()
                                .push((req.method().to_string(), req.uri().path().to_owned()));
                            if *req.method() == Method::POST {
                                let is_packet_up = req
                                    .uri()
                                    .path()
                                    .rsplit_once('/')
                                    .and_then(|(_, last)| last.parse::<u64>().ok())
                                    .is_some();
                                if is_packet_up {
                                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                    up_bytes.lock().unwrap().extend_from_slice(&bytes);
                                    return Ok::<_, Infallible>(Response::new(Body::Empty));
                                }
                                // Stream-up: return 200 OK immediately while draining request body
                                // asynchronously, matching real Xray/Ferrum stream-up behavior!
                                let mut req_body = req.into_body();
                                let (resp_tx, resp_rx) =
                                    tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
                                tokio::spawn(async move {
                                    while let Some(Ok(frame)) = req_body.frame().await {
                                        if let Some(data) = frame.data_ref() {
                                            up_bytes.lock().unwrap().extend_from_slice(data);
                                        }
                                    }
                                    drop(resp_tx);
                                });
                                let resp_stream =
                                    futures_util::stream::unfold(resp_rx, |mut rx| async move {
                                        rx.recv().await.map(|f| (f, rx))
                                    });
                                Ok::<_, Infallible>(Response::new(Body::Boxed(
                                    http_body_util::BodyExt::boxed(StreamBody::new(resp_stream)),
                                )))
                            } else {
                                Ok::<_, Infallible>(Response::new(Body::from_bytes(
                                    Bytes::from_static(b"downlink-hello"),
                                )))
                            }
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    xhttp_resumption {{
        path_prefix /rxh
        session_idle_timeout 60s
    }}
}}
http://xhttp-xray.test:8080 {{
    reverse_proxy h2c://{up_addr}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let s_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = srv_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&s_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        let client = reqwest::Client::new();
        let sid_stream = "550e8400-e29b-41d4-a716-446655440001";

        // 1) Header-only X-Raddy-Session GET /rxh -> rewrites upstream path to /rxh/{sid}
        //    and does NOT prematurely spawn a sequence-less POST!
        let g1 = client
            .get(format!("http://{srv_addr}/rxh"))
            .header("host", "xhttp-xray.test")
            .header(crate::xhttp_session::HEADER_SESSION, sid_stream)
            .send()
            .await
            .unwrap();
        assert_eq!(g1.status(), StatusCode::OK);
        assert_eq!(g1.bytes().await.unwrap().as_ref(), b"downlink-hello");
        assert_eq!(
            *seen_paths.lock().unwrap(),
            vec![("GET".to_owned(), format!("/rxh/{sid_stream}"))]
        );

        // 2) Multi-chunk stream-up POST + resumed stream-up POST continue streaming into Xray
        //    even after Xray immediately returned 200 OK headers!
        let p1 = client
            .post(format!("http://{srv_addr}/rxh"))
            .header("host", "xhttp-xray.test")
            .header(crate::xhttp_session::HEADER_SESSION, sid_stream)
            .body("chunk-one-")
            .send()
            .await
            .unwrap();
        assert_eq!(p1.status(), StatusCode::OK);

        let p2 = client
            .post(format!("http://{srv_addr}/rxh"))
            .header("host", "xhttp-xray.test")
            .header(crate::xhttp_session::HEADER_SESSION, sid_stream)
            .header(crate::xhttp_session::HEADER_OFFSET, "4")
            .body("k-one-chunk-two")
            .send()
            .await
            .unwrap();
        assert_eq!(p2.status(), StatusCode::OK);

        let deadline = Instant::now() + Duration::from_secs(2);
        while uploaded.lock().unwrap().len() < b"chunk-one-chunk-two".len()
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(&*uploaded.lock().unwrap(), b"chunk-one-chunk-two");

        // 3) Packet-up session (`GET` first, then `POST .../0` and `POST .../1`) never sends a
        //    sequence-less POST and forwards `/rxh/{sid}/0` and `/rxh/{sid}/1` cleanly.
        seen_paths.lock().unwrap().clear();
        uploaded.lock().unwrap().clear();
        let sid_pkt = "550e8400-e29b-41d4-a716-446655440002";
        let gp = client
            .get(format!("http://{srv_addr}/rxh/{sid_pkt}"))
            .header("host", "xhttp-xray.test")
            .send()
            .await
            .unwrap();
        assert_eq!(gp.status(), StatusCode::OK);
        let _ = gp.bytes().await.unwrap();
        let pk0 = client
            .post(format!("http://{srv_addr}/rxh/{sid_pkt}/0"))
            .header("host", "xhttp-xray.test")
            .body("pktA-")
            .send()
            .await
            .unwrap();
        assert_eq!(pk0.status(), StatusCode::OK);
        let pk1 = client
            .post(format!("http://{srv_addr}/rxh/{sid_pkt}/1"))
            .header("host", "xhttp-xray.test")
            .body("pktB")
            .send()
            .await
            .unwrap();
        assert_eq!(pk1.status(), StatusCode::OK);
        assert_eq!(&*uploaded.lock().unwrap(), b"pktA-pktB");
        assert_eq!(
            *seen_paths.lock().unwrap(),
            vec![
                ("GET".to_owned(), format!("/rxh/{sid_pkt}")),
                ("POST".to_owned(), format!("/rxh/{sid_pkt}/0")),
                ("POST".to_owned(), format!("/rxh/{sid_pkt}/1")),
            ]
        );

        srv_task.abort();
        up_task.abort();
    }

    #[tokio::test]
    async fn h2c_streaming_post_failover_and_client_body_disconnect_no_upstream_penalty() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let seen_proxy_conn = Arc::new(AtomicBool::new(false));
        let seen_pc_srv = Arc::clone(&seen_proxy_conn);
        let live_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = live_listener.accept().await else {
                    break;
                };
                let seen_pc = Arc::clone(&seen_pc_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen_pc = Arc::clone(&seen_pc);
                        async move {
                            if req.headers().contains_key("proxy-connection") {
                                seen_pc.store(true, Ordering::Release);
                            }
                            let bytes = req.into_body().collect().await.unwrap().to_bytes();
                            Ok::<_, Infallible>(Response::new(Body::from_bytes(bytes)))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
                });
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
}}
http://h2cfailover.test:8080 {{
    reverse_proxy h2c://{dead_addr} h2c://{live_addr} {{
        lb_policy first
        fail_duration 10s
        connect_timeout 1s
    }}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let s_clone = Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = srv_listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&s_clone);
                tokio::spawn(async move {
                    let _ = serve_connection_with_drain(
                        sock,
                        s,
                        peer,
                        false,
                        crate::runtime::Connections::default(),
                    )
                    .await;
                });
            }
        });

        // 1) Streaming chunked POST hits dead h2c upstream #0 first (lb_retries = 0 default),
        //    recovers the unsent body, fails over to live h2c upstream #1, and strips Proxy-Connection!
        let mut raw = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        raw.write_all(
            b"POST /stream HTTP/1.1\r\nHost: h2cfailover.test\r\nProxy-Connection: keep-alive\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        raw.write_all(b"6\r\n-world\r\n0\r\n\r\n").await.unwrap();
        let mut resp_buf = Vec::new();
        raw.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_str}");
        assert!(resp_str.ends_with("hello-world"), "{resp_str}");
        assert!(!seen_proxy_conn.load(Ordering::Acquire));

        // 2) Truncated client upload body must NOT increment upstream_errors_total or mark live_addr unhealthy!
        let errs_before = crate::metrics::global()
            .total_upstream_errors
            .load(Ordering::Relaxed);
        let mut bad_client = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        bad_client
            .write_all(
                b"POST /trunc HTTP/1.1\r\nHost: h2cfailover.test\r\nContent-Length: 4096\r\n\r\npartial",
            )
            .await
            .unwrap();
        drop(bad_client);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            crate::metrics::global()
                .total_upstream_errors
                .load(Ordering::Relaxed),
            errs_before
        );
        let proxy = server.sites[0].proxy.as_ref().unwrap();
        assert!(!proxy.upstreams[1].is_in_cooldown(monotonic_ms()));

        srv_task.abort();
        live_task.abort();
    }

    #[tokio::test]
    async fn h2_zero_stream_idle_timeout_fast_drain_and_h1_max_headers_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    client_header_timeout 1s
    keepalive_timeout 1s
}
http://limits.test:8080 {
    respond "ok" 200
}
"#,
        )
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let peer: SocketAddr = "127.0.0.1:50500".parse().unwrap();

        // 1) H2 0-stream connection closes within ~1s client_header_timeout
        let (mut c_idle, s_idle) = tokio::io::duplex(16 * 1024);
        let h_idle = tokio::spawn(serve_http2_with_drain(
            s_idle,
            Arc::clone(&server),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        c_idle
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        let t0 = Instant::now();
        let _ = tokio::time::timeout(Duration::from_secs(3), h_idle)
            .await
            .expect("0-stream H2 connection must time out instead of hanging forever");
        assert!(t0.elapsed() < Duration::from_millis(2500));

        // 2) H2 0-stream unresponsive client drains in ~250ms when drain token cancels
        let (mut c_drain, s_drain) = tokio::io::duplex(16 * 1024);
        let conns = crate::runtime::Connections::default();
        let drain_tok = conns.drain.clone();
        let h_drain = tokio::spawn(serve_http2_with_drain(
            s_drain,
            Arc::clone(&server),
            peer,
            false,
            conns,
        ));
        c_drain
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let td = Instant::now();
        drain_tok.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), h_drain)
            .await
            .expect("0-stream H2 drain must complete rapidly without waiting 30s");
        assert!(td.elapsed() < Duration::from_secs(1));

        // 3) Inbound HTTP/1.1 rejects > 256 headers without unbounded allocation
        let (mut c_h1, s_h1) = tokio::io::duplex(64 * 1024);
        let h_h1 = tokio::spawn(serve_http1_with_drain(
            s_h1,
            Arc::clone(&server),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        let mut req = String::from("GET / HTTP/1.1\r\nHost: limits.test\r\n");
        for i in 0..300 {
            req.push_str(&format!("X-H-{i}: v\r\n"));
        }
        req.push_str("\r\n");
        c_h1.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c_h1.read_to_end(&mut out).await.unwrap();
        let out_s = String::from_utf8_lossy(&out);
        assert!(
            out_s.starts_with("HTTP/1.1 431 ") || out_s.starts_with("HTTP/1.1 400 "),
            "unexpected status for 300 headers: {out_s}"
        );
        let _ = h_h1.await;
    }

    #[tokio::test]
    async fn http1_keepalive_outlives_client_header_timeout_and_partial_second_request_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    profile nginx-1.28-openssl-3
    client_header_timeout 1s
    keepalive_timeout 4s
}
http://ka.test:8080 {
    respond "alive" 200
}
"#,
        )
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        assert!(
            !server.has_static_http,
            "nginx profile must not bypass nginx HTTP/1.1 layer via has_static_http"
        );
        let peer: SocketAddr = "127.0.0.1:51500".parse().unwrap();

        let (mut client, srv_io) = tokio::io::duplex(16 * 1024);
        let srv_task = tokio::spawn(serve_http1_with_drain(
            srv_io,
            Arc::clone(&server),
            peer,
            false,
            crate::runtime::Connections::default(),
        ));

        // Request 1 succeeds immediately.
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: ka.test\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        let n1 = client.read(&mut buf).await.unwrap();
        let r1 = String::from_utf8_lossy(&buf[..n1]);
        assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "{r1}");

        // Remain idle for 1.4s (> 1s client_header_timeout, < 4s keepalive_timeout):
        // connection MUST stay alive and serve Request 2!
        tokio::time::sleep(Duration::from_millis(1400)).await;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: ka.test\r\n\r\n")
            .await
            .unwrap();
        let n2 = client.read(&mut buf).await.unwrap();
        let r2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(
            r2.starts_with("HTTP/1.1 200 OK\r\n"),
            "idle keepalive connection must not be killed by client_header_timeout: {r2}"
        );

        // Now send partial Request 3 (`"GET /partial HTTP/1.1\r\n"`) and stall -> must close
        // silently (0 bytes) within ~1s client_header_timeout!
        client
            .write_all(b"GET /partial HTTP/1.1\r\n")
            .await
            .unwrap();
        let n3 = tokio::time::timeout(Duration::from_millis(2200), client.read(&mut buf))
            .await
            .expect("partial Request 3 must time out at client_header_timeout")
            .unwrap();
        assert_eq!(n3, 0, "nginx partial header timeout must close silently");
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unix_site_labels_h2_header_reorder_and_empty_post_content_length_zero() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) RC1-06: canonical_site_labels disambiguates Unix catch-all & colliding hostnames.
        let mut label_cfg = Config::default();
        label_cfg.sites.push(SiteConfig {
            hosts: vec!["*".to_owned()],
            unix_listen: Some(PathBuf::from("/run/catchall.sock")),
            ..SiteConfig::default()
        });
        label_cfg.sites.push(SiteConfig {
            hosts: vec!["app.example.com".to_owned()],
            ..SiteConfig::default()
        });
        label_cfg.sites.push(SiteConfig {
            hosts: vec!["app.example.com".to_owned()],
            unix_listen: Some(PathBuf::from("/run/app.sock")),
            ..SiteConfig::default()
        });
        let labels = canonical_site_labels(&label_cfg);
        assert_eq!(labels[0], "unix:/run/catchall.sock");
        assert_eq!(labels[1], "app.example.com");
        assert_eq!(labels[2], "app.example.com@unix:/run/app.sock");

        // 2) M-15: `reorder_nginx_h2_response_headers` never ghost-injects missing site headers
        // on 404/405 or duplicates `etag` / `location`.
        let mut resp404 = text_response(StatusCode::NOT_FOUND, "not found\n");
        resp404.extensions_mut().insert(OrderedCustomHeaders(vec![
            ("X-Static-Site".to_owned(), "should-not-appear".to_owned()),
            ("ETag".to_owned(), "\"abc\"".to_owned()),
        ]));
        resp404
            .headers_mut()
            .insert(header::ETAG, HeaderValue::from_static("\"abc\""));
        Server::reorder_nginx_h2_response_headers(&mut resp404);
        assert!(
            !resp404.headers().contains_key("x-static-site"),
            "missing custom header must not be ghost-injected onto 404 response"
        );
        assert_eq!(
            resp404.headers().get_all(header::ETAG).iter().count(),
            1,
            "ETag must not be duplicated"
        );

        // 3) H-06: HTTP/2 empty-body POST proxied to HTTP/1.1 upstream sends `Content-Length: 0`.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 1024];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            let req_text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            let has_cl0 = req_text.contains("content-length: 0\r\n");
            let body = if has_cl0 { "cl0-ok" } else { "missing-cl0" };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
        });

        let proxy_cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
}}
http://cl0.test {{
    reverse_proxy {up_addr}
}}
"#
        ))
        .unwrap();
        let proxy_srv = Arc::new(Server::new(proxy_cfg).unwrap());
        let h2_post = Request::builder()
            .method(Method::POST)
            .version(http::Version::HTTP_2)
            .uri("http://cl0.test/submit")
            .body(None)
            .unwrap();
        let resp = proxy_srv
            .handle(
                h2_post,
                None,
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"cl0-ok");
        up_task.await.unwrap();
    }

    #[tokio::test]
    async fn mesh_verified_ip_stripping_waf_phase2_pass_cooldown_pass2_and_decoy_marker() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) RC1-06: Unix HTTP endpoint view shares `http_challenges` Arc with `Server`.
        #[cfg(unix)]
        {
            let mut ucfg = Config::default();
            ucfg.sites.push(SiteConfig {
                hosts: vec!["*".to_owned()],
                unix_listen: Some(PathBuf::from("/tmp/rc106-chal-share.sock")),
                tls: false,
                ..SiteConfig::default()
            });
            let usrv = Arc::new(Server::new(ucfg).unwrap());
            let eps = usrv.build_unix_endpoints(None).unwrap();
            assert_eq!(eps.len(), 1);
            assert!(Arc::ptr_eq(
                eps[0].1.http_challenges(),
                usrv.http_challenges()
            ));
        }

        // 2) H-04 & M-05: `Server::handle` verifies `X-Raddy-Mesh-Client-*` once up front,
        // strips both mesh headers before proxying upstream, and `Server::proxy` fails over
        // on Pass 2 to a passive-cooldown secondary upstream when primary connection fails!
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = live_listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 1024];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            let lower = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            let leaked_mesh = lower.contains("x-raddy-mesh-client-");
            let xff_ok = lower.contains("x-real-client: 203.0.113.99\r\n");
            let body = format!("leaked={leaked_mesh};xff_ok={xff_ok}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
        });

        let secret = "mesh-shared-secret-h04-test-key";
        let mut cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
}}
http://mesh-m05.test {{
    reverse_proxy {dead_addr} {live_addr} {{
        lb_policy first
        fail_duration 30s
        header_up X-Real-Client {{client_ip}}
    }}
}}
"#
        ))
        .unwrap();
        cfg.mesh = crate::mesh::MeshConfig {
            enabled: true,
            node_id: "exit-1".to_owned(),
            shared_secret: secret.to_owned(),
            ..crate::mesh::MeshConfig::default()
        };
        let srv = Arc::new(Server::new(cfg).unwrap());
        // Put secondary (`live_addr`) into passive cooldown so Pass 1 skips it and tries `dead_addr`,
        // then Pass 2 (`skip_cooldown = false`) must fail over to `live_addr` via `pre_send_failovers_left`!
        srv.sites[0].proxy.as_ref().unwrap().upstreams[1]
            .mark_passive_unhealthy(Duration::from_secs(30));

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let real_ip: IpAddr = "203.0.113.99".parse().unwrap();
        let (ip_hdr, sig_hdr) = crate::mesh::sign_forwarded_client_ip(real_ip, secret, now_unix);
        let transit_peer = Peer::new("10.100.0.2:41234".parse().unwrap()).unwrap();
        let mesh_req = Request::builder()
            .method(Method::GET)
            .uri("http://mesh-m05.test/api")
            .header(HOST, "mesh-m05.test")
            .header(crate::mesh::MESH_CLIENT_IP_HEADER, ip_hdr)
            .header(crate::mesh::MESH_CLIENT_SIG_HEADER, sig_hdr)
            .body(None)
            .unwrap();
        let mesh_resp = srv
            .handle(
                mesh_req,
                Some(&transit_peer),
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(mesh_resp.status(), StatusCode::OK);
        let mesh_body = mesh_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&mesh_body).unwrap(),
            "leaked=false;xff_ok=true"
        );
        up_task.await.unwrap();

        // 3) H-09: `core_down_decoy_response` tags synthetic decoy responses with `SyntheticDecoyResponse`.
        let dummy_req = Request::builder()
            .method(Method::GET)
            .uri("/secret")
            .body(None)
            .unwrap();
        let decoy_resp = core_down_decoy_response(
            &srv.sites[0],
            &crate::config::CoreHealthConfig::default(),
            &dummy_req,
        );
        assert!(
            decoy_resp
                .extensions()
                .get::<SyntheticDecoyResponse>()
                .is_some(),
            "core_down_decoy_response must carry SyntheticDecoyResponse marker"
        );

        // 4) M-36: Phase 2 `allow` (`WafAction::Pass`) rule overrides a Phase 1 block in `Server::run_routes`.
        let waf_cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
}
http://waf-p2.test:8080 {
    waf {
        preset owasp
        inspect_body on
        rule 9201 {
            target body
            regex "signed_webhook_allow=1"
            action pass
        }
    }
    respond "webhook-accepted" 200
}
"#,
        )
        .unwrap();
        let waf_srv = Arc::new(Server::new(waf_cfg).unwrap());
        let (mut w_client, w_srv_io) = tokio::io::duplex(16 * 1024);
        let w_task = tokio::spawn(serve_http1_with_drain(
            w_srv_io,
            waf_srv,
            "198.51.100.12:52000".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        w_client
            .write_all(
                b"POST /hook?q=1+UNION+SELECT+1 HTTP/1.1\r\nHost: waf-p2.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\nConnection: close\r\n\r\nsigned_webhook_allow=1",
            )
            .await
            .unwrap();
        let mut w_out = Vec::new();
        w_client.read_to_end(&mut w_out).await.unwrap();
        let w_str = String::from_utf8_lossy(&w_out);
        assert!(
            w_str.starts_with("HTTP/1.1 200 OK\r\n") && w_str.ends_with("webhook-accepted"),
            "Phase 2 allow rule must override Phase 1 SQLi block: {w_str}"
        );
        w_task.await.unwrap().unwrap();
    }

    #[test]
    fn h10_corrupt_tls_message_error_includes_peer_misbehaved_except_middlebox_ccs() {
        let dup_ext = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::DuplicateClientHelloExtensions),
        );
        assert!(
            is_corrupt_tls_message_error(&dup_ext),
            "PeerMisbehaved(DuplicateClientHelloExtensions) must be classified as malformed"
        );

        let bad_sni = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::DuplicateServerNameTypes),
        );
        assert!(
            is_corrupt_tls_message_error(&bad_sni),
            "PeerMisbehaved(DuplicateServerNameTypes) must be classified as malformed"
        );

        let middlebox_ccs = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::IllegalMiddleboxChangeCipherSpec),
        );
        assert!(
            !is_corrupt_tls_message_error(&middlebox_ccs),
            "middlebox CCS probe must remain excluded"
        );
    }

    #[tokio::test]
    async fn new01_https_websocket_upgrade_defers_shaping_outcome_until_ws_tunnel_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["ws-shaped.test".to_owned()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();

        let mut tls_srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap();
        tls_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = HttpTlsAcceptor::new(Arc::new(tls_srv_cfg), TlsAlpnMode::Strict);

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut tls_cli_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cli_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cli_cfg));

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let close_upstream_notify = Arc::new(tokio::sync::Notify::new());
        let close_upstream_for_task = Arc::clone(&close_upstream_notify);
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8_lossy(&buf);
            let key = text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap();
            let accept = websocket_accept(&key);
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            s.write_all(reply.as_bytes()).await.unwrap();

            let mut ping = [0u8; 8];
            s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"hello-ws");
            s.write_all(b"world-ws").await.unwrap();

            close_upstream_for_task.notified().await;
            let mut drain_buf = [0u8; 32];
            let _ = s.read(&mut drain_buf).await;
            let _ = s.shutdown().await;
        });

        let variant = format!("ws_new01_{}", std::process::id());
        crate::shaping::set_enabled(true);
        let mut cfg = Config {
            packet_shaping: crate::shaping::PacketShapingConfig {
                enabled: true,
                rules: vec![crate::shaping::ShapingRule {
                    variant: variant.clone(),
                    sni: vec!["ws-shaped.test".to_owned()],
                    initial_window_bytes: 32_768,
                    chunk_bytes: 4_096,
                    ..Default::default()
                }],
            },
            ..Config::default()
        };
        cfg.sites.push(SiteConfig {
            hosts: vec!["ws-shaped.test".to_owned()],
            tls: true,
            upstreams: vec![format!("http://{backend_addr}")],
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(cfg).unwrap());

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let conns = crate::runtime::Connections::default();
        let conns_for_srv = conns.clone();
        let srv_for_accept = Arc::clone(&server);
        let srv_conn_task = tokio::spawn(async move {
            let (sock, peer) = front.accept().await.unwrap();
            srv_for_accept
                .serve_socket(sock, peer, Some(acceptor), conns_for_srv)
                .await;
        });

        let tcp_cli = TcpStream::connect(front_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("ws-shaped.test").unwrap();
        let mut tls_cli = connector.connect(sni, tcp_cli).await.unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        tls_cli
            .write_all(
                format!(
                    "GET /ws HTTP/1.1\r\nHost: ws-shaped.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls_cli.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            resp.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101 "));

        tls_cli.write_all(b"hello-ws").await.unwrap();
        let mut pong = [0u8; 8];
        tls_cli.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"world-ws");

        // Wait for `serve_socket` / `serve_tls_prefixed` to return while WS tunnel stays open.
        tokio::time::timeout(Duration::from_secs(2), srv_conn_task)
            .await
            .expect("serve_tls_prefixed must return after 101 upgrade handoff")
            .unwrap();

        let mut prom_open = String::new();
        crate::shaping::global_telemetry().render_prometheus(&mut prom_open);
        assert!(
            prom_open.contains(&format!(
                "raddy_shaping_connections_total{{variant=\"{variant}\"}} 1"
            )),
            "expected connection recorded:\n{prom_open}"
        );
        assert!(
            !prom_open.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"completed\"}}"
            )),
            "completed outcome MUST remain 0 while upgraded WebSocket tunnel is still open:\n{prom_open}"
        );

        // Now close the upgraded WebSocket tunnel and verify `completed` becomes 1.
        let _ = tls_cli.shutdown().await;
        drop(tls_cli);
        close_upstream_notify.notify_one();
        backend_task.await.unwrap();
        conns.tasks.close();
        tokio::time::timeout(Duration::from_secs(2), conns.tasks.wait())
            .await
            .expect("WS relay task must exit after stream close");

        let mut prom_closed = String::new();
        crate::shaping::global_telemetry().render_prometheus(&mut prom_closed);
        assert!(
            prom_closed.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"completed\"}} 1"
            )),
            "completed outcome must become 1 once upgraded WebSocket closes:\n{prom_closed}"
        );
    }

    #[tokio::test]
    async fn new04_sniff_protocol_prefix_respects_none_and_remaining_header_timeout_budget() {
        use tokio::io::AsyncWriteExt;

        // 1) `sniff_timeout = None` (`client_header_timeout off`) does not impose an artificial timeout.
        let (mut c1, mut s1) = tokio::io::duplex(256);
        let drain = tokio_util::sync::CancellationToken::new();
        let sniff_task = tokio::spawn({
            let drain = drain.clone();
            async move {
                sniff_protocol_prefix(&mut s1, &drain, None, false)
                    .await
                    .unwrap()
            }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        c1.write_all(b"GET ").await.unwrap();
        let (prefix, is_h2) = sniff_task.await.unwrap().expect("prefix");
        assert_eq!(&prefix[..], b"GET ");
        assert!(!is_h2);

        // 2) Remaining budget: if 1 byte arrives at t = 240ms of a 360ms header timeout,
        //    the incomplete first request must time out ~120ms later (NOT 240ms + 360ms = 600ms).
        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    keepalive_timeout 4s
}
http://budget.test:8080 {
    respond "ok" 200
}
"#,
        )
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let peer: SocketAddr = "127.0.0.1:52100".parse().unwrap();
        let (mut c2, s2) = tokio::io::duplex(4096);
        let t0 = Instant::now();
        let srv_task = tokio::spawn(serve_connection_with_drain_timeout(
            s2,
            server,
            peer,
            false,
            crate::runtime::Connections::default(),
            Some(Duration::from_millis(360)),
        ));
        tokio::time::sleep(Duration::from_millis(240)).await;
        c2.write_all(b"G").await.unwrap();
        let res = tokio::time::timeout(Duration::from_millis(300), srv_task)
            .await
            .expect("first request must time out using remaining header budget (< 540ms total)")
            .unwrap();
        assert!(res.is_err(), "expected header timeout error");
        assert!(
            t0.elapsed() < Duration::from_millis(530),
            "expected total elapsed ~360ms, got {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn h05_keepalive_pipelined_partial_header_post_early_404_drain_and_h2_trickle() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = crate::caddyfile::parse(
            r#"
{
    auto_https off
    profile nginx-1.28-openssl-3
    client_header_timeout 1s
    keepalive_timeout 4s
}
http://h05.test:8080 {
    handle /ok {
        respond "ok" 200
    }
    handle {
        respond "missing" 404
    }
}
"#,
        )
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        let peer: SocketAddr = "127.0.0.1:52200".parse().unwrap();

        // (a) Pipelined complete Request #1 + partial Request #2 in a SINGLE write must time out
        //     Request #2 at `client_header_timeout` (1s), NOT `keepalive_timeout` (4s)!
        {
            let (mut client, srv_io) = tokio::io::duplex(16 * 1024);
            let srv_task = tokio::spawn(serve_http1_with_drain(
                srv_io,
                Arc::clone(&server),
                peer,
                false,
                crate::runtime::Connections::default(),
            ));
            client
                .write_all(b"GET /ok HTTP/1.1\r\nHost: h05.test\r\n\r\nGET /partial HTTP/1.1\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            let n1 = client.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n1]).starts_with("HTTP/1.1 200 OK\r\n"),
                "first pipelined request must succeed"
            );
            let t_after_r1 = Instant::now();
            let n2 = tokio::time::timeout(Duration::from_millis(2200), client.read(&mut buf))
                .await
                .expect("pipelined partial Request #2 must time out at 1s client_header_timeout, not 4s keepalive_timeout")
                .unwrap();
            assert_eq!(n2, 0);
            assert!(t_after_r1.elapsed() < Duration::from_millis(2200));
            srv_task.await.unwrap().unwrap();
        }

        // (b) Early 404 on short-body POST (both Content-Length and Transfer-Encoding: chunked)
        //     where Hyper's post-response `poll_drain_or_close_read` drains the unread body bytes
        //     from the socket at `in_flight == 0` must transition back to `Idle` (`keepalive_timeout` = 4s),
        //     NOT falsely arm `ReadingHeader` and die at 1s `client_header_timeout`!
        {
            let (mut client, srv_io) = tokio::io::duplex(32 * 1024);
            let srv_task = tokio::spawn(serve_http1_with_drain(
                srv_io,
                Arc::clone(&server),
                peer,
                false,
                crate::runtime::Connections::default(),
            ));
            // Pad headers to 8192 bytes (Hyper's initial 8 KiB ReadBuf size) so Read #1 reads ONLY
            // the headers, leaving the body unread in the socket until `poll_drain_or_close_read`
            // runs Read #2 at `in_flight == 0`!
            let build_8k_post = |head_prefix: &str, head_suffix: &str, body: &[u8]| -> Vec<u8> {
                let fixed = head_prefix.len() + "X-Pad: \r\n".len() + head_suffix.len();
                let pad_len = 8192usize.saturating_sub(fixed);
                let mut out = Vec::with_capacity(8192 + body.len());
                out.extend_from_slice(head_prefix.as_bytes());
                out.extend_from_slice(b"X-Pad: ");
                out.resize(out.len() + pad_len, b'p');
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(head_suffix.as_bytes());
                assert_eq!(out.len(), 8192);
                out.extend_from_slice(body);
                out
            };

            // 1. Fixed Content-Length POST returning early 404 before body is drained at in_flight == 0
            let post1 = build_8k_post(
                "POST /nope HTTP/1.1\r\nHost: h05.test\r\n",
                "Content-Length: 10\r\n\r\n",
                b"0123456789",
            );
            client.write_all(&post1).await.unwrap();
            let mut buf = [0u8; 1024];
            let n404 = client.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n404]).starts_with("HTTP/1.1 404 "),
                "expected early 404"
            );

            // Stay idle for 1.4s (> 1s client_header_timeout, < 4s keepalive_timeout):
            tokio::time::sleep(Duration::from_millis(1400)).await;
            client
                .write_all(b"GET /ok HTTP/1.1\r\nHost: h05.test\r\n\r\n")
                .await
                .unwrap();
            let nok = client.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..nok]).starts_with("HTTP/1.1 200 OK\r\n"),
                "connection must remain alive for keepalive_timeout after draining Content-Length body"
            );

            // 2. Chunked POST returning early 404 before chunked body is drained at in_flight == 0
            let post2 = build_8k_post(
                "POST /nope2 HTTP/1.1\r\nHost: h05.test\r\n",
                "Transfer-Encoding: chunked\r\n\r\n",
                b"5\r\nhello\r\n0\r\n\r\n",
            );
            client.write_all(&post2).await.unwrap();
            let n404_b = client.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n404_b]).starts_with("HTTP/1.1 404 "));

            tokio::time::sleep(Duration::from_millis(1400)).await;
            client
                .write_all(b"GET /ok HTTP/1.1\r\nHost: h05.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let nok_b = client.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..nok_b]).starts_with("HTTP/1.1 200 OK\r\n"),
                "connection must remain alive for keepalive_timeout after draining chunked body"
            );
            drop(client);
            srv_task.await.unwrap().unwrap();
        }

        // (c) `h2_mode` byte/PING trickle with `served_any == false` (0 request streams) must
        //     still time out at `first_stream_timeout` (1s) instead of extending forever!
        {
            let (mut c_h2, s_h2) = tokio::io::duplex(16 * 1024);
            let h2_task = tokio::spawn(serve_http2_with_drain(
                s_h2,
                Arc::clone(&server),
                peer,
                true,
                crate::runtime::Connections::default(),
            ));
            c_h2.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                .await
                .unwrap();
            let t0 = Instant::now();
            let trickle = tokio::spawn(async move {
                // Trickle H2 PING frames every 200ms without opening any stream.
                let ping_frame = b"\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678";
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if c_h2.write_all(ping_frame).await.is_err() {
                        break;
                    }
                }
            });
            let _ = tokio::time::timeout(Duration::from_millis(2300), h2_task)
                .await
                .expect("streamless H2 PING trickle must time out at 1s client_header_timeout");
            assert!(t0.elapsed() < Duration::from_millis(2300));
            trickle.abort();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rc1_06_unix_https_endpoint_starts_handshake_log_summary_task() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["unix-tls.test".to_owned()]).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "raddy-rc1-06-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let sock_path = dir.join("https.sock");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let mut cfg = Config {
            data_dir: dir.clone(),
            ..Config::default()
        };
        cfg.sites.push(SiteConfig {
            hosts: vec!["unix-tls.test".to_owned()],
            unix_listen: Some(sock_path),
            tls: true,
            certificate_file: Some(cert_path),
            private_key_file: Some(key_path),
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(cfg).unwrap());
        let stop = tokio_util::sync::CancellationToken::new();
        let (_, store_opt) = server.prepare_tls_endpoints(None, &stop).await.unwrap();
        let endpoints = server
            .build_unix_endpoints_with_store(store_opt.as_ref(), &stop)
            .unwrap();
        assert_eq!(endpoints.len(), 1);
        let (_, view, acceptor) = &endpoints[0];
        assert!(acceptor.is_some());
        assert!(
            view.handshake_log_strong_count() >= 2,
            "Unix HTTPS endpoint must have an active handshake_log summary task"
        );

        stop.cancel();
        let deadline = Instant::now() + Duration::from_secs(1);
        while view.handshake_log_strong_count() > 1 && Instant::now() < deadline {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            view.handshake_log_strong_count(),
            1,
            "handshake_log summary task must exit when cancellation token is cancelled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn m05_proxy_pass2_skips_pass1_failed_upstreams_and_caps_pre_send_retry_budget() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) M-05(a): U0 dead, U1 live-in-cooldown, U2 dead, lb_retries = 0 -> Pass 1 tries
        //    U0 & U2, Pass 2 skips U0 and hits U1 -> 200 OK!
        let dead_l0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_u0 = dead_l0.local_addr().unwrap();
        drop(dead_l0);

        let live_l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_u1 = live_l1.local_addr().unwrap();
        let u1_task = tokio::spawn(async move {
            let (mut s, _) = live_l1.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await.unwrap();
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfrom-u1",
            )
            .await
            .unwrap();
        });

        let dead_l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_u2 = dead_l2.local_addr().unwrap();
        drop(dead_l2);

        let cfg1 = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
}}
http://m05a.test:8080 {{
    reverse_proxy {dead_u0} {live_u1} {dead_u2} {{
        lb_policy first
        fail_duration 30s
        lb_retries 0
    }}
}}
"#
        ))
        .unwrap();
        let srv1 = Server::new(cfg1).unwrap();
        srv1.sites[0].proxy.as_ref().unwrap().upstreams[1]
            .mark_passive_unhealthy(Duration::from_secs(30));

        let peer = Peer::new("127.0.0.1:52300".parse().unwrap()).unwrap();
        let resp1 = srv1
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .header(HOST, "m05a.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp1.status(),
            StatusCode::OK,
            "Pass 2 must skip Pass-1-failed U0 and reach cooldown U1"
        );
        let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body1[..], b"from-u1");
        u1_task.await.unwrap();

        // 2) M-05(b): 3 dead upstreams with `lb_retries 2` -> total upstream attempts is 3
        //    (`1 + max(2, 2)`), NOT 5 (`1 + 2 + 2`)!
        let cfg2 = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
}}
http://m05b.test:8080 {{
    reverse_proxy {dead_u0} {dead_u2} {dead_u0} {{
        lb_policy round_robin
        fail_duration 30s
        lb_retries 2
    }}
}}
"#
        ))
        .unwrap();
        let srv2 = Server::new(cfg2).unwrap();
        let resp2 = srv2
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .header(HOST, "m05b.test")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &crate::runtime::Connections::default(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            srv2.sites[0]
                .metrics
                .upstream_errors
                .load(Ordering::Relaxed),
            3,
            "3 dead upstreams with lb_retries=2 must perform 3 total attempts, not 5"
        );
    }

    #[tokio::test]
    async fn l02_rewrite_and_try_files_expand_full_request_placeholders() {
        let dir = std::env::temp_dir().join(format!(
            "raddy-l02-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let nested = dir
            .join("https")
            .join("app.example.com")
            .join("acme")
            .join("GET");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("hello world.txt"), b"matched-on-disk").unwrap();
        std::fs::write(dir.join("direct.txt"), b"direct-uri-match").unwrap();

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    http_addr 0.0.0.0:8080
    https_addr 0.0.0.0:8443
}}
http://app.example.com:8080, https://app.example.com:8443 {{
    tls internal
    root * {root}
    handle /rw/* {{
        rewrite * /out{{http.request.uri.path.escaped}}?m={{method}}&h={{host}}&s={{scheme}}&t={{header.X-Tenant}}&ip={{http.request.remote.ip}}
        respond "{{http.request.uri}}" 200
    }}
    handle_path /tf-uri/* {{
        try_files {{http.request.uri}} /fallback.txt
        respond "{{http.request.uri}}" 200
    }}
    handle {{
        try_files /{{scheme}}/{{host}}/{{header.X-Tenant}}/{{method}}{{http.request.uri}} =404
        respond "{{http.request.uri}}" 200
    }}
}}
"#,
            root = dir.display()
        ))
        .unwrap();
        let server = Server::new(cfg).unwrap();
        let peer = Peer::new("198.51.100.77:52400".parse().unwrap()).unwrap();
        let conns = crate::runtime::Connections::default();

        // 1) `Action::Rewrite` expands {http.request.uri.path.escaped}, {method}, {host},
        //    {scheme}, {header.X-Tenant}, and {http.request.remote.ip}.
        let r_rw = server
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/rw/a%20b?orig=1")
                    .header(HOST, "app.example.com:8443")
                    .header("X-Tenant", "acme")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                true,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_rw.status(), StatusCode::OK);
        let rw_body = r_rw.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&rw_body).unwrap(),
            "/out/rw/a%20b?m=POST&h=app.example.com&s=https&t=acme&ip=198.51.100.77"
        );

        // 2) `Action::TryFiles` with `try_files {http.request.uri} /fallback.txt` matches
        //    `direct.txt` on disk (ignoring `?keep=1` for disk lookup) and preserves `?keep=1`!
        let r_tf1 = server
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/tf-uri/direct.txt?keep=1")
                    .header(HOST, "app.example.com")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                false,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_tf1.status(), StatusCode::OK);
        let tf1_body = r_tf1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&tf1_body).unwrap(),
            "/direct.txt?keep=1"
        );

        // 3) `Action::TryFiles` expands {scheme}, {host}, {header.X-Tenant}, {method}, and
        //    percent-encoded `{http.request.uri}` (`hello%20world.txt?q=9`) against filesystem!
        let r_tf2 = server
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/hello%20world.txt?q=9")
                    .header(HOST, "app.example.com")
                    .header("X-Tenant", "acme")
                    .body(None)
                    .unwrap(),
                Some(&peer),
                true,
                &conns,
            )
            .await
            .unwrap();
        assert_eq!(r_tf2.status(), StatusCode::OK);
        let tf2_body = r_tf2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&tf2_body).unwrap(),
            "/https/app.example.com/acme/GET/hello%20world.txt?q=9"
        );

        // 4) F3-05: `try_files {path} {path}/index.html` on `GET /` and
        //    `try_files /{header.X-Missing}/index.html` with empty leading placeholder must collapse
        //    `//index.html` -> `/index.html` instead of failing `replace_uri` with `400 Bad Request`!
        std::fs::write(dir.join("index.html"), b"ROOT_INDEX").unwrap();
        let cfg_slash = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
}}
http://app.example.com {{
    root * {root}
    route /missing-hdr {{
        try_files /{{header.X-Missing}}/index.html =404
        respond "{{http.request.uri}}" 200
    }}
    route {{
        try_files {{path}}/index.html =404
        respond "{{http.request.uri}}" 200
    }}
}}
"#,
            root = dir.display()
        ))
        .unwrap();
        let srv_slash = Server::new(cfg_slash).unwrap();
        for req_uri in ["/", "/?v=1", "/missing-hdr"] {
            let resp = srv_slash
                .handle(
                    Request::builder()
                        .method(Method::GET)
                        .uri(req_uri)
                        .header(HOST, "app.example.com")
                        .body(None)
                        .unwrap(),
                    Some(&peer),
                    false,
                    &conns,
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "F3-05: try_files for {req_uri} must not return 400 Bad Request on //index.html"
            );
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let expected = if req_uri == "/?v=1" {
                "/index.html?v=1"
            } else {
                "/index.html"
            };
            assert_eq!(std::str::from_utf8(&body).unwrap(), expected);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
