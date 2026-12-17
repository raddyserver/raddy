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
use futures_util::StreamExt;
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
use tokio_util::io::ReaderStream;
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
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(bytes) => bytes.as_ref().is_none_or(Bytes::is_empty),
            Self::Upload(upload) => upload.is_end_stream(),
            Self::Upstream(upstream) => upstream.is_end_stream(),
            Self::Boxed(boxed) => boxed.is_end_stream(),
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
    has_static_http: bool,
    has_fast_http_proxy: bool,
    has_fast_https_proxy: bool,
    has_any_access_log_override: bool,
    trusted_proxies: Option<Arc<crate::ip_set::IpSet>>,
    client_ip_headers: Arc<[HeaderName]>,
    clients: Arc<ProxyClients>,
    handshake_log: Arc<crate::tls_log::HandshakeLog>,
    http_challenges: Arc<crate::acme::HttpChallenges>,
}

const MAX_SNI_CLIENTS_CACHE: usize = 128;

struct ProxyClients {
    client: ProxyClient,
    http1_client: ProxyClient,
    websocket_client: ProxyClient,
    connector: HttpConnector,
    tls: rustls::ClientConfig,
    connect_timeout: Duration,
    h2_config: crate::h2c_pool::H2Config,
    sni_clients: std::sync::Mutex<
        std::collections::HashMap<(rustls::pki_types::ServerName<'static>, bool), ProxyClient>,
    >,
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
            .pool_max_idle_per_host(128)
            .http2_adaptive_window(true)
            .http2_initial_stream_window_size(1024 * 1024)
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
            .pool_max_idle_per_host(128)
            .build(http1_connector);
        let websocket_client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(websocket_connector);
        Self {
            client,
            http1_client,
            websocket_client,
            connector: proxy_connector,
            tls,
            connect_timeout,
            h2_config,
            sni_clients: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn pooled_sni_client(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        force_http1_tls: bool,
    ) -> ProxyClient {
        let key = (server_name.clone(), force_http1_tls);
        {
            let guard = self
                .sni_clients
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(client) = guard.get(&key) {
                return client.clone();
            }
        }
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
                .pool_max_idle_per_host(128)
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
                .pool_max_idle_per_host(128)
                .http2_adaptive_window(true)
                .http2_initial_stream_window_size(1024 * 1024)
                .http2_initial_connection_window_size(64 * 1024 * 1024)
                .http2_max_frame_size(Some(self.h2_config.max_frame_size));
            if let Some(interval) = self.h2_config.keepalive_interval {
                client_builder
                    .http2_keep_alive_interval(interval)
                    .http2_keep_alive_timeout(self.h2_config.keepalive_timeout);
            }
            client_builder.build(connector)
        };
        let mut guard = self
            .sni_clients
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(existing) = guard.get(&key) {
            return existing.clone();
        }
        if guard.len() >= MAX_SNI_CLIENTS_CACHE {
            guard.clear();
        }
        guard.insert(key, built.clone());
        built
    }

    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<Response<Incoming>, BoxError> {
        let tcp = if let Some(version) = proxy_protocol {
            let mut connector = ProxyConnector {
                inner: self.connector.clone(),
                version,
                addresses,
            };
            connector
                .call(upstream.origin_uri.clone())
                .await?
                .into_inner()
        } else {
            self.connector
                .clone()
                .call(upstream.origin_uri.clone())
                .await?
                .into_inner()
        };
        let mut tls_cfg = self.tls.clone();
        tls_cfg.alpn_protocols = if websocket || force_http1_tls {
            vec![b"http/1.1".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        let tls_connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = timeout(
            self.connect_timeout,
            tls_connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream TLS handshake timed out",
            )
        })??;
        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        if is_h2 && !websocket {
            *request.version_mut() = http::Version::HTTP_2;
            if let Some(host) = request.headers_mut().remove(HOST) {
                let authority = http::uri::Authority::try_from(host.as_bytes())?;
                if authority.as_str().contains('@') {
                    return Err("invalid upstream Host".into());
                }
                let mut parts = std::mem::take(request.uri_mut()).into_parts();
                parts.authority = Some(authority);
                *request.uri_mut() = Uri::from_parts(parts)?;
            }
            return crate::h2c_pool::request_once(
                TokioIo::new(tls_stream),
                request,
                h2_config,
                false,
            )
            .await;
        }
        *request.version_mut() = http::Version::HTTP_11;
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
        let (mut tx, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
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
        tx.ready().await?;
        Ok(tx.send_request(request).await?)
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
        mut request: Request<Body>,
        h2_config: crate::h2c_pool::H2Config,
    ) -> Result<
        (
            Response<Incoming>,
            Option<Arc<crate::h2c_pool::H2StreamPermit>>,
        ),
        BoxError,
    > {
        if upstream.h2c {
            if let Some(host) = request.headers_mut().remove(HOST) {
                let authority = http::uri::Authority::try_from(host.as_bytes())?;
                if authority.as_str().contains('@') {
                    return Err("invalid upstream Host".into());
                }
                let mut parts = std::mem::take(request.uri_mut()).into_parts();
                parts.authority = Some(authority);
                *request.uri_mut() = Uri::from_parts(parts)?;
            }
            #[cfg(unix)]
            if let Some(path) = &upstream.unix_path {
                if let Some(version) = proxy_protocol {
                    return Box::pin(async move {
                        let mut sock =
                            timeout(self.connect_timeout, tokio::net::UnixStream::connect(path))
                                .await
                                .map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "upstream Unix socket connect timed out",
                                    )
                                })??;
                        timeout(
                            proxy_protocol::HEADER_TIMEOUT,
                            proxy_protocol::write(&mut sock, version, addresses),
                        )
                        .await??;
                        let response = crate::h2c_pool::request_once(
                            TokioIo::new(sock),
                            request,
                            h2_config,
                            true,
                        )
                        .await?;
                        Ok((response, None))
                    })
                    .await;
                }
                let pool = upstream.h2c_pool();
                let (response, permit) = pool
                    .request(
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
                    let socket = connector.call(upstream.origin_uri.clone()).await?;
                    let response =
                        crate::h2c_pool::request_once(socket, request, h2_config, false).await?;
                    Ok((response, None))
                })
                .await;
            }
            let pool = upstream.h2c_pool();
            let (response, permit) = pool
                .request(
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
                let mut sock = timeout(self.connect_timeout, tokio::net::UnixStream::connect(path))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream Unix socket connect timed out",
                        )
                    })??;
                if let Some(version) = proxy_protocol {
                    timeout(
                        proxy_protocol::HEADER_TIMEOUT,
                        proxy_protocol::write(&mut sock, version, addresses),
                    )
                    .await??;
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
                let (mut tx, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(sock)).await?;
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
                tx.ready().await?;
                Ok((tx.send_request(request).await?, None))
            })
            .await;
        }
        if upstream.scheme == http::uri::Scheme::HTTPS
            && let Some(server_name) = tls_server_name
        {
            if proxy_protocol.is_none() && !websocket {
                let sni_client = self.pooled_sni_client(server_name, force_http1_tls);
                return Ok((sni_client.request(request).await?, None));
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
            builder.pool_max_idle_per_host(0);
            if upstream.scheme == http::uri::Scheme::HTTP {
                return Ok((builder.build(connector).request(request).await?, None));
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
                    .http2_initial_stream_window_size(1024 * 1024)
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
            return Ok((builder.build(connector).request(request).await?, None));
        }
        Ok((
            if websocket {
                self.websocket_client.request(request).await?
            } else if force_http1_tls {
                self.http1_client.request(request).await?
            } else {
                self.client.request(request).await?
            },
            None,
        ))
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
    proxy_response_headers: HeaderMap,
    static_files: Option<Arc<StaticFiles>>,
    proxy: Option<Arc<ProxyHandler>>,
    responses: Vec<Respond>,
    routes: Vec<Route>,
    error_routes: Vec<(crate::routes::ErrorRoute, Vec<Route>)>,
}

pub(crate) struct ProxyHandler {
    clients: Option<Box<ProxyClients>>,
    settings: ProxySettings,
    upstreams: Vec<Upstream>,
    header_up: Vec<HeaderOperation>,
    header_down: Vec<HeaderOperation>,
    fast_http1_eligible: bool,
    next_upstream: AtomicUsize,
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
                    HttpAction::ReverseProxy { upstreams, proxy } => {
                        Action::Proxy(ProxyHandler::new(
                            upstreams,
                            proxy,
                            h2_config_from(global),
                            global.tcp_keepalive,
                        )?)
                    }
                    HttpAction::FileServer { root, index } => Action::Files(
                        StaticFiles::with_root(root, index, &site.response_headers, global)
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
    stripped_prefix: String,
    request_id: Option<String>,
    access_log: bool,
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
    static SEED: OnceLock<u64> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seed = *SEED.get_or_init(|| {
        let mut bytes = [0u8; 8];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
        u64::from_ne_bytes(bytes)
    });
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut z = seed.wrapping_add(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    format!("{z:016x}")
}

fn request_value<'a>(name: &str, uri: &'a Uri) -> Option<&'a str> {
    match name {
        "path" | "http.request.uri.path" => Some(uri.path()),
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
    let Some((first, mut rest)) = template.split_once('{') else {
        return Cow::Borrowed(template);
    };
    let mut output = String::with_capacity(template.len());
    output.push_str(first);
    loop {
        if let Some((name, tail)) = rest.split_once('}') {
            if let Some(error) = error
                && matches!(name, "err.status_code" | "http.error.status_code")
            {
                output.push_str(error.status.as_str());
            } else if let Some(error) = error
                && matches!(name, "err.status_text" | "http.error.status_text")
            {
                output.push_str(error.status.canonical_reason().unwrap_or(""));
            } else if let Some(error) = error
                && matches!(name, "err.message" | "http.error.message")
            {
                output.push_str(&error.message);
            } else if matches!(name, "request_id" | "http.request.uuid") {
                let id = request_id.get_or_insert_with(generate_request_id);
                output.push_str(id);
            } else if let Some(host) = host
                && matches!(name, "host" | "http.request.host")
            {
                output.push_str(host);
            } else if let Some(method) = method
                && matches!(name, "method" | "http.request.method")
            {
                output.push_str(method);
            } else if let Some(info) = ips
                && matches!(name, "client_ip" | "http.vars.client_ip")
            {
                output.push_str(&info.client_ip.to_string());
            } else if let Some(info) = ips
                && matches!(
                    name,
                    "remote_host" | "http.request.remote.host" | "remote_ip"
                )
            {
                output.push_str(&info.direct_ip.to_string());
            } else if let Some(value) = request_value(name, uri)
                .or_else(|| captures.and_then(|captures| captures.value(name)))
            {
                if file_pattern {
                    const GLOB_LITERAL: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
                        .add(b'*')
                        .add(b'?')
                        .add(b'[')
                        .add(b']')
                        .add(b'\\')
                        .add(b'#');
                    output.extend(percent_encoding::utf8_percent_encode(value, GLOB_LITERAL));
                } else {
                    output.push_str(value);
                }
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

fn expand_values_with<'a>(
    template: &'a str,
    uri: &Uri,
    error: Option<&RouteError>,
    captures: Option<&RouteCaptures>,
    ips: Option<ClientIpInfo>,
    file_pattern: bool,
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
        file_pattern,
    )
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
            value,
            append: header.name.starts_with('+'),
        })
    }

    fn apply_all_with(
        operations: &[Self],
        headers: &mut HeaderMap,
        ctx: Option<&ProxyPlaceholderCtx<'_>>,
    ) {
        if operations.is_empty() {
            return;
        }
        for operation in operations {
            match &operation.value {
                None => operation.apply(headers, None),
                Some(HeaderOpValue::Static(value)) => {
                    operation.apply(headers, Some(value.clone()));
                }
                Some(HeaderOpValue::Dynamic(template)) => {
                    if let Some(ctx) = ctx {
                        let expanded = expand_proxy_header_template(template, ctx);
                        if let Ok(value) = HeaderValue::from_bytes(expanded.as_bytes()) {
                            operation.apply(headers, Some(value));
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
    Set(HeaderName, HeaderTemplate, bool),
    Add(HeaderName, HeaderTemplate),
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
                let template = HeaderTemplate::new(value);
                Ok(match kind {
                    Some('+') => ResponseHeaderOp::Add(name, template),
                    Some('?') => ResponseHeaderOp::Set(name, template, true),
                    _ => ResponseHeaderOp::Set(name, template, false),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // Fast path when all ops are distinct static Set or Add operations with no
        // header appearing in both Set and Add (since slow path applies Adds before Sets).
        let mut seen_sets = HashSet::new();
        let mut seen_adds = HashSet::new();
        let fast_static = ops.iter().all(|op| match op {
            ResponseHeaderOp::Set(name, HeaderTemplate::Static(_), false) => {
                seen_sets.insert(name) && !seen_adds.contains(name)
            }
            ResponseHeaderOp::Add(name, HeaderTemplate::Static(_)) => {
                seen_adds.insert(name);
                !seen_sets.contains(name)
            }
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

    fn apply(&self, headers: &mut HeaderMap, expand: impl FnMut(&str) -> String) {
        self.apply_with_replacements(headers, None, expand);
    }

    fn apply_with_replacements(
        &self,
        headers: &mut HeaderMap,
        mut replacements: Option<&mut HashSet<HeaderName>>,
        mut expand: impl FnMut(&str) -> String,
    ) {
        if self.fast_static {
            for operation in &self.operations {
                match operation {
                    ResponseHeaderOp::Add(name, HeaderTemplate::Static(value)) => {
                        headers.append(name, value.clone());
                    }
                    ResponseHeaderOp::Set(name, HeaderTemplate::Static(value), false) => {
                        if let Some(replacements) = &mut replacements {
                            replacements.insert(name.clone());
                        }
                        headers.insert(name, value.clone());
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
        }
        let mut set = HashMap::<&HeaderName, Vec<String>>::new();
        for operation in &self.operations {
            match operation {
                ResponseHeaderOp::Add(name, template) => {
                    if let Some(value) = template.resolve(&mut expand) {
                        headers.append(name, value);
                    }
                }
                ResponseHeaderOp::Set(name, template, false) => set
                    .entry(name)
                    .or_default()
                    .push(template.resolve_string(&mut expand).into_owned()),
                _ => {}
            }
        }
        for (name, values) in set {
            if let Ok(value) = HeaderValue::from_bytes(values.join(",").as_bytes()) {
                if let Some(replacements) = &mut replacements {
                    replacements.insert(name.clone());
                }
                headers.insert(name, value);
            }
        }
        for operation in &self.operations {
            match operation {
                ResponseHeaderOp::Delete(pattern) if pattern != "*" => {
                    remove_response_headers(headers, pattern);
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
                }
                _ => {}
            }
        }
        for operation in &self.operations {
            if let ResponseHeaderOp::Set(name, template, true) = operation
                && !headers.contains_key(name)
                && let Some(value) = template.resolve(&mut expand)
            {
                headers.insert(name, value);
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
        let mut dynamic_headers = Vec::new();
        for (raw_name, raw_value) in &rule.headers {
            let name = HeaderName::from_bytes(raw_name.as_bytes())
                .with_context(|| format!("invalid respond header name `{raw_name}`"))?;
            if raw_value.contains('{') {
                dynamic_headers.push((name, raw_value.clone()));
            } else {
                let value = HeaderValue::from_str(raw_value)
                    .with_context(|| format!("invalid respond header value for `{raw_name}`"))?;
                headers.insert(name, value);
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
        response
    }
}

impl Site {
    pub(crate) fn proxy_response_headers(&self) -> &HeaderMap {
        &self.proxy_response_headers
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

impl Server {
    pub fn new(config: Config) -> Result<Self> {
        let h2_config = h2_config_from(&config);
        let trusted_proxies = config.compile_trusted_proxies()?.map(Arc::new);
        let client_ip_headers: Arc<[HeaderName]> = config.resolved_client_ip_headers()?.into();
        let sites =
            config
                .sites
                .iter()
                .map(|site| {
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
                    Ok(Site {
                        proxy_response_headers,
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
                        static_files: StaticFiles::new(site, &config)?,
                        config: site.clone(),
                        responses,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        let mut http_routes = HostRoutes::default();
        let mut https_routes = HostRoutes::default();
        let global_access_log = config.access_log != AccessLogMode::Off;
        let has_any_access_log_override = sites.iter().any(site_has_access_log_override);
        let mut has_static_http = false;
        let mut has_fast_http_proxy = false;
        let mut has_fast_https_proxy = false;
        for (index, site) in sites.iter().enumerate() {
            let site_static_fast = !site.config.access_log.unwrap_or(global_access_log);
            let site_proxy_fast = site_can_fast_proxy(site, global_access_log);
            let routes = if site.config.tls {
                if site.config.listen.unwrap_or(config.https_addr) != config.https_addr {
                    continue;
                }
                if site_proxy_fast && site_has_fast_proxy(site) {
                    has_fast_https_proxy = true;
                }
                &mut https_routes
            } else {
                if site_static_fast && site.static_files.is_some() && site.routes.is_empty() {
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
        let tcp_keepalive = config.tcp_keepalive;
        Ok(Self {
            config: Arc::new(config),
            sites: sites.into(),
            http_routes,
            https_routes: Arc::new(https_routes),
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

    pub async fn run(self, cloudflare: Option<Arc<crate::cloudflare::Cloudflare>>) -> Result<()> {
        let server = Arc::new(self);
        let stop = tokio_util::sync::CancellationToken::new();
        let _stop = stop.clone().drop_guard();
        let mut tasks = tokio::task::JoinSet::new();
        let http = TcpListener::bind(server.config.http_addr).await?;
        tasks.spawn(accept_loop(http, server.clone(), None));
        let (listeners, cert_store) = server.prepare_tls_endpoints(cloudflare, &stop).await?;
        for (address, view, acceptor) in listeners {
            let socket = TcpListener::bind(address)
                .await
                .with_context(|| format!("could not bind HTTPS listener on {address}"))?;
            tasks.spawn(accept_loop(socket, view, Some(acceptor)));
        }
        server.spawn_health_checks(&stop);
        if let Some(store) = cert_store {
            store.spawn_renewals(stop.clone());
        }
        while let Some(result) = tasks.join_next().await {
            result??;
        }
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
        let addresses = self.config.https_listeners();
        if addresses.is_empty() {
            return Ok((Vec::new(), None));
        }
        let store = CertificateStore::with_challenges(
            self.config.clone(),
            cloudflare,
            self.http_challenges.clone(),
        );
        store.provision(Some(stop)).await?;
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
                        && site.config.listen.unwrap_or(self.config.https_addr) == address
                }) {
                    if site_can_fast_proxy(site, global_access_log) && site_has_fast_proxy(site) {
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
                    has_static_http: false,
                    has_fast_http_proxy: false,
                    has_fast_https_proxy: view_fast_https,
                    has_any_access_log_override: self.has_any_access_log_override,
                    trusted_proxies: self.trusted_proxies.clone(),
                    client_ip_headers: self.client_ip_headers.clone(),
                    clients: self.clients.clone(),
                    handshake_log: Arc::default(),
                    http_challenges: self.http_challenges.clone(),
                })
            };
            let mut provider = rustls::crypto::CryptoProvider::get_default()
                .context("TLS provider is not installed")?
                .as_ref()
                .clone();
            configure_tls_cipher_suites(&mut provider, &self.config);
            let builder = match self.config.tls_min_version {
                TlsMinVersion::Tls13 => {
                    rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                        .with_protocol_versions(&[&rustls::version::TLS13])?
                }
                TlsMinVersion::Tls12 => {
                    rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                        .with_safe_default_protocol_versions()?
                }
            };
            let mut tls = builder
                .with_no_client_auth()
                .with_cert_resolver(store.resolver_for(address));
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
            endpoints.push((
                address,
                view,
                HttpTlsAcceptor::new(Arc::new(tls), alpn_mode),
            ));
        }
        for (address, view, _) in &endpoints {
            view.handshake_log.start(*address, stop.clone());
        }
        Ok((endpoints, Some(store)))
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
                        .then(|| self.https_routes.matched(host))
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
        if path.starts_with(crate::acme::HTTP01_PREFIX) {
            return None;
        }
        let site = self.site(host, false)?;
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

    async fn handle(
        &self,
        request: Request<Option<Incoming>>,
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
        let log_meta = if skip_log_meta {
            None
        } else {
            let start = Instant::now();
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
            let ips = peer.map(|p| {
                let direct_ip = p.address.ip().to_canonical();
                resolve_client_ip_info(
                    direct_ip,
                    self.trusted_proxies.as_deref(),
                    request.headers(),
                    &self.client_ip_headers,
                )
            });
            let client_ip = ips
                .map(|info| info.client_ip.to_string())
                .unwrap_or_else(|| "-".to_owned());
            Some(Box::new((start, method, host, path, proto, client_ip, ips)))
        };
        let precomputed_ips = log_meta.as_ref().map(|meta| meta.6);
        let (mut response, should_log) = self
            .handle_inner(request, peer, secure, connections, precomputed_ips)
            .await;
        crate::nginx_parity::apply_server_header(
            response.headers_mut(),
            self.config.effective_server_header(),
        );
        let status = response.status().as_u16();
        crate::metrics::global().record_http_status(status);
        if should_log && let Some(meta) = log_meta {
            let (start, method, host, path, proto, client_ip, _) = *meta;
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

    async fn handle_inner(
        &self,
        mut request: Request<Option<Incoming>>,
        peer: Option<&Peer>,
        secure: bool,
        connections: &crate::runtime::Connections,
        precomputed_ips: Option<Option<ClientIpInfo>>,
    ) -> (Response<Body>, bool) {
        let default_log = self.config.access_log != AccessLogMode::Off;
        let host = match validate_request_host(&request) {
            Ok(host) => host,
            Err(message) => {
                if let Some(site) = self.fallback_site(secure)
                    && !site.error_routes.is_empty()
                {
                    let ips = precomputed_ips.unwrap_or_else(|| {
                        peer.map(|peer| {
                            resolve_client_ip_info(
                                peer.address.ip().to_canonical(),
                                self.trusted_proxies.as_deref(),
                                request.headers(),
                                &self.client_ip_headers,
                            )
                        })
                    });
                    let error = RouteError::new(StatusCode::BAD_REQUEST, message);
                    return Box::pin(self.dispatch_error_routes(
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
                }
                if self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx {
                    let label = self.config.effective_server_header().unwrap_or("nginx");
                    return (
                        crate::nginx_parity::nginx_error_http_response(400, label, true),
                        default_log,
                    );
                }
                return (text_response(StatusCode::BAD_REQUEST, message), default_log);
            }
        };
        if !secure
            && request.method() == Method::GET
            && let Some(token) = request
                .uri()
                .path()
                .strip_prefix(crate::acme::HTTP01_PREFIX)
            && let Some(value) = self.http_challenges.get(&host, token)
        {
            return (text_response(StatusCode::OK, &value), default_log);
        }
        let Some(site) = self.site(&host, secure) else {
            if self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx {
                let label = self.config.effective_server_header().unwrap_or("nginx");
                return (
                    crate::nginx_parity::nginx_error_http_response(404, label, false),
                    default_log,
                );
            }
            return (
                text_response(
                    StatusCode::NOT_FOUND,
                    "no site is configured for this host\n",
                ),
                default_log,
            );
        };
        let site_log = site.config.access_log.unwrap_or(default_log);
        if !secure && site.config.tls && self.config.redirect_http {
            if host.is_empty() {
                if self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx {
                    let label = self.config.effective_server_header().unwrap_or("nginx");
                    return (
                        crate::nginx_parity::nginx_error_http_response(400, label, true),
                        site_log,
                    );
                }
                return (
                    text_response(StatusCode::BAD_REQUEST, "missing Host\n"),
                    site_log,
                );
            }
            let mut target = if self.config.https_addr.port() == 443 {
                format!("https://{host}")
            } else {
                format!("https://{host}:{}", self.config.https_addr.port())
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
            return (response, site_log);
        }
        drop(host);
        let ips = precomputed_ips.unwrap_or_else(|| {
            peer.map(|peer| {
                resolve_client_ip_info(
                    peer.address.ip().to_canonical(),
                    self.trusted_proxies.as_deref(),
                    request.headers(),
                    &self.client_ip_headers,
                )
            })
        });
        if !site.routes.is_empty() || !site.error_routes.is_empty() {
            return Box::pin(self.route_request(
                request,
                site,
                peer,
                ips,
                secure,
                connections,
                site_log,
            ))
            .await;
        }
        if let Some(rule) = site.respond(request.uri().path()) {
            let mut request_id = None;
            return (
                rule.response(&request, None, None, ips, &mut request_id),
                site_log,
            );
        }
        let response = if let Some(proxy) = &site.proxy {
            Box::pin(self.proxy_response(request, site, proxy, peer, ips, secure, connections))
                .await
        } else if let Some(files) = &site.static_files {
            Box::pin(Self::static_response(request, files)).await
        } else {
            route_empty_response()
        };
        (response, site_log)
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
        site: &Site,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
        access_log: bool,
    ) -> (Response<Body>, bool) {
        let mut context = RouteRequest {
            request: &mut request,
            buffered_body: None,
            site,
            peer,
            ips,
            secure,
            connections,
            captures: RouteCaptures::default(),
            immediate_headers: HeaderMap::new(),
            immediate_replacements: HashSet::new(),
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
                break error.map_or_else(route_empty_response, |error| error.empty_response());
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
                    return Err(RouteError::new(
                        *status,
                        expand_values(
                            message,
                            request.uri(),
                            error,
                            Some(&context.captures),
                            context.ips,
                        ),
                    ));
                }
                Action::Header(headers) => {
                    if headers.defer {
                        response_headers.push(headers);
                    } else {
                        let host = request_host(request);
                        let method = Some(request.method().as_str());
                        headers.apply_with_replacements(
                            &mut context.immediate_headers,
                            Some(&mut context.immediate_replacements),
                            |template| {
                                expand_values_full(
                                    template,
                                    request.uri(),
                                    host.as_deref(),
                                    method,
                                    error,
                                    Some(&context.captures),
                                    context.ips,
                                    &mut context.request_id,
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
                    let to = expand_values(
                        to,
                        request.uri(),
                        error,
                        Some(&context.captures),
                        context.ips,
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
                    let candidates: Vec<_> = paths
                        .iter()
                        .map(|path| {
                            let (file, query) = path
                                .split_once('?')
                                .map_or((path.as_str(), None), |(file, query)| (file, Some(query)));
                            (
                                expand_values_with(
                                    file,
                                    request.uri(),
                                    error,
                                    Some(&context.captures),
                                    context.ips,
                                    true,
                                )
                                .into_owned(),
                                query.map(|query| {
                                    expand_values(
                                        query,
                                        request.uri(),
                                        error,
                                        Some(&context.captures),
                                        context.ips,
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
                            let to = if to.starts_with('/') {
                                to
                            } else {
                                format!("/{to}")
                            };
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
                Action::Proxy(proxy) => {
                    break self
                        .proxy_attempt(
                            request,
                            context.buffered_body.take(),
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
                    break Self::try_static_response(request, files, stripped).await?;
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
                    if !decision.blocked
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
                            && declared_len.is_some_and(|len| len > max_bytes);
                        if fast_exceeded {
                            handle_waf_body_limit_exceeded(
                                engine,
                                request,
                                client_ip,
                                decision.detected,
                            )?;
                            // Skip or DetectionOnly: leave Incoming stream untouched!
                        } else {
                            let body_result = match context.buffered_body.take() {
                                Some(BufferedRequestBody::Complete(bytes)) => {
                                    if bytes.len() > max_bytes {
                                        context.buffered_body =
                                            Some(BufferedRequestBody::Complete(bytes));
                                        WafBodyRead::AlreadyExceeded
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
                                existing => {
                                    let prefix = match existing {
                                        Some(BufferedRequestBody::Prefix(p)) => Some(p),
                                        _ => None,
                                    };
                                    let deadline =
                                        Instant::now().checked_add(self.config.request_timeout());
                                    read_waf_body(request.body_mut(), prefix, max_bytes, deadline)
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
                                    context.buffered_body =
                                        Some(BufferedRequestBody::Prefix(prefix));
                                    handle_waf_body_limit_exceeded(
                                        engine,
                                        request,
                                        client_ip,
                                        decision.detected,
                                    )?;
                                }
                                WafBodyRead::AlreadyExceeded => {
                                    handle_waf_body_limit_exceeded(
                                        engine,
                                        request,
                                        client_ip,
                                        decision.detected,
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
                        }
                    }
                    if decision.blocked {
                        crate::metrics::global()
                            .total_waf_blocked
                            .fetch_add(1, Ordering::Relaxed);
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
        for name in context.immediate_headers.keys() {
            if context.immediate_replacements.contains(name) {
                response.headers_mut().remove(name);
            }
            for value in context.immediate_headers.get_all(name) {
                response.headers_mut().append(name, value.clone());
            }
        }
        let deferred_host = (!response_headers.is_empty())
            .then(|| request_host(request))
            .flatten();
        let deferred_method = Some(request.method().as_str());
        for headers in response_headers.into_iter().rev() {
            if headers.applies(&response) {
                headers.apply(response.headers_mut(), |template| {
                    expand_values_full(
                        template,
                        request.uri(),
                        deferred_host.as_deref(),
                        deferred_method,
                        error,
                        Some(&context.captures),
                        context.ips,
                        &mut context.request_id,
                        false,
                    )
                    .into_owned()
                });
            }
        }

        Ok(response)
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_response(
        &self,
        mut request: Request<Option<Incoming>>,
        site: &Site,
        proxy: &ProxyHandler,
        peer: Option<&Peer>,
        ips: Option<ClientIpInfo>,
        secure: bool,
        connections: &crate::runtime::Connections,
    ) -> Response<Body> {
        self.proxy_attempt(
            &mut request,
            None,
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
                    })
                }),
        };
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
        let mut parts = Some(parts);
        let mut retries = if replayable {
            proxy.settings.lb_retries
        } else {
            0
        };
        let fail_duration = proxy
            .settings
            .effective_fail_duration(proxy.upstreams.len());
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
        let passes: &[bool] = if any_not_in_cooldown {
            &[true, false]
        } else {
            &[false]
        };
        'passes: for &skip_cooldown in passes {
            if !skip_cooldown && attempted {
                break;
            }
            for upstream in proxy.upstreams[start..]
                .iter()
                .chain(&proxy.upstreams[..start])
            {
                if !upstream.healthy.load(Ordering::Relaxed)
                    || (upstream.h2c && websocket.is_some())
                    || (skip_cooldown && upstream.is_in_cooldown(now_ms))
                {
                    continue;
                }
                attempted = true;
                let mut attempt = if retries == 0 {
                    parts
                        .take()
                        .expect("request parts exist before final attempt")
                } else {
                    parts
                        .as_ref()
                        .expect("request parts exist before a retry")
                        .clone()
                };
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
                    && tls_server_name.is_none()
                    && attempt
                        .headers
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|h| !authorities_match(h, upstream.authority.as_str()));
                if force_http1_tls {
                    attempt.headers.remove(header::TE);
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
                let result = response_deadline(
                    async {
                        if use_http1_pool {
                            let pool = upstream.http1_pool.get_or_init(Default::default);
                            let (response, lease) = pool
                                .request(
                                    upstream
                                        .http1_target(&clients.connector, clients.connect_timeout),
                                    request,
                                    replayable,
                                )
                                .await?;
                            return Ok((response, Some(lease), None));
                        }
                        let (response, h2_permit) = clients
                            .request_upstream(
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
                    },
                    header_timeout,
                    attempt_start_ms,
                    progress.as_deref(),
                )
                .await;
                match result {
                    Ok(winner) => {
                        if fail_duration.is_some() {
                            upstream.clear_passive_unhealthy();
                        }
                        response = Some((winner, upstream));
                        break 'passes;
                    }
                    Err(error) if error.is::<UpstreamTimeout>() => {
                        crate::metrics::global()
                            .total_upstream_errors
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(dur) = fail_duration {
                            upstream.mark_passive_unhealthy(dur);
                            now_ms = monotonic_ms();
                        }
                        if replayable && retries > 0 {
                            last_error = Some((upstream, error));
                            retries -= 1;
                            continue;
                        }
                        return Err(error);
                    }
                    Err(error) => {
                        crate::metrics::global()
                            .total_upstream_errors
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(dur) = fail_duration {
                            upstream.mark_passive_unhealthy(dur);
                            now_ms = monotonic_ms();
                        }
                        last_error = Some((upstream, error));
                        if retries == 0 {
                            break 'passes;
                        }
                        retries -= 1;
                    }
                }
            }
        }
        let ((mut response, mut lease, h2_permit), winning_upstream) = match (response, last_error)
        {
            (Some(winner), _) => winner,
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
                return Err("HTTP/1.1 WebSocket upgrade is not supported by h2c upstreams".into());
            }
            _ => {
                crate::metrics::global()
                    .total_upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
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
            site.apply_proxy_response_headers(&mut parts.headers);
            HeaderOperation::apply_all_with(
                &proxy.header_down,
                &mut parts.headers,
                down_ctx.as_ref(),
            );
            strip_hop_by_hop_headers(&mut parts.headers);
            set_websocket_upgrade(&mut parts.headers);
            parts.headers.remove(header::CONTENT_LENGTH);
            parts
                .headers
                .insert(SEC_WEBSOCKET_ACCEPT, HeaderValue::from_str(&accept)?);
            let peer = peer.map(|peer| peer.address);
            let force = connections.force.clone();
            let admission = connections.admission.clone();
            let per_ip = connections.per_ip.clone();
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
        site.apply_proxy_response_headers(&mut parts.headers);
        HeaderOperation::apply_all_with(&proxy.header_down, &mut parts.headers, down_ctx.as_ref());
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
        connections: crate::runtime::Connections,
    ) {
        crate::stream::configure_tcp_socket_with(&stream, self.config.tcp_keepalive);
        let result = match tls {
            Some(acceptor) => {
                Box::pin(self.serve_tls(stream, peer, acceptor, connections)).await;
                return;
            }
            None => {
                let _conn_guard = crate::metrics::global().track_http_conn();
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    if !self.has_static_http && self.has_fast_http_proxy {
                        Box::pin(crate::http1_proxy_fast::serve_connection_with_drain(
                            stream,
                            self,
                            peer,
                            false,
                            connections,
                        ))
                        .await
                    } else if self.has_static_http {
                        Box::pin(crate::static_server::serve_connection_with_drain(
                            stream,
                            self,
                            peer,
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
                    }
                }
            }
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
        if self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx
            || (tel_enabled && crate::blocking_telemetry::global().should_capture_hellos())
        {
            Box::pin(self.serve_tls_prefixed(stream, peer, acceptor, connections)).await;
            return;
        }
        let handshake = tokio::select! {
            biased;
            _ = connections.drain.cancelled() => return,
            result = timeout(Duration::from_secs(10), Box::pin(acceptor.accept(stream))) => result,
        };
        match handshake {
            Ok(Ok(stream)) => {
                if tel_enabled {
                    crate::blocking_telemetry::global().record_handshake_complete(peer_ip);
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
                if tel_enabled {
                    crate::blocking_telemetry::global().record_handshake_failed(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::from_io_error(&error),
                        None,
                    );
                }
                self.handshake_log.failed(peer, error);
            }
            Err(_) => {
                if tel_enabled {
                    crate::blocking_telemetry::global().record_handshake_failed(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::Timeout,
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
        let nginx_http1 =
            self.config.effective_http1_profile() == crate::config::Http1Profile::Nginx;
        let peer_ip = peer.ip().to_canonical();
        let server_label = self
            .config
            .effective_server_header()
            .unwrap_or("nginx")
            .to_owned();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let captured_for_hs = captured.clone();
        let handshake = tokio::select! {
            biased;
            _ = connections.drain.cancelled() => return,
            result = timeout(Duration::from_secs(10), Box::pin(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut probe = vec![0u8; 512];
                let n = stream.read(&mut probe).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "EOF before TLS ClientHello",
                    ));
                }
                probe.truncate(n);
                if capture_hello && let Ok(mut guard) = captured_for_hs.lock() {
                    *guard = probe.clone();
                }
                if nginx_http1 && crate::nginx_parity::looks_like_plain_http(&probe) {
                    let resp = crate::nginx_parity::format_nginx_error_http1(
                        497,
                        &server_label,
                        false,
                        true,
                    );
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    return Ok(None);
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
                    crate::blocking_telemetry::global().record_handshake_complete(peer_ip);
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
            Ok(Ok(None)) => {}
            Ok(Err(error)) => {
                if tel_enabled {
                    let hello = captured.lock().ok().map(|g| g.clone());
                    crate::blocking_telemetry::global().record_handshake_failed(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::from_io_error(&error),
                        hello.as_deref(),
                    );
                }
                self.handshake_log.failed(peer, error);
            }
            Err(_) => {
                if tel_enabled {
                    let hello = captured.lock().ok().map(|g| g.clone());
                    crate::blocking_telemetry::global().record_handshake_failed(
                        peer_ip,
                        crate::blocking_telemetry::HandshakeFailReason::Timeout,
                        hello.as_deref(),
                    );
                }
                self.handshake_log.timeout(peer);
            }
        }
    }
}

fn log_connection_result(peer: SocketAddr, result: std::result::Result<(), BoxError>) {
    if let Err(error) = result {
        if matches!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            )
        ) {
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
    let max_header_size = server.config.max_header_size;
    let header_read_timeout = server.client_header_timeout();
    let nginx_http1 = server.config.effective_http1_profile() == crate::config::Http1Profile::Nginx;
    let drain = connections.drain.clone();

    if nginx_http1 {
        return Box::pin(serve_http1_nginx_with_drain(
            io,
            server,
            peer,
            secure,
            connections,
            max_header_size,
            header_read_timeout,
        ))
        .await;
    }

    let io = TokioIo::new(io);
    let session = Arc::new((server, connections, Peer::new(peer)?));
    let service = service_fn(move |request: Request<Incoming>| {
        let session = session.clone();
        // Box the request-handling future so hyper's long-lived `H2Stream` task does not retain
        // the full `Server::handle` state machine inline after transitioning to `Body` streaming.
        Box::pin(async move {
            session
                .0
                .handle(request.map(Some), Some(&session.2), secure, &session.1)
                .await
        })
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .max_buf_size(max_header_size);
    if let Some(dur) = header_read_timeout {
        builder.header_read_timeout(dur);
    }
    let connection = builder.serve_connection(io, service).with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        result = &mut connection => result?,
        _ = drain.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await?;
        }
    }
    Ok(())
}

async fn serve_http1_nginx_with_drain<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    max_header_size: usize,
    header_read_timeout: Option<Duration>,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let drain = connections.drain.clone();
    let server_label = server
        .config
        .effective_server_header()
        .unwrap_or("nginx")
        .to_owned();
    let pending_heads: crate::nginx_parity::PendingHeadQueue = Default::default();
    let heads_for_service = pending_heads.clone();
    let wrapped =
        crate::nginx_parity::NginxHttp1Stream::new(io, server_label.clone(), pending_heads);
    let io = TokioIo::new(wrapped);
    let session = Arc::new((server, connections, Peer::new(peer)?));
    let service = service_fn(move |request: Request<Incoming>| {
        let session = session.clone();
        let heads = heads_for_service.clone();
        Box::pin(async move {
            let is_head = request.method() == Method::HEAD;
            if let Ok(mut q) = heads.lock() {
                q.push_back(is_head);
            }
            session
                .0
                .handle(request.map(Some), Some(&session.2), secure, &session.1)
                .await
        })
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .title_case_headers(true)
        .auto_date_header(false)
        .max_buf_size(max_header_size);
    if let Some(dur) = header_read_timeout {
        builder.header_read_timeout(dur);
    }
    let mut connection = builder.serve_connection(io, service).with_upgrades();
    let res = tokio::select! {
        result = &mut connection => result,
        _ = drain.cancelled() => {
            Pin::new(&mut connection).graceful_shutdown();
            (&mut connection).await
        }
    };
    if let Err(err) = res {
        if err.is_timeout() || err.is_parse() || err.is_parse_too_large() {
            use tokio::io::AsyncWriteExt;
            if let Some(parts) = connection.into_parts() {
                let wrapper = parts.io.into_inner();
                if !wrapper.saw_response() {
                    let code = if err.is_timeout() {
                        408
                    } else if err.is_parse_too_large() {
                        494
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

const PROTOCOL_SNIFF_TIMEOUT: Duration = Duration::from_secs(15);
const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

struct PrefixStream<I> {
    prefix: Bytes,
    inner: I,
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
    sniff_timeout: Duration,
    require_full_h2_preface: bool,
) -> std::result::Result<Option<(Bytes, bool)>, BoxError>
where
    I: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::with_capacity(24);
    let mut chunk = [0u8; 24];
    let deadline = Instant::now() + sniff_timeout;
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
        let res = tokio::select! {
            biased;
            _ = drain.cancelled() => return Ok(None),
            r = timeout_at(deadline, read_fut) => r,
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
    serve_http2_with_drain_timeout(
        io,
        server,
        peer,
        secure,
        connections,
        PROTOCOL_SNIFF_TIMEOUT,
    )
    .await
}

async fn serve_http2_with_drain_timeout<I>(
    mut io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    preface_timeout: Duration,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some((prefix, _)) =
        sniff_protocol_prefix(&mut io, &connections.drain, preface_timeout, true).await?
    else {
        return Ok(());
    };
    serve_http2_ready(
        PrefixStream { prefix, inner: io },
        server,
        peer,
        secure,
        connections,
    )
    .await
}

async fn serve_http2_ready<I>(
    io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let max_header_size = server.config.max_header_size.min(u32::MAX as usize) as u32;
    let drain = connections.drain.clone();
    let h2_config = server.h2_config();
    let session = Arc::new((server, connections, Peer::new(peer)?));
    let service = service_fn(move |request: Request<Incoming>| {
        let session = session.clone();
        // Box the request-handling future so hyper's long-lived `H2Stream` task does not retain
        // the full `Server::handle` state machine inline after transitioning to `Body` streaming.
        Box::pin(async move {
            session
                .0
                .handle(request.map(Some), Some(&session.2), secure, &session.1)
                .await
        })
    });
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .adaptive_window(h2_config.profile != crate::config::H2Profile::Nginx)
        .initial_stream_window_size(h2_config.initial_stream_window_size)
        .initial_connection_window_size(h2_config.initial_connection_window_size)
        .max_concurrent_streams(h2_config.max_concurrent_streams)
        .max_frame_size(Some(h2_config.max_frame_size))
        .max_header_list_size(max_header_size);
    if let Some(interval) = h2_config.keepalive_interval {
        builder
            .keep_alive_interval(interval)
            .keep_alive_timeout(h2_config.keepalive_timeout);
    }
    if h2_config.profile == crate::config::H2Profile::Nginx {
        let io = TokioIo::new(crate::nginx_parity::NginxH2PrefaceStream::new(
            io,
            h2_config.initial_connection_window_size,
        ));
        return Box::pin(async move {
            let connection = builder.serve_connection(io, service);
            tokio::pin!(connection);
            tokio::select! {
                result = &mut connection => result?,
                _ = drain.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await?;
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
            connection.await?;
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
    serve_connection_with_drain_timeout(
        io,
        server,
        peer,
        secure,
        connections,
        PROTOCOL_SNIFF_TIMEOUT,
    )
    .await
}

async fn serve_connection_with_drain_timeout<I>(
    mut io: I,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
    sniff_timeout: Duration,
) -> std::result::Result<(), BoxError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some((prefix, is_h2)) =
        sniff_protocol_prefix(&mut io, &connections.drain, sniff_timeout, false).await?
    else {
        return Ok(());
    };
    let prefixed = PrefixStream { prefix, inner: io };
    if is_h2 {
        serve_http2_ready(prefixed, server, peer, secure, connections).await
    } else {
        serve_http1_with_drain(prefixed, server, peer, secure, connections).await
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
    needs_flush: bool,
    eof_read: bool,
    shutdown_done: bool,
}

impl WsDirState {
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
    a: A,
    b: B,
    a_to_b: WsDirState,
    b_to_a: WsDirState,
    half_close: Option<Pin<Box<tokio::time::Sleep>>>,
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

        let burst_a = this.a_to_b.step(
            &mut this.a,
            &mut this.b,
            cx,
            &mut scratch,
            &mut half_close_armed,
        )?;
        let burst_b = this.b_to_a.step(
            &mut this.b,
            &mut this.a,
            cx,
            &mut scratch,
            &mut half_close_armed,
        )?;

        if this.a_to_b.shutdown_done && this.b_to_a.shutdown_done {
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
) -> std::io::Result<()> {
    WsRelay {
        a: downstream,
        b: upstream,
        a_to_b: WsDirState::default(),
        b_to_a: WsDirState::default(),
        half_close: None,
    }
    .await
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
    deadline: Option<Instant>,
) -> WafBodyRead {
    let mut buf = match existing_prefix {
        Some(prefix) => {
            if prefix.len() > max_bytes {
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
                    if buf.is_empty() && incoming.is_end_stream() && data.len() <= max_bytes {
                        let _ = body_slot.take();
                        return WafBodyRead::Complete(data);
                    }
                    buf.extend_from_slice(&data);
                    if buf.len() > max_bytes {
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
) -> Result<(), RouteError> {
    if engine.body_limit_action() != crate::waf::WafBodyLimitAction::Reject {
        return Ok(());
    }
    let host = request_host(request).unwrap_or(Cow::Borrowed(""));
    if engine.mode() == crate::waf::WafMode::On {
        crate::metrics::global()
            .total_waf_blocked
            .fetch_add(1, Ordering::Relaxed);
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
    dropped: AtomicBool,
}

impl UploadProgress {
    fn new(start_ms: u64, tracking: bool) -> Self {
        Self {
            last_ms: AtomicU64::new(start_ms),
            tracking: AtomicBool::new(tracking),
            eof_clean: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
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
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error.into()))),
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

pub struct UpstreamBody {
    body: Incoming,
    idle: Option<Duration>,
    progress: Option<Arc<UploadProgress>>,
    lease: Option<Box<crate::http1_pool::Lease>>,
    h2_permit: Option<Arc<crate::h2c_pool::H2StreamPermit>>,
    telemetry: Option<Box<(IpAddr, u64)>>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    last_activity_ms: u64,
    done: bool,
}

#[inline]
fn upload_finished(progress: Option<&Arc<UploadProgress>>) -> bool {
    progress.is_none_or(|state| state.is_finished_cleanly())
}

impl Drop for UpstreamBody {
    fn drop(&mut self) {
        if !self.done {
            if let Some(p) = self.h2_permit.take() {
                p.mark_discard();
            }
            if let Some(t) = self.telemetry.take()
                && t.1 > 0
            {
                crate::blocking_telemetry::global().record_tunnel_drop(t.0, t.1);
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
                if let Some(t) = &mut this.telemetry
                    && let Some(data) = frame.data_ref()
                {
                    t.1 = t.1.saturating_add(data.len() as u64);
                }
                if this.body.is_end_stream() {
                    this.done = true;
                    this.telemetry = None;
                    this.sleep = None;
                    this.h2_permit = None;
                    if let Some(lease) = this.lease.take()
                        && upload_finished(this.progress.as_ref())
                    {
                        lease.recycle();
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.done = true;
                this.sleep = None;
                this.lease = None;
                if let Some(p) = this.h2_permit.take() {
                    p.mark_discard();
                }
                Poll::Ready(Some(Err(BoxError::from(error))))
            }
            Poll::Ready(None) => {
                this.done = true;
                this.sleep = None;
                this.h2_permit = None;
                if let Some(lease) = this.lease.take()
                    && upload_finished(this.progress.as_ref())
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
) -> Body {
    if body.is_end_stream() {
        drop(body);
        drop(h2_permit);
        if let Some(lease) = lease.take()
            && upload_finished(progress.as_ref())
        {
            lease.recycle();
        }
        return Body::Empty;
    }
    Body::Upstream(UpstreamBody {
        body,
        idle,
        progress,
        lease,
        h2_permit,
        telemetry: telemetry_ip.map(|ip| Box::new((ip, 0))),
        sleep: None,
        last_activity_ms: 0,
        done: false,
    })
}

async fn file_response(
    request: &Request<Option<Incoming>>,
    files: Arc<crate::static_files::StaticFiles>,
    file: Arc<crate::static_files::CachedFile>,
    stripped_prefix: Option<&str>,
) -> Result<Response<Body>, RouteError> {
    use crate::static_files::FileReply;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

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
                    let mut opened = tokio::fs::File::from_std(opened);
                    let len = if let FileReply::Partial(range) = &reply {
                        if opened
                            .seek(std::io::SeekFrom::Start(range.start))
                            .await
                            .is_err()
                        {
                            return Err(RouteError::new(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "could not seek file\n",
                            ));
                        }
                        range.end - range.start
                    } else {
                        selected.length
                    };
                    let stream = ReaderStream::with_capacity(opened.take(len), 128 * 1024);
                    Body::Boxed(BodyExt::boxed(StreamBody::new(
                        stream.map(|chunk| chunk.map(Frame::data).map_err(BoxError::from)),
                    )))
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

fn configure_tls_cipher_suites(provider: &mut rustls::crypto::CryptoProvider, config: &Config) {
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
    for name in &config.tls_ciphers {
        if let Some(suite_id) = crate::config::parse_tls_cipher_suite_name(name)
            && let Some(supported) = find_suite(suite_id)
        {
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

fn site_can_fast_proxy(site: &Site, global_access_log: bool) -> bool {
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
            Action::RateLimit(_) | Action::Waf(_) => {
                if is_unconditional_matcher(&route.matcher) {
                    return false;
                }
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
    static HOP_HEADERS: [HeaderName; 7] = [
        HeaderName::from_static("keep-alive"),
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
    for (name, value) in &config.response_headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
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
        let vals_static: Vec<_> = r_static.headers().get_all("x-foo").iter().collect();
        let vals_slow: Vec<_> = r_slow.headers().get_all("x-foo").iter().collect();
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
                Duration::from_millis(60),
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
                Duration::from_millis(60),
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

        // 1) S3-style 403 with matching 16-hex request_id in header and XML body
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
        assert_eq!(req_id.len(), 16);
        assert!(req_id.chars().all(|c| c.is_ascii_hexdigit()));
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
}
