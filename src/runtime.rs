use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    acme::CertificateStore,
    cloudflare::Cloudflare,
    config::{Config, MetricsAddr, StreamMode},
    metrics,
    proxy_protocol::{self, Addresses},
    rate_limit::{PerIpGuard, PerIpLimit},
    server::{HttpTlsAcceptor, Server},
    stream::{
        BufferedStream, StreamProxy, configure_tcp_socket_with, is_resource_accept_error,
        is_transient_accept_error, read_sni,
    },
};

const INITIAL_TLS_PREFIX_CAP: usize = 2048;

#[derive(Clone, Default)]
pub(crate) struct Connections {
    pub drain: CancellationToken,
    pub h2_drain: CancellationToken,
    pub force: CancellationToken,
    pub tasks: TaskTracker,
    pub(crate) addresses: Option<Addresses>,
    pub(crate) admission: Option<Admission>,
    pub(crate) per_ip: Option<PerIpAdmission>,
    pub(crate) monitor: Option<Arc<crate::blocking_telemetry::TcpConnMonitor>>,
}

#[derive(Clone)]
pub(crate) struct PerIpAdmission {
    _guard: Arc<PerIpGuard>,
}

#[derive(Default)]
pub(crate) struct ConnectionLimit {
    active: AtomicUsize,
}

struct AdmissionGuard(Arc<ConnectionLimit>);

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct Admission {
    _guard: Arc<AdmissionGuard>,
}

impl ConnectionLimit {
    pub(crate) fn admit(self: &Arc<Self>, max: usize) -> Option<Admission> {
        let mut active = self.active.load(Ordering::Relaxed);
        loop {
            if active >= max {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => active = actual,
            }
        }
        Some(Admission {
            _guard: Arc::new(AdmissionGuard(self.clone())),
        })
    }
}

#[derive(Clone)]
enum Endpoint {
    Http(Arc<Server>),
    Tls(Arc<TlsEndpoint>),
    Stream(Arc<StreamProxy>),
}

#[derive(Default)]
struct TlsEndpoint {
    https: Option<HttpsEndpoint>,
    passthrough: Option<Arc<StreamProxy>>,
    terminate: Option<Arc<StreamProxy>>,
    tcp: Option<Arc<StreamProxy>>,
}

struct HttpsEndpoint {
    server: Arc<Server>,
    acceptor: HttpTlsAcceptor,
}

enum Inspection {
    Closed,
    Tcp,
    Tls(Option<String>),
}

enum TlsDispatch {
    Closed,
    HttpsDirect {
        server: Arc<Server>,
        acceptor: HttpTlsAcceptor,
    },
    HttpsBuffered {
        server: Arc<Server>,
        acceptor: HttpTlsAcceptor,
        prefix: Bytes,
    },
    Stream {
        proxy: Arc<StreamProxy>,
        route_index: usize,
        prefix: BytesMut,
        sni: Option<String>,
        handshake_budget: Option<Duration>,
    },
}

impl TlsEndpoint {
    async fn inspect(
        self: Arc<Self>,
        socket: &mut TcpStream,
        client_ip: IpAddr,
        drain: &CancellationToken,
        allow_tcp_fallback: bool,
    ) -> Result<TlsDispatch> {
        let client_ip = client_ip.to_canonical();
        let passthrough = self
            .passthrough
            .as_ref()
            .filter(|proxy| proxy.may_match_ip(client_ip));
        let terminate = self
            .terminate
            .as_ref()
            .filter(|proxy| proxy.may_match_ip(client_ip));
        let tcp = self
            .tcp
            .as_ref()
            .filter(|proxy| allow_tcp_fallback && proxy.may_match_ip(client_ip));
        if passthrough.is_none() && terminate.is_none() && tcp.is_none() {
            return Ok(match &self.https {
                Some(https) => TlsDispatch::HttpsDirect {
                    server: https.server.clone(),
                    acceptor: https.acceptor.clone(),
                },
                None => TlsDispatch::Closed,
            });
        }
        let (handshake_timeout, limit) = [passthrough, terminate, tcp]
            .into_iter()
            .flatten()
            .map(|proxy| proxy.handshake_settings())
            .reduce(|(max_timeout, max_limit), (timeout, limit)| {
                (max_timeout.max(timeout), max_limit.max(limit))
            })
            .unwrap_or((Duration::from_secs(10), 16384));
        let handshake_started = Instant::now();
        let mut prefix = BytesMut::new();
        let mut started_tls = false;
        let inspect = async {
            let mut first = [0];
            let count = socket.peek(&mut first).await?;
            if count == 0 {
                return Ok::<_, anyhow::Error>(Inspection::Closed);
            }
            if first[0] != 22 {
                return Ok(Inspection::Tcp);
            }
            prefix.reserve(limit.min(INITIAL_TLS_PREFIX_CAP));
            while prefix.len() < 3 {
                let remaining = 3 - prefix.len();
                let read = socket.read_buf(&mut (&mut prefix).limit(remaining)).await?;
                if read == 0 {
                    return Ok(Inspection::Tcp);
                }
            }
            if prefix[1] != 3 || prefix[2] > 4 {
                return Ok(Inspection::Tcp);
            }
            started_tls = true;
            Ok(Inspection::Tls(read_sni(socket, &mut prefix, limit).await?))
        };
        let sni = match tokio::select! {
            biased;
            _ = drain.cancelled() => return Ok(TlsDispatch::Closed),
            result = timeout(handshake_timeout, inspect) => result,
        } {
            Ok(Ok(Inspection::Closed)) => return Ok(TlsDispatch::Closed),
            Ok(Ok(Inspection::Tcp)) => {
                if let Some(proxy) = tcp
                    && let Some(route_index) = proxy.route_index(None, Some(client_ip))
                {
                    return Ok(TlsDispatch::Stream {
                        proxy: proxy.clone(),
                        route_index,
                        prefix,
                        sni: None,
                        handshake_budget: None,
                    });
                }
                if let Some(https) = &self.https
                    && https.server.http1_profile() == crate::config::Http1Profile::Nginx
                {
                    return Ok(if prefix.is_empty() {
                        TlsDispatch::HttpsDirect {
                            server: https.server.clone(),
                            acceptor: https.acceptor.clone(),
                        }
                    } else {
                        TlsDispatch::HttpsBuffered {
                            server: https.server.clone(),
                            acceptor: https.acceptor.clone(),
                            prefix: prefix.freeze(),
                        }
                    });
                }
                return Ok(TlsDispatch::Closed);
            }
            Ok(Ok(Inspection::Tls(sni))) => sni,
            Err(_) if !started_tls => {
                return Ok(Self::tcp_fallback_dispatch(tcp, prefix, client_ip));
            }
            Err(error) => {
                if let Some(proxy) = terminate {
                    let peer_addr = socket
                        .peer_addr()
                        .ok()
                        .map(|a| SocketAddr::new(client_ip, a.port()));
                    proxy.record_peek_timeout(peer_addr, Some(client_ip), None, &prefix);
                }
                return Err(error).context("timed out reading TLS ClientHello");
            }
            Ok(Err(error)) => {
                if let Some(proxy) = terminate {
                    let peer_addr = socket
                        .peer_addr()
                        .ok()
                        .map(|a| SocketAddr::new(client_ip, a.port()));
                    proxy.record_peek_failure(peer_addr, Some(client_ip), None, &prefix, &error);
                }
                return Err(error);
            }
        };
        let name = sni.as_deref();
        let passthrough = passthrough.and_then(|proxy| {
            proxy
                .route_index(name, Some(client_ip))
                .map(|route_index| (proxy, route_index, proxy.route_specificity(route_index)))
        });
        let terminate = terminate.and_then(|proxy| {
            proxy
                .route_index(name, Some(client_ip))
                .map(|route_index| (proxy, route_index, proxy.route_specificity(route_index)))
        });
        let best_stream = match (passthrough, terminate) {
            (Some(p), Some(t)) => {
                if t.2 > p.2 {
                    Some(t)
                } else {
                    Some(p)
                }
            }
            (Some(p), None) => Some(p),
            (None, Some(t)) => Some(t),
            (None, None) => None,
        };
        let https = self.https.as_ref().and_then(|https| match name {
            Some(sni) => https
                .server
                .tls_sni_specificity(sni)
                .map(|priority| (https, priority << 1)),
            // Allow SNI-less TLS clients (e.g., IP-literal certificates) to reach HTTPS
            // unless an explicit TLS stream `*` fallback takes precedence.
            None => Some((https, 0)),
        });
        match (https, best_stream) {
            (Some((https, priority)), route)
                if route.is_none_or(|(_, _, specificity)| priority > specificity) =>
            {
                Ok(TlsDispatch::HttpsBuffered {
                    server: https.server.clone(),
                    acceptor: https.acceptor.clone(),
                    prefix: prefix.freeze(),
                })
            }
            (_, Some((proxy, route_index, _))) => {
                let remaining = proxy
                    .handshake_settings()
                    .0
                    .saturating_sub(handshake_started.elapsed());
                Ok(TlsDispatch::Stream {
                    proxy: proxy.clone(),
                    route_index,
                    prefix,
                    sni,
                    handshake_budget: Some(remaining),
                })
            }
            _ => Ok(Self::tcp_fallback_dispatch(tcp, prefix, client_ip)),
        }
    }

    fn tcp_fallback_dispatch(
        tcp: Option<&Arc<StreamProxy>>,
        prefix: BytesMut,
        client_ip: IpAddr,
    ) -> TlsDispatch {
        if let Some(proxy) = tcp
            && let Some(route_index) = proxy.route_index(None, Some(client_ip))
        {
            return TlsDispatch::Stream {
                proxy: proxy.clone(),
                route_index,
                prefix,
                sni: None,
                handshake_budget: None,
            };
        }
        TlsDispatch::Closed
    }
}

#[derive(Clone)]
struct ListenerEndpoint {
    handler: Endpoint,
    trusted: Option<Arc<crate::config::ProxyTrust>>,
    trusted_proxies: Option<Arc<crate::ip_set::IpSet>>,
    max_connections: usize,
    max_connections_per_ip: usize,
}

#[inline]
fn is_trusted_proxy(trusted_proxies: Option<&crate::ip_set::IpSet>, ip: IpAddr) -> bool {
    trusted_proxies.is_some_and(|set| set.contains(ip))
}

type Endpoints = HashMap<SocketAddr, ListenerEndpoint>;

struct ListenerGroup {
    stop: CancellationToken,
    tracker: TaskTracker,
    stream: bool,
    listeners: Vec<Arc<TcpListener>>,
}

struct UdpListenerGroup {
    stop: CancellationToken,
    tracker: TaskTracker,
    socket: Arc<tokio::net::UdpSocket>,
    endpoint_tx: watch::Sender<Arc<crate::udp_proxy::UdpPortEndpoint>>,
    last_endpoint: Arc<crate::udp_proxy::UdpPortEndpoint>,
}

fn metrics_addrs_equivalent(a: &MetricsAddr, b: &MetricsAddr) -> bool {
    match (a, b) {
        (MetricsAddr::Tcp(x), MetricsAddr::Tcp(y)) => x == y,
        #[cfg(unix)]
        (MetricsAddr::Unix(x), MetricsAddr::Unix(y)) => {
            metrics::canonicalize_unix_metrics_path(x) == metrics::canonicalize_unix_metrics_path(y)
        }
        #[cfg(unix)]
        _ => false,
    }
}

#[cfg(unix)]
fn encode_inherited_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            ',' => out.push_str("%2C"),
            '=' => out.push_str("%3D"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(unix)]
fn decode_inherited_path(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

enum BoundMetricsListener {
    Tcp(Arc<TcpListener>),
    #[cfg(unix)]
    Unix(Arc<tokio::net::UnixListener>),
}

enum InheritedMetricsListener {
    Tcp(SocketAddr, std::net::TcpListener),
    #[cfg(unix)]
    Unix(PathBuf, std::os::unix::net::UnixListener),
}

impl InheritedMetricsListener {
    fn matches(&self, target: &MetricsAddr) -> bool {
        match (self, target) {
            (Self::Tcp(addr, _), MetricsAddr::Tcp(target_addr)) => addr == target_addr,
            #[cfg(unix)]
            (Self::Unix(path, _), MetricsAddr::Unix(target_path)) => {
                metrics::canonicalize_unix_metrics_path(path)
                    == metrics::canonicalize_unix_metrics_path(target_path)
            }
            #[cfg(unix)]
            _ => false,
        }
    }

    fn into_pending(self) -> Result<PendingMetricsListener> {
        match self {
            Self::Tcp(addr, std_listener) => {
                let listener = TcpListener::from_std(std_listener).with_context(|| {
                    format!("failed to adopt inherited metrics listener on {addr}")
                })?;
                Ok(PendingMetricsListener::new_tcp(
                    addr,
                    BoundMetricsListener::Tcp(Arc::new(listener)),
                ))
            }
            #[cfg(unix)]
            Self::Unix(path, std_listener) => {
                use std::os::unix::fs::MetadataExt;
                let listener =
                    tokio::net::UnixListener::from_std(std_listener).with_context(|| {
                        format!(
                            "failed to adopt inherited Unix metrics listener on {}",
                            path.display()
                        )
                    })?;
                let socket_id = std::fs::symlink_metadata(&path)
                    .ok()
                    .map(|meta| (meta.dev(), meta.ino()));
                Ok(PendingMetricsListener::new_unix(
                    path,
                    BoundMetricsListener::Unix(Arc::new(listener)),
                    socket_id,
                    false,
                ))
            }
        }
    }
}

struct PendingMetricsListener {
    address: MetricsAddr,
    listener: Option<BoundMetricsListener>,
    #[cfg(unix)]
    socket_id: Option<metrics::UnixSocketIdentity>,
    #[cfg(unix)]
    unlink_on_drop: bool,
}

impl PendingMetricsListener {
    fn new_tcp(addr: SocketAddr, listener: BoundMetricsListener) -> Self {
        Self {
            address: MetricsAddr::Tcp(addr),
            listener: Some(listener),
            #[cfg(unix)]
            socket_id: None,
            #[cfg(unix)]
            unlink_on_drop: false,
        }
    }

    #[cfg(unix)]
    fn new_unix(
        path: PathBuf,
        listener: BoundMetricsListener,
        socket_id: Option<metrics::UnixSocketIdentity>,
        unlink_on_drop: bool,
    ) -> Self {
        Self {
            address: MetricsAddr::Unix(path),
            listener: Some(listener),
            socket_id,
            unlink_on_drop,
        }
    }

    #[cfg(unix)]
    fn into_parts(
        mut self,
    ) -> (
        MetricsAddr,
        BoundMetricsListener,
        Option<metrics::UnixSocketIdentity>,
    ) {
        self.unlink_on_drop = false;
        let listener = self
            .listener
            .take()
            .expect("pending metrics listener present");
        (self.address.clone(), listener, self.socket_id)
    }

    #[cfg(not(unix))]
    fn into_parts(mut self) -> (MetricsAddr, BoundMetricsListener) {
        let listener = self
            .listener
            .take()
            .expect("pending metrics listener present");
        (self.address.clone(), listener)
    }
}

impl Drop for PendingMetricsListener {
    fn drop(&mut self) {
        self.listener = None;
        #[cfg(unix)]
        if self.unlink_on_drop
            && let MetricsAddr::Unix(path) = &self.address
        {
            metrics::cleanup_unix_metrics_socket(path, self.socket_id);
        }
    }
}

async fn bind_metrics_listener(
    address: &MetricsAddr,
    freebind: bool,
) -> Result<PendingMetricsListener> {
    match address {
        MetricsAddr::Tcp(addr) => {
            let listener = crate::stream::bind_listener_with_freebind(*addr, false, freebind)
                .await
                .with_context(|| format!("could not bind metrics listener on {addr}"))?;
            Ok(PendingMetricsListener::new_tcp(
                *addr,
                BoundMetricsListener::Tcp(Arc::new(listener)),
            ))
        }
        #[cfg(unix)]
        MetricsAddr::Unix(path) => {
            let (listener, socket_id) = metrics::bind_unix_metrics_listener(path)?;
            Ok(PendingMetricsListener::new_unix(
                path.clone(),
                BoundMetricsListener::Unix(Arc::new(listener)),
                Some(socket_id),
                true,
            ))
        }
    }
}

struct MetricsListenerGroup {
    address: MetricsAddr,
    stop: CancellationToken,
    tracker: TaskTracker,
    listener: BoundMetricsListener,
    #[cfg(unix)]
    socket_id: Option<metrics::UnixSocketIdentity>,
}

impl MetricsListenerGroup {
    async fn stop_and_cleanup(self) {
        let Self {
            address,
            stop,
            tracker,
            listener,
            #[cfg(unix)]
            socket_id,
        } = self;
        stop.cancel();
        tracker.wait().await;
        drop(listener);
        #[cfg(unix)]
        if let MetricsAddr::Unix(path) = address {
            metrics::cleanup_unix_metrics_socket(&path, socket_id);
        }
    }
}

pub struct Runtime {
    endpoints: watch::Sender<Endpoints>,
    listeners: HashMap<SocketAddr, ListenerGroup>,
    udp_listeners: HashMap<SocketAddr, UdpListenerGroup>,
    metrics_listener: Option<MetricsListenerGroup>,
    inherited_listeners: HashMap<SocketAddr, Vec<std::net::TcpListener>>,
    inherited_udp_listeners: HashMap<SocketAddr, std::net::UdpSocket>,
    inherited_metrics: Option<InheritedMetricsListener>,
    workers: JoinSet<Result<()>>,
    generation: CancellationToken,
    renewals: CancellationToken,
    cert_store: Option<Arc<CertificateStore>>,
    local_pki: Option<Arc<crate::local_pki::LocalPki>>,
    had_l4_certs: bool,
    connections: Connections,
    limit: Arc<ConnectionLimit>,
    per_ip_limit: Arc<PerIpLimit>,
    udp_dns_cache: Arc<crate::stream::DnsCache>,
    last_max_stream_workers: usize,
    upgrade_binary: Option<PathBuf>,
    freebind: bool,
    #[cfg(unix)]
    pending_drain_status_fd: Mutex<Option<std::os::unix::io::OwnedFd>>,
}

static UPGRADE_READY_SIGNALED: AtomicBool = AtomicBool::new(false);
static INHERITED_FDS_CONSUMED: AtomicBool = AtomicBool::new(false);
static DRAIN_STATUS_FD_CONSUMED: AtomicBool = AtomicBool::new(false);

pub fn monotonic_usec() -> u64 {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: zero-initialized timespec populated by POSIX clock_gettime(CLOCK_MONOTONIC).
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) } == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ts.tv_nsec as u64) / 1000);
        }
    }
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// Sends a systemd `sd_notify` status datagram to `$NOTIFY_SOCKET` (supports both
/// filesystem paths and Linux `@...` abstract sockets). No-op when `$NOTIFY_SOCKET` is unset.
pub fn sd_notify(state: &str) {
    #[cfg(unix)]
    {
        let Some(socket_os) = std::env::var_os("NOTIFY_SOCKET") else {
            return;
        };
        send_sd_notify_to(&socket_os, state);
    }
    #[cfg(not(unix))]
    let _ = state;
}

#[cfg(unix)]
fn send_sd_notify_to(socket_os: &std::ffi::OsStr, state: &str) {
    use std::os::unix::ffi::OsStrExt;
    let bytes = socket_os.as_bytes();
    if bytes.is_empty() {
        return;
    }
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let send_res = if bytes[0] == b'@' {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::linux::net::SocketAddrExt;
            match std::os::unix::net::SocketAddr::from_abstract_name(&bytes[1..]) {
                Ok(addr) => sock.send_to_addr(state.as_bytes(), &addr),
                Err(err) => Err(err),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = &sock;
            return;
        }
    } else {
        sock.send_to(state.as_bytes(), Path::new(socket_os))
    };
    if let Err(error) = send_res {
        tracing::debug!(%error, "sd_notify failed");
    }
}

fn resolve_upgrade_executable(configured: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = configured {
        return Ok(path.to_path_buf());
    }
    if let Some(arg0) = std::env::args_os().next() {
        let arg0_path = PathBuf::from(&arg0);
        if arg0_path.components().count() > 1 {
            if arg0_path.is_absolute() {
                return Ok(arg0_path);
            }
            if let Ok(cwd) = std::env::current_dir() {
                return Ok(cwd.join(arg0_path));
            }
            return Ok(arg0_path);
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(&arg0);
                #[cfg(unix)]
                let is_exec = {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::metadata(&candidate)
                        .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                };
                #[cfg(not(unix))]
                let is_exec = candidate.is_file();
                if is_exec {
                    return Ok(candidate);
                }
            }
        }
    }
    std::env::current_exe().context("could not resolve current executable path")
}

impl Runtime {
    pub fn new() -> Self {
        let (inherited_listeners, inherited_udp_listeners, inherited_metrics) =
            adopt_inherited_fds_from_env();
        start_drain_status_reader_from_env();
        Self {
            endpoints: watch::channel(HashMap::new()).0,
            listeners: HashMap::new(),
            udp_listeners: HashMap::new(),
            metrics_listener: None,
            inherited_listeners,
            inherited_udp_listeners,
            inherited_metrics,
            workers: JoinSet::new(),
            generation: CancellationToken::new(),
            renewals: CancellationToken::new(),
            cert_store: None,
            local_pki: None,
            had_l4_certs: false,
            connections: Connections::default(),
            limit: Arc::default(),
            per_ip_limit: Arc::new(PerIpLimit::new()),
            udp_dns_cache: Arc::default(),
            last_max_stream_workers: usize::MAX,
            upgrade_binary: None,
            freebind: false,
            #[cfg(unix)]
            pending_drain_status_fd: Mutex::new(None),
        }
    }

    /// Signals a parent Raddy process during a `SIGUSR2` binary upgrade that the new
    /// process has adopted listeners and is ready to accept traffic.
    pub fn signal_upgrade_ready() {
        #[cfg(unix)]
        {
            use std::os::unix::io::FromRawFd;
            if UPGRADE_READY_SIGNALED.swap(true, Ordering::AcqRel) {
                return;
            }
            let Ok(raw) = std::env::var("RADDY_UPGRADE_READY_FD") else {
                return;
            };
            let Ok(fd) = raw.trim().parse::<libc::c_int>() else {
                return;
            };
            if fd <= 2 {
                return;
            }
            // SAFETY: parent passed this freshly created pipe write FD specifically for us.
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            use std::io::Write as _;
            let _ = file.write_all(b"OK\n");
            let _ = file.flush();
            drop(file);
            tracing::info!("signaled SIGUSR2 upgrade readiness to parent process");
        }
    }

    /// Spawns a replacement Raddy binary inheriting all active listening sockets and waits
    /// up to `ready_timeout` for it to signal readiness. If the child fails, times out, or
    /// this future is cancelled (e.g. `SIGINT`/`SIGTERM` mid-upgrade), kills the child and
    /// cleans up all FDs while keeping this process serving uninterrupted.
    #[cfg(unix)]
    pub async fn spawn_upgrade(&self, ready_timeout: Duration) -> Result<()> {
        use std::os::unix::io::{AsRawFd, OwnedFd};
        use std::os::unix::process::CommandExt as _;

        let exe = resolve_upgrade_executable(self.upgrade_binary.as_deref())?;
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

        // Duplicate all active listener FDs atomically with FD_CLOEXEC set in the parent;
        // FD_CLOEXEC is cleared only inside `pre_exec` in the child so concurrent subprocesses
        // (e.g. bridge_probe) can never inherit listener or upgrade pipe FDs.
        let mut dup_fds: Vec<OwnedFd> = Vec::new();
        let mut fd_specs: Vec<String> = Vec::new();
        for (&addr, group) in &self.listeners {
            for listener in &group.listeners {
                let dup_fd = dup_cloexec(listener.as_raw_fd())
                    .with_context(|| format!("dup failed for listener {addr}"))?;
                fd_specs.push(format!("{addr}={}", dup_fd.as_raw_fd()));
                dup_fds.push(dup_fd);
            }
        }
        for (&addr, group) in &self.udp_listeners {
            let dup_fd = dup_cloexec(group.socket.as_raw_fd())
                .with_context(|| format!("dup failed for UDP listener {addr}"))?;
            fd_specs.push(format!("udp:{addr}={}", dup_fd.as_raw_fd()));
            dup_fds.push(dup_fd);
        }
        if let Some(metrics_group) = &self.metrics_listener {
            match (&metrics_group.address, &metrics_group.listener) {
                (MetricsAddr::Tcp(addr), BoundMetricsListener::Tcp(listener)) => {
                    let dup_fd = dup_cloexec(listener.as_raw_fd())
                        .with_context(|| format!("dup failed for metrics listener {addr}"))?;
                    fd_specs.push(format!("metrics:{addr}={}", dup_fd.as_raw_fd()));
                    dup_fds.push(dup_fd);
                }
                #[cfg(unix)]
                (MetricsAddr::Unix(path), BoundMetricsListener::Unix(listener)) => {
                    if let Some(path_str) = path.to_str() {
                        let dup_fd = dup_cloexec(listener.as_raw_fd()).with_context(|| {
                            format!("dup failed for Unix metrics listener {}", path.display())
                        })?;
                        let encoded = encode_inherited_path(path_str);
                        fd_specs.push(format!("metrics-unix:{encoded}={}", dup_fd.as_raw_fd()));
                        dup_fds.push(dup_fd);
                    }
                }
                #[cfg(unix)]
                _ => {}
            }
        }

        // Create readiness pipe (parent reads, child writes) and drain status pipe
        // (child reads, draining parent writes), both with atomic FD_CLOEXEC.
        let (read_owned, write_owned) =
            create_cloexec_pipe().context("failed to create upgrade readiness pipe")?;
        let (drain_read_owned, drain_write_owned) =
            create_cloexec_pipe().context("failed to create upgrade drain status pipe")?;

        let write_fd = write_owned.as_raw_fd();
        let drain_read_fd = drain_read_owned.as_raw_fd();
        let joined_specs = fd_specs.join(",");
        let manifest_pipe = if joined_specs.len() > 32 * 1024 {
            Some(
                create_cloexec_pipe()
                    .context("failed to create inherited FD manifest pipe for SIGUSR2 upgrade")?,
            )
        } else {
            None
        };
        let mut inherit_fds: Vec<libc::c_int> = Vec::with_capacity(dup_fds.len() + 3);
        inherit_fds.extend(dup_fds.iter().map(AsRawFd::as_raw_fd));
        inherit_fds.push(write_fd);
        inherit_fds.push(drain_read_fd);
        if let Some((ref m_read, _)) = manifest_pipe {
            inherit_fds.push(m_read.as_raw_fd());
        }

        let mut std_cmd = std::process::Command::new(&exe);
        std_cmd
            .args(&args)
            .env("RADDY_UPGRADE_READY_FD", write_fd.to_string())
            .env("RADDY_DRAIN_STATUS_FD", drain_read_fd.to_string());
        if let Some((ref m_read, _)) = manifest_pipe {
            std_cmd
                .env_remove("RADDY_INHERITED_FDS")
                .env("RADDY_INHERITED_FDS_FD", m_read.as_raw_fd().to_string());
        } else {
            std_cmd
                .env_remove("RADDY_INHERITED_FDS_FD")
                .env("RADDY_INHERITED_FDS", &joined_specs);
        }
        // SAFETY: runs between fork and exec in the child process and invokes only
        // async-signal-safe `libc::fcntl` on pre-allocated `inherit_fds`.
        unsafe {
            std_cmd.pre_exec(move || {
                for &fd in &inherit_fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child_res = tokio::process::Command::from(std_cmd).spawn();
        // Close parent copies of inherited FDs and child pipe ends immediately so EOF on
        // `read_owned` is observed promptly if the child exits before signaling readiness.
        drop(dup_fds);
        drop(write_owned);
        drop(drain_read_owned);
        if let Some((m_read, m_write)) = manifest_pipe {
            drop(m_read);
            if child_res.is_ok() {
                let bytes = joined_specs.into_bytes();
                std::thread::spawn(move || {
                    use std::io::Write as _;
                    let mut f = std::fs::File::from(m_write);
                    let _ = f.write_all(&bytes);
                });
            }
        }

        let child = child_res
            .with_context(|| format!("failed to spawn replacement binary {}", exe.display()))?;
        let child_pid = child.id().unwrap_or(0);
        let mut child_guard = UpgradeChildGuard::new(child);
        tracing::info!(pid = child_pid, exe = %exe.display(), "spawned replacement process for SIGUSR2 upgrade");

        let ready_rx = tokio::net::unix::pipe::Receiver::from_owned_fd(read_owned)
            .context("failed to register upgrade readiness pipe with tokio")?;
        let read_fut = async {
            let mut buf = Vec::with_capacity(16);
            ready_rx.take(64).read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        };

        match timeout(ready_timeout, read_fut).await {
            Ok(Ok(bytes)) if bytes.starts_with(b"OK") => {
                child_guard.disarm();
                tracing::info!(pid = child_pid, "replacement process signaled readiness");
                if let Ok(mut guard) = self.pending_drain_status_fd.lock() {
                    *guard = Some(drain_write_owned);
                }
                sd_notify(&format!("MAINPID={child_pid}\nREADY=1"));
                Ok(())
            }
            Ok(Ok(_)) => {
                drop(drain_write_owned);
                let status = child_guard.try_wait();
                child_guard.kill_and_wait().await;
                anyhow::bail!(
                    "replacement process (pid {child_pid}) exited without readiness signal (status={status:?}); keeping current process active"
                );
            }
            Ok(Err(error)) => {
                drop(drain_write_owned);
                child_guard.kill_and_wait().await;
                Err(error).context("error reading upgrade readiness pipe; rolled back")
            }
            Err(_) => {
                drop(drain_write_owned);
                child_guard.kill_and_wait().await;
                anyhow::bail!(
                    "replacement process (pid {child_pid}) did not become ready within {}s; killed and rolled back",
                    ready_timeout.as_secs()
                );
            }
        }
    }

    /// Stops accepting new connections (transferring traffic cleanly to the upgraded process),
    /// triggers HTTP/2 GOAWAY + fast-path HTTP/1 close immediately via `h2_drain`, and allows
    /// existing tunnels to finish up to `max_drain` unless `force_signal` arrives.
    pub async fn drain_for_upgrade(
        mut self,
        max_drain: Duration,
        force_signal: impl std::future::Future<Output = ()>,
    ) {
        for group in self.listeners.values() {
            group.stop.cancel();
        }
        for group in self.udp_listeners.values() {
            group.stop.cancel();
        }
        if let Some(metrics_group) = self.metrics_listener.take() {
            // Do NOT unlink a Unix metrics socket during SIGUSR2 upgrade drain:
            // the replacement process inherited the listening FD on that path.
            metrics_group.stop.cancel();
            metrics_group.tracker.wait().await;
        }
        self.renewals.cancel();
        self.generation.cancel();
        self.connections.h2_drain.cancel();
        while let Some(result) = self.workers.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "listener failed during upgrade drain"),
                Err(error) => tracing::warn!(%error, "listener task failed during upgrade drain"),
            }
        }
        // Release all listening socket FDs held in this process so only the child holds them.
        self.listeners.clear();
        self.udp_listeners.clear();
        self.connections.tasks.close();

        let remaining = self.connections.tasks.len();
        metrics::global()
            .draining_connections
            .store(remaining as i64, Ordering::Relaxed);
        #[cfg(unix)]
        let mut drain_status_file = self
            .pending_drain_status_fd
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .map(std::fs::File::from);
        #[cfg(unix)]
        if let Some(file) = drain_status_file.as_mut() {
            use std::io::Write as _;
            let _ = writeln!(file, "{remaining}");
        }
        tracing::info!(
            remaining,
            max_drain_secs = max_drain.as_secs(),
            "old process stopped accepting; draining existing tunnels"
        );

        let drain_tasks = self.connections.tasks.clone();
        #[cfg(unix)]
        let monitor_file = Arc::new(Mutex::new(drain_status_file));
        #[cfg(unix)]
        let monitor_file_task = Arc::clone(&monitor_file);
        let monitor = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tick.tick().await;
                let left = drain_tasks.len();
                metrics::global()
                    .draining_connections
                    .store(left as i64, Ordering::Relaxed);
                #[cfg(unix)]
                if let Ok(mut guard) = monitor_file_task.lock()
                    && let Some(file) = guard.as_mut()
                {
                    use std::io::Write as _;
                    if writeln!(file, "{left}").is_err() {
                        *guard = None;
                    }
                }
                if left == 0 {
                    break;
                }
            }
        });

        let forced = tokio::select! {
            biased;
            _ = self.connections.tasks.wait() => false,
            _ = force_signal => {
                tracing::warn!(
                    remaining = self.connections.tasks.len(),
                    "termination signal received during upgrade drain; forcing close"
                );
                true
            }
            _ = sleep(max_drain) => {
                tracing::warn!(
                    remaining = self.connections.tasks.len(),
                    "upgrade drain timeout elapsed; closing remaining tunnels"
                );
                true
            }
        };
        monitor.abort();
        if forced {
            self.connections.drain.cancel();
            self.connections.force.cancel();
            let _ = timeout(Duration::from_secs(5), self.connections.tasks.wait()).await;
        }
        #[cfg(unix)]
        if let Ok(mut guard) = monitor_file.lock()
            && let Some(mut file) = guard.take()
        {
            use std::io::Write as _;
            let _ = writeln!(file, "0");
        }
        metrics::global()
            .draining_connections
            .store(0, Ordering::Relaxed);
    }

    pub async fn apply(&mut self, config: Config) -> Result<()> {
        let blocking_telemetry_cfg = config.blocking_telemetry.clone();
        let client_reports_cfg = config.client_reports.clone();
        let packet_shaping_enabled = config.packet_shaping.enabled;
        let probe_detector_cfg = config.probe_detector.clone();
        let upgrade_binary = config.upgrade_binary.clone();
        let freebind = config.freebind;
        let metrics_addr_implicit = config.metrics_addr_implicit;
        let terminate_tls_config = config
            .streams
            .iter()
            .any(|stream| stream.mode == StreamMode::TlsTerminate)
            .then(|| config.clone());
        let local_pki_config = config.has_tls_internal().then(|| config.clone());
        let tcp_keepalive = config.tcp_keepalive;
        let (
            max_connections,
            max_connections_per_ip,
            metrics_addr,
            http,
            https_listeners,
            has_stream_acme,
            addresses,
            trusted,
            global_trusted_proxies,
            mut stream_ports,
            udp_ports,
            terminate_streams,
            shaping_policy,
            http_server,
            cloudflare,
            store_config,
        ) = tokio::task::spawn_blocking(move || -> Result<_> {
            config.validate()?;
            let shaping_policy = config
                .packet_shaping
                .enabled
                .then(|| config.packet_shaping.compile().map(Arc::new))
                .transpose()?;
            let max_connections = config.max_connections;
            let max_connections_per_ip = config.max_connections_per_ip;
            let metrics_addr = config.metrics_addr.clone();
            let http = config.needs_http_listener().then_some(config.http_addr);
            let https_listeners = config.https_listeners();
            let has_stream_acme = config.has_stream_acme();
            let mut addresses = BTreeMap::new();
            for address in config
                .streams
                .iter()
                .filter(|stream| !stream.mode.is_udp())
                .map(|stream| stream.listen)
            {
                addresses.insert(address, true);
            }
            for address in http.into_iter().chain(https_listeners.iter().copied()) {
                addresses.entry(address).or_insert(false);
            }

            let trusted: HashMap<_, _> = config
                .proxy_protocol_networks()?
                .into_iter()
                .map(|(port, policy)| (port, Arc::new(policy)))
                .collect();
            let mut stream_ports: HashMap<SocketAddr, TlsEndpoint> = HashMap::new();
            let mut raw_udp_ports: BTreeMap<SocketAddr, crate::udp_proxy::UdpPortEndpoint> =
                BTreeMap::new();
            let mut terminate_streams = Vec::new();
            for stream in &config.streams {
                match stream.mode {
                    StreamMode::Tcp => {
                        let proxy = Arc::new(StreamProxy::try_new_with_keepalive(
                            stream.clone(),
                            config.tcp_keepalive,
                        )?);
                        stream_ports.entry(stream.listen).or_default().tcp = Some(proxy);
                    }
                    StreamMode::TlsPassthrough => {
                        let proxy = Arc::new(StreamProxy::try_new_with_keepalive(
                            stream.clone(),
                            config.tcp_keepalive,
                        )?);
                        stream_ports.entry(stream.listen).or_default().passthrough = Some(proxy);
                    }
                    StreamMode::TlsTerminate => {
                        terminate_streams.push(stream.clone());
                    }
                    StreamMode::Udp => {
                        let table =
                            Arc::new(crate::udp_proxy::UdpRouteTable::try_new(stream.clone())?);
                        raw_udp_ports.entry(stream.listen).or_default().udp = Some(table);
                    }
                    StreamMode::QuicPassthrough => {
                        let table =
                            Arc::new(crate::udp_proxy::UdpRouteTable::try_new(stream.clone())?);
                        raw_udp_ports.entry(stream.listen).or_default().quic = Some(table);
                    }
                }
            }
            let udp_ports: BTreeMap<SocketAddr, Arc<crate::udp_proxy::UdpPortEndpoint>> =
                raw_udp_ports
                    .into_iter()
                    .map(|(addr, mut ep)| {
                        ep.max_connections = max_connections;
                        ep.max_connections_per_ip = max_connections_per_ip;
                        (addr, Arc::new(ep))
                    })
                    .collect();

            let cloudflare = (!config.cloudflare.api_token.is_empty() && config.has_any_acme())
                .then(|| -> Result<_> {
                    Ok(Arc::new(Cloudflare::new(config.cloudflare_config()?)?))
                })
                .transpose()?;
            let (http_server, global_trusted_proxies, store_config) = if http.is_some() {
                let server = Arc::new(Server::new(config)?);
                let trusted_proxies = (max_connections_per_ip > 0)
                    .then(|| server.trusted_proxies())
                    .flatten();
                let cfg_arc = server.config().clone();
                (Some(server), trusted_proxies, Some(cfg_arc))
            } else {
                let trusted_proxies = (max_connections_per_ip > 0)
                    .then(|| config.compile_trusted_proxies())
                    .transpose()?
                    .flatten()
                    .map(Arc::new);
                let cfg_arc = has_stream_acme.then(|| Arc::new(config));
                (None, trusted_proxies, cfg_arc)
            };

            Ok((
                max_connections,
                max_connections_per_ip,
                metrics_addr,
                http,
                https_listeners,
                has_stream_acme,
                addresses,
                trusted,
                global_trusted_proxies,
                stream_ports,
                udp_ports,
                terminate_streams,
                shaping_policy,
                http_server,
                cloudflare,
                store_config,
            ))
        })
        .await??;

        // Guard the new generation token so any error or cancellation during provisioning
        // automatically cancels background tasks (such as HandshakeLog) started on it.
        let generation = CancellationToken::new();
        let generation_guard = generation.clone().drop_guard();

        let mut endpoints = HashMap::new();
        let mut health = None;
        let mut new_cert_store = None;
        let mut renewals_paused = false;

        let next_local_pki = if let Some(pki_cfg) = &local_pki_config {
            if let Some(existing) = self
                .local_pki
                .as_ref()
                .filter(|p| p.matches_config(pki_cfg))
            {
                Some(existing.clone())
            } else {
                Some(crate::local_pki::LocalPki::load_or_init(pki_cfg).await?)
            }
        } else {
            None
        };

        // Pre-load static PEM and local PKI L4 certificates BEFORE pausing previous
        // generation's ACME renewals so any L4 static/internal cert failure cannot leave
        // active ACME renewals halted (H-02).
        let mut l4_cert_expiries: BTreeMap<String, i64> = BTreeMap::new();
        let mut l4_static_expiries: Vec<(String, i64)> = Vec::new();
        let mut l4_internal_resolvers: Vec<Arc<crate::local_pki::InternalStreamCertResolver>> =
            Vec::new();
        type PreparedTerminateStream = (
            crate::config::StreamConfig,
            Option<Arc<crate::acme::StaticCertResolver>>,
            Option<Arc<crate::local_pki::InternalStreamCertResolver>>,
        );
        let mut prepared_terminate_streams: Vec<PreparedTerminateStream> =
            Vec::with_capacity(terminate_streams.len());
        if terminate_tls_config.is_some() {
            for stream in terminate_streams {
                let static_certs = if stream.certificates.is_empty() {
                    None
                } else {
                    let hosts: Vec<String> = if stream.tls_internal {
                        Vec::new()
                    } else {
                        stream
                            .routes
                            .iter()
                            .filter(|r| !stream.route_uses_acme(r))
                            .filter_map(|r| r.sni.clone())
                            .filter(|s| s != "*")
                            .collect()
                    };
                    let resolver =
                        crate::acme::load_static_cert_resolver(&stream.certificates, &hosts)
                            .await
                            .with_context(|| {
                                format!(
                                    "failed to load TLS certificates for stream listener {}",
                                    stream.listen
                                )
                            })?;
                    if !stream.tls_internal {
                        for (host, not_after) in resolver.cert_expiry_entries() {
                            l4_static_expiries.push((host.clone(), not_after));
                            l4_cert_expiries
                                .entry(host)
                                .and_modify(|existing| *existing = (*existing).min(not_after))
                                .or_insert(not_after);
                        }
                    }
                    Some(resolver)
                };
                let internal_certs = if stream.tls_internal {
                    let pki = next_local_pki
                        .clone()
                        .context("local PKI was not initialized for tls_internal stream")?;
                    let route_snis: Vec<Option<String>> = stream
                        .routes
                        .iter()
                        .filter(|r| !stream.route_uses_acme(r))
                        .map(|r| r.sni.clone())
                        .collect();
                    let resolver = crate::local_pki::InternalStreamCertResolver::build(
                        pki,
                        static_certs.clone(),
                        stream.listen.ip(),
                        &route_snis,
                        stream.tls_on_demand,
                    )
                    .with_context(|| {
                        format!(
                            "failed to provision tls internal certificates for stream listener {}",
                            stream.listen
                        )
                    })?;
                    for (host, not_after) in resolver.cert_expiry_entries() {
                        l4_cert_expiries
                            .entry(host)
                            .and_modify(|existing| *existing = (*existing).min(not_after))
                            .or_insert(not_after);
                    }
                    l4_internal_resolvers.push(resolver.clone());
                    Some(resolver)
                } else {
                    None
                };
                prepared_terminate_streams.push((stream, static_certs, internal_certs));
            }
        }
        let l4_cert_expiries: Vec<(String, i64)> = l4_cert_expiries.into_iter().collect();

        if (!https_listeners.is_empty() || has_stream_acme) && self.cert_store.is_some() {
            // Stop previous generation's ACME renewal loop before provisioning so we do
            // not block on its `acme.lock` or race DNS-01 cleanup.
            self.renewals.cancel();
            renewals_paused = true;
        }
        if !https_listeners.is_empty() || has_stream_acme {
            let store_cfg = store_config.expect("store config initialized for TLS/ACME");
            let http_challenges = http_server
                .as_ref()
                .map(|s| s.http_challenges().clone())
                .unwrap_or_default();
            let store = crate::acme::CertificateStore::with_challenges_and_pki(
                store_cfg,
                cloudflare,
                http_challenges,
                next_local_pki.clone(),
            );
            if let Err(error) = store.provision(Some(&generation)).await {
                self.restart_renewals_if_needed(renewals_paused);
                return Err(error);
            }
            if let Some(server) = &http_server
                && !https_listeners.is_empty()
            {
                let tls_endpoints = match server.build_tls_endpoints_with_store(&store, &generation)
                {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        self.restart_renewals_if_needed(renewals_paused);
                        return Err(error);
                    }
                };
                for (https, view, acceptor) in tls_endpoints {
                    stream_ports.entry(https).or_default().https = Some(HttpsEndpoint {
                        server: view,
                        acceptor,
                    });
                }
            }
            new_cert_store = Some(store);
        }
        if let (Some(http), Some(server)) = (http, http_server) {
            health = Some(server.clone());
            endpoints.insert(http, Endpoint::Http(server));
        }

        if let Some(tls_cfg) = &terminate_tls_config {
            let build_terminate_proxies = || -> Result<()> {
                for (stream, static_certs, internal_certs) in prepared_terminate_streams {
                    let dyn_resolver: Arc<dyn rustls::server::ResolvesServerCert> =
                        if stream.uses_acme() {
                            Arc::new(crate::acme::StreamCertResolver::new(
                                &stream,
                                new_cert_store
                                    .clone()
                                    .expect("cert_store initialized for stream ACME"),
                                static_certs,
                                internal_certs,
                            ))
                        } else if let Some(internal) = internal_certs {
                            internal
                        } else {
                            static_certs.expect("validated TlsTerminate stream has static certs")
                        };
                    let default_acceptor = crate::acme::build_stream_tls_acceptor(
                        tls_cfg,
                        dyn_resolver.clone(),
                        &stream.tls_alpn,
                    )?;
                    let mut alpn_cache: HashMap<Vec<String>, tokio_rustls::TlsAcceptor> =
                        HashMap::new();
                    let mut route_acceptors = Vec::with_capacity(stream.routes.len());
                    let mut has_custom_route_alpn = false;
                    for route in &stream.routes {
                        let alpn = stream.effective_route_alpn(route);
                        if alpn == stream.tls_alpn.as_slice() {
                            route_acceptors.push(None);
                        } else {
                            has_custom_route_alpn = true;
                            let acceptor = if let Some(existing) = alpn_cache.get(alpn) {
                                existing.clone()
                            } else {
                                let built = crate::acme::build_stream_tls_acceptor_with_alpn(
                                    dyn_resolver.clone(),
                                    tls_cfg,
                                    alpn,
                                )?;
                                alpn_cache.insert(alpn.to_vec(), built.clone());
                                built
                            };
                            route_acceptors.push(Some(acceptor));
                        }
                    }
                    let listen = stream.listen;
                    let mut proxy = StreamProxy::try_new_with_keepalive(stream, tcp_keepalive)?
                        .with_tls_acceptor(default_acceptor)
                        .with_shaping_policy(shaping_policy.clone());
                    if has_custom_route_alpn {
                        proxy = proxy.with_route_tls_acceptors(route_acceptors);
                    }
                    stream_ports.entry(listen).or_default().terminate = Some(Arc::new(proxy));
                }
                Ok(())
            };
            if let Err(error) = build_terminate_proxies() {
                self.restart_renewals_if_needed(renewals_paused);
                return Err(error);
            }
        }

        let mut stream_health = Vec::new();
        for (address, mut endpoint) in stream_ports {
            if let Some(proxy) = &endpoint.tcp {
                stream_health.push(proxy.clone());
            }
            if let Some(proxy) = &endpoint.passthrough {
                stream_health.push(proxy.clone());
            }
            if let Some(proxy) = &endpoint.terminate {
                stream_health.push(proxy.clone());
            }
            let stream_mode_count = usize::from(endpoint.tcp.is_some())
                + usize::from(endpoint.passthrough.is_some())
                + usize::from(endpoint.terminate.is_some());
            let endpoint = if endpoint.https.is_none() && stream_mode_count == 1 {
                Endpoint::Stream(
                    endpoint
                        .tcp
                        .take()
                        .or_else(|| endpoint.passthrough.take())
                        .or_else(|| endpoint.terminate.take())
                        .expect("stream listener has a proxy"),
                )
            } else {
                Endpoint::Tls(Arc::new(endpoint))
            };
            endpoints.insert(address, endpoint);
        }

        // Defer listener binding until after TLS provisioning succeeds so we never leave
        // unbound listening sockets hanging clients during slow ACME issuance.
        let keep_metrics = self.metrics_listener.as_ref().is_some_and(|group| {
            metrics_addr
                .as_ref()
                .is_some_and(|next| metrics_addrs_equivalent(next, &group.address))
                && group.address.tcp().is_none_or(|addr| addr.port() != 0)
        });
        let removed_metrics_addr = (!keep_metrics)
            .then(|| {
                self.metrics_listener
                    .as_ref()
                    .and_then(|group| group.address.tcp())
                    .filter(|addr| addr.port() != 0)
            })
            .flatten();
        let removed_addrs: Vec<SocketAddr> = self
            .listeners
            .keys()
            .copied()
            .filter(|addr| addr.port() != 0 && !addresses.contains_key(addr))
            .collect();

        let stream_port_count = addresses.values().filter(|&&is_stream| is_stream).count();
        let max_stream_workers = if stream_port_count > 64 {
            1
        } else if stream_port_count > 16 {
            2
        } else {
            usize::MAX
        };
        let mut bound_non_conflicting = Vec::new();
        let mut conflicting_to_bind = Vec::new();
        for (&address, &stream) in &addresses {
            if let Some(group) = self.listeners.get(&address) {
                if group.stream != stream && crate::stream::listener_workers_for(address) > 1 {
                    tracing::warn!(
                        %address,
                        active_stream_workers = group.stream,
                        requested_stream_workers = stream,
                        "listener worker mode unchanged across reload; restart to change SO_REUSEPORT worker count"
                    );
                }
                continue;
            }
            if address.port() != 0
                && (removed_addrs
                    .iter()
                    .any(|&old| addrs_conflict(old, address))
                    || removed_metrics_addr.is_some_and(|old| addrs_conflict(old, address)))
            {
                conflicting_to_bind.push((address, stream));
            } else if let Some(inherited_std) = self.inherited_listeners.remove(&address) {
                let mut inherited = Vec::with_capacity(inherited_std.len());
                for std_listener in inherited_std {
                    match TcpListener::from_std(std_listener)
                        .with_context(|| format!("failed to adopt inherited listener on {address}"))
                    {
                        Ok(listener) => inherited.push(listener),
                        Err(error) => {
                            self.restart_renewals_if_needed(renewals_paused);
                            return Err(error);
                        }
                    }
                }
                tracing::info!(%address, sockets = inherited.len(), "adopted inherited listener socket(s) from parent process");
                bound_non_conflicting.push((address, stream, inherited));
            } else {
                match bind_sockets(address, stream, freebind, max_stream_workers).await {
                    Ok(sockets) => bound_non_conflicting.push((address, stream, sockets)),
                    Err(error) => {
                        self.restart_renewals_if_needed(renewals_paused);
                        return Err(error);
                    }
                }
            }
        }

        let removed_udp_addrs: Vec<SocketAddr> = self
            .udp_listeners
            .keys()
            .copied()
            .filter(|addr| addr.port() != 0 && !udp_ports.contains_key(addr))
            .collect();
        let mut bound_udp_non_conflicting = Vec::new();
        let mut conflicting_udp_to_bind = Vec::new();
        for (&address, endpoint) in &udp_ports {
            if self.udp_listeners.contains_key(&address) {
                continue;
            }
            if address.port() != 0
                && removed_udp_addrs
                    .iter()
                    .any(|&old| addrs_conflict(old, address))
            {
                conflicting_udp_to_bind.push((address, Arc::clone(endpoint)));
            } else if let Some(inherited_std) = self.inherited_udp_listeners.remove(&address) {
                match tokio::net::UdpSocket::from_std(inherited_std)
                    .with_context(|| format!("failed to adopt inherited UDP listener on {address}"))
                {
                    Ok(sock) => {
                        tracing::info!(%address, "adopted inherited UDP listener socket from parent process");
                        bound_udp_non_conflicting.push((address, sock, Arc::clone(endpoint)));
                    }
                    Err(error) => {
                        self.restart_renewals_if_needed(renewals_paused);
                        return Err(error);
                    }
                }
            } else {
                match crate::udp_proxy::bind_udp_socket_with_freebind(address, freebind).await {
                    Ok(sock) => {
                        bound_udp_non_conflicting.push((address, sock, Arc::clone(endpoint)));
                    }
                    Err(error) => {
                        self.restart_renewals_if_needed(renewals_paused);
                        return Err(error);
                    }
                }
            }
        }

        // Bind a non-conflicting metrics listener before stopping any conflicting live listeners,
        // so an invalid or occupied metrics_addr fails fast without disrupting live traffic.
        let metrics_is_conflicting = !keep_metrics
            && metrics_addr
                .as_ref()
                .and_then(MetricsAddr::tcp)
                .is_some_and(|addr| {
                    addr.port() != 0
                        && (removed_addrs.iter().any(|&old| addrs_conflict(old, addr))
                            || removed_metrics_addr.is_some_and(|old| addrs_conflict(old, addr)))
                });
        let mut bound_metrics: Option<PendingMetricsListener> = if !keep_metrics
            && !metrics_is_conflicting
            && let Some(new_metrics_addr) = metrics_addr.as_ref()
        {
            if let Some(inherited) = self
                .inherited_metrics
                .take_if(|inherited| inherited.matches(new_metrics_addr))
            {
                match inherited.into_pending() {
                    Ok(pending) => {
                        tracing::info!(address = %pending.address, "adopted inherited metrics listener from parent process");
                        Some(pending)
                    }
                    Err(error) => {
                        self.restart_renewals_if_needed(renewals_paused);
                        return Err(error);
                    }
                }
            } else {
                match bind_metrics_listener(new_metrics_addr, freebind).await {
                    Ok(pending) => Some(pending),
                    Err(error) if metrics_addr_implicit => {
                        #[cfg(unix)]
                        {
                            let run_raddy_addr =
                                MetricsAddr::Unix(PathBuf::from("/run/raddy/metrics.sock"));
                            if *new_metrics_addr != run_raddy_addr
                                && crate::config::unix_dir_is_writable(Path::new("/run/raddy"))
                                && let Ok(pending) =
                                    bind_metrics_listener(&run_raddy_addr, freebind).await
                            {
                                tracing::info!(
                                    primary = %new_metrics_addr,
                                    fallback = %run_raddy_addr,
                                    "default metrics directory is not writable; bound fallback metrics socket"
                                );
                                Some(pending)
                            } else {
                                tracing::warn!(
                                    address = %new_metrics_addr,
                                    error = %format_args!("{error:#}"),
                                    "could not bind default metrics socket; continuing without metrics listener"
                                );
                                None
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            tracing::warn!(
                                address = %new_metrics_addr,
                                error = %format_args!("{error:#}"),
                                "could not bind default metrics socket; continuing without metrics listener"
                            );
                            None
                        }
                    }
                    Err(error) => {
                        self.restart_renewals_if_needed(renewals_paused);
                        return Err(error);
                    }
                }
            }
        } else {
            None
        };

        // For bind-IP changes or port swaps between regular and metrics listeners on overlapping
        // addrs, stop and await the conflicting old listener first so its fd is closed before rebinding.
        let mut stopped_conflicting = Vec::new();
        let mut stopped_conflicting_metrics: Option<SocketAddr> = None;
        let mut bound_conflicting = Vec::new();
        for (new_addr, new_stream) in conflicting_to_bind {
            for &old_addr in &removed_addrs {
                if addrs_conflict(old_addr, new_addr)
                    && let Some(group) = self.listeners.remove(&old_addr)
                {
                    group.stop.cancel();
                    group.tracker.wait().await;
                    stopped_conflicting.push((old_addr, group.stream));
                }
            }
            if !keep_metrics
                && let Some(old_metrics) = self.metrics_listener.take_if(|group| {
                    group
                        .address
                        .tcp()
                        .is_some_and(|addr| addrs_conflict(addr, new_addr))
                })
            {
                let old_tcp = old_metrics.address.tcp();
                old_metrics.stop_and_cleanup().await;
                if let Some(addr) = old_tcp {
                    stopped_conflicting_metrics = Some(addr);
                }
            }
            match bind_sockets(new_addr, new_stream, freebind, max_stream_workers).await {
                Ok(sockets) => bound_conflicting.push((new_addr, new_stream, sockets)),
                Err(error) => {
                    drop(bound_metrics);
                    drop(bound_conflicting);
                    drop(bound_non_conflicting);
                    for (old_addr, old_stream) in stopped_conflicting {
                        match bind_sockets(
                            old_addr,
                            old_stream,
                            self.freebind,
                            self.last_max_stream_workers,
                        )
                        .await
                        {
                            Ok(sockets) => self.spawn_listener(old_addr, old_stream, sockets),
                            Err(rebind_error) => tracing::error!(
                                address = %old_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous listener after reload bind error"
                            ),
                        }
                    }
                    if let Some(old_metrics_addr) = stopped_conflicting_metrics {
                        let restore_addr = MetricsAddr::Tcp(old_metrics_addr);
                        match bind_metrics_listener(&restore_addr, self.freebind).await {
                            Ok(pending) => self.spawn_metrics_listener(pending),
                            Err(rebind_error) => tracing::error!(
                                address = %old_metrics_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous metrics listener after reload bind error"
                            ),
                        }
                    }
                    self.reap_finished_workers();
                    self.restart_renewals_if_needed(renewals_paused);
                    return Err(error);
                }
            }
        }

        // Bind a conflicting metrics listener after stopping the old conflicting listener so bind
        // errors preserve the active config via rollback.
        if metrics_is_conflicting
            && let Some(new_metrics_addr) = metrics_addr.as_ref().and_then(MetricsAddr::tcp)
        {
            for &old_addr in &removed_addrs {
                if addrs_conflict(old_addr, new_metrics_addr)
                    && let Some(group) = self.listeners.remove(&old_addr)
                {
                    group.stop.cancel();
                    group.tracker.wait().await;
                    stopped_conflicting.push((old_addr, group.stream));
                }
            }
            if let Some(old_group) = self.metrics_listener.take_if(|group| {
                group
                    .address
                    .tcp()
                    .is_some_and(|addr| addrs_conflict(addr, new_metrics_addr))
            }) {
                let old_tcp = old_group.address.tcp();
                old_group.stop_and_cleanup().await;
                if let Some(addr) = old_tcp {
                    stopped_conflicting_metrics = Some(addr);
                }
            }
            let target = MetricsAddr::Tcp(new_metrics_addr);
            match bind_metrics_listener(&target, freebind).await {
                Ok(pending) => bound_metrics = Some(pending),
                Err(error) => {
                    drop(bound_conflicting);
                    drop(bound_non_conflicting);
                    for (old_addr, old_stream) in stopped_conflicting {
                        match bind_sockets(
                            old_addr,
                            old_stream,
                            self.freebind,
                            self.last_max_stream_workers,
                        )
                        .await
                        {
                            Ok(sockets) => self.spawn_listener(old_addr, old_stream, sockets),
                            Err(rebind_error) => tracing::error!(
                                address = %old_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous listener after reload bind error"
                            ),
                        }
                    }
                    if let Some(old_metrics_addr) = stopped_conflicting_metrics {
                        let restore_addr = MetricsAddr::Tcp(old_metrics_addr);
                        match bind_metrics_listener(&restore_addr, self.freebind).await {
                            Ok(pending) => self.spawn_metrics_listener(pending),
                            Err(rebind_error) => tracing::error!(
                                address = %old_metrics_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous metrics listener after reload bind error"
                            ),
                        }
                    }
                    self.reap_finished_workers();
                    self.restart_renewals_if_needed(renewals_paused);
                    return Err(error);
                }
            }
        }

        let mut stopped_conflicting_udp = Vec::new();
        let mut bound_udp_conflicting = Vec::new();
        for (new_addr, new_endpoint) in conflicting_udp_to_bind {
            for &old_addr in &removed_udp_addrs {
                if addrs_conflict(old_addr, new_addr)
                    && let Some(group) = self.udp_listeners.remove(&old_addr)
                {
                    group.stop.cancel();
                    group.tracker.wait().await;
                    stopped_conflicting_udp.push((old_addr, group.last_endpoint));
                }
            }
            match crate::udp_proxy::bind_udp_socket_with_freebind(new_addr, freebind).await {
                Ok(sock) => bound_udp_conflicting.push((new_addr, sock, new_endpoint)),
                Err(error) => {
                    drop(bound_udp_conflicting);
                    drop(bound_udp_non_conflicting);
                    drop(bound_metrics);
                    drop(bound_conflicting);
                    drop(bound_non_conflicting);
                    for (old_addr, old_ep) in stopped_conflicting_udp {
                        match crate::udp_proxy::bind_udp_socket_with_freebind(
                            old_addr,
                            self.freebind,
                        )
                        .await
                        {
                            Ok(sock) => self.spawn_udp_listener(old_addr, sock, old_ep),
                            Err(rebind_error) => tracing::error!(
                                address = %old_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous UDP listener after reload bind error"
                            ),
                        }
                    }
                    for (old_addr, old_stream) in stopped_conflicting {
                        match bind_sockets(
                            old_addr,
                            old_stream,
                            self.freebind,
                            self.last_max_stream_workers,
                        )
                        .await
                        {
                            Ok(sockets) => self.spawn_listener(old_addr, old_stream, sockets),
                            Err(rebind_error) => tracing::error!(
                                address = %old_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous listener after reload bind error"
                            ),
                        }
                    }
                    if let Some(old_metrics_addr) = stopped_conflicting_metrics {
                        let restore_addr = MetricsAddr::Tcp(old_metrics_addr);
                        match bind_metrics_listener(&restore_addr, self.freebind).await {
                            Ok(pending) => self.spawn_metrics_listener(pending),
                            Err(rebind_error) => tracing::error!(
                                address = %old_metrics_addr,
                                error = %format_args!("{rebind_error:#}"),
                                "failed to restore previous metrics listener after reload bind error"
                            ),
                        }
                    }
                    self.reap_finished_workers();
                    self.restart_renewals_if_needed(renewals_paused);
                    return Err(error);
                }
            }
        }

        // Commit phase: stop remaining removed listeners and await socket teardown.
        let removed_groups: Vec<ListenerGroup> = self
            .listeners
            .extract_if(|address, _| !endpoints.contains_key(address))
            .map(|(_, group)| group)
            .collect();
        for group in &removed_groups {
            group.stop.cancel();
        }
        for group in removed_groups {
            group.tracker.wait().await;
        }
        let removed_udp_groups: Vec<UdpListenerGroup> = self
            .udp_listeners
            .extract_if(|address, _| !udp_ports.contains_key(address))
            .map(|(_, group)| group)
            .collect();
        for group in &removed_udp_groups {
            group.stop.cancel();
        }
        for group in removed_udp_groups {
            group.tracker.wait().await;
        }
        if !keep_metrics && let Some(old_metrics) = self.metrics_listener.take() {
            old_metrics.stop_and_cleanup().await;
        }
        self.reap_finished_workers();

        self.endpoints.send_replace(
            endpoints
                .into_iter()
                .map(|(address, handler)| {
                    (
                        address,
                        ListenerEndpoint {
                            handler,
                            trusted: trusted.get(&address.port()).cloned(),
                            trusted_proxies: global_trusted_proxies.clone(),
                            max_connections,
                            max_connections_per_ip,
                        },
                    )
                })
                .collect(),
        );

        for (address, stream, sockets) in bound_non_conflicting.into_iter().chain(bound_conflicting)
        {
            self.spawn_listener(address, stream, sockets);
        }

        for (address, group) in &mut self.udp_listeners {
            if let Some(next_ep) = udp_ports.get(address) {
                group.last_endpoint = Arc::clone(next_ep);
                group.endpoint_tx.send_replace(Arc::clone(next_ep));
            }
        }
        for (address, sock, endpoint) in bound_udp_non_conflicting
            .into_iter()
            .chain(bound_udp_conflicting)
        {
            self.spawn_udp_listener(address, sock, endpoint);
        }

        if let Some(pending) = bound_metrics {
            self.spawn_metrics_listener(pending);
        }

        if let Some(server) = health {
            server.spawn_health_checks(&generation);
            server.spawn_b6_to_b15_tasks(&generation);
            server.register_runtime_metrics();
        } else {
            metrics::global().set_active_sites(Vec::new());
            metrics::global().set_core_health_states(Vec::new());
            metrics::global().set_extra_prom_renderers(Vec::new());
        }
        let mut l4_collectors: Vec<
            Arc<dyn Fn() -> Vec<crate::metrics::L4BackendMetricsSnapshot> + Send + Sync>,
        > = Vec::with_capacity(stream_health.len());
        let mut active_stream_routes: Vec<Arc<crate::metrics::StreamRouteMetrics>> = Vec::new();
        let mut active_bridge_probe_keys = std::collections::HashSet::new();
        for proxy in stream_health {
            active_stream_routes.extend(proxy.stream_route_metrics());
            active_bridge_probe_keys.extend(proxy.active_bridge_probe_keys());
            proxy.spawn_health_checks(&generation);
            proxy.start_handshake_log(&generation);
            l4_collectors.push(Arc::new(move || proxy.metrics_snapshots()));
        }
        for udp_ep in udp_ports.values() {
            active_stream_routes.extend(udp_ep.stream_route_metrics());
            let ep = Arc::clone(udp_ep);
            l4_collectors.push(Arc::new(move || ep.metrics_snapshots()));
        }
        crate::bridge_probe::BridgeProbeMetrics::global().prune_inactive(&active_bridge_probe_keys);
        metrics::global().set_l4_backend_collectors(l4_collectors);
        metrics::global().set_active_stream_routes(active_stream_routes);

        // Drop any unused inherited FDs (e.g. listeners removed from the new config).
        self.inherited_listeners.clear();
        self.inherited_udp_listeners.clear();
        #[cfg(unix)]
        if let Some(InheritedMetricsListener::Unix(path, std_listener)) =
            self.inherited_metrics.take()
        {
            drop(std_listener);
            let still_in_use = self.metrics_listener.as_ref().is_some_and(|group| {
                metrics_addrs_equivalent(&group.address, &MetricsAddr::Unix(path.clone()))
            });
            if !still_in_use {
                metrics::cleanup_unix_metrics_socket(&path, None);
            }
        }
        self.inherited_metrics = None;

        crate::blocking_telemetry::global().configure(&blocking_telemetry_cfg);
        if let Err(err) = crate::client_reports::global().configure(&client_reports_cfg) {
            tracing::warn!(error = %format_args!("{err:#}"), "failed to apply client_reports config");
        }
        crate::client_reports::global().set_max_sni_labels(blocking_telemetry_cfg.max_sni_labels);
        crate::shaping::set_enabled(packet_shaping_enabled);
        crate::probe_detector::ProbeDetector::global().configure(probe_detector_cfg);
        self.upgrade_binary = upgrade_binary;
        self.freebind = freebind;
        self.last_max_stream_workers = max_stream_workers;

        // Cancel old generation background tasks only (NOT active client connections).
        generation_guard.disarm();
        std::mem::replace(&mut self.generation, generation).cancel();

        // Start ACME renewals ONLY AFTER the new HTTP/HTTPS endpoints and listeners are live.
        let next_renewals = CancellationToken::new();
        std::mem::replace(&mut self.renewals, next_renewals.clone()).cancel();
        let had_certs = self.cert_store.is_some() || self.had_l4_certs;
        self.cert_store = new_cert_store;
        self.local_pki = next_local_pki;
        self.had_l4_certs = !l4_cert_expiries.is_empty();
        if let Some(store) = &self.cert_store {
            store.set_extra_cert_expiries(l4_cert_expiries);
            store.publish_cert_expiries();
            store.spawn_renewals(next_renewals.clone());
        } else if !l4_cert_expiries.is_empty() || had_certs {
            metrics::global().set_cert_expiries(l4_cert_expiries);
        }
        if let Some(pki) = &self.local_pki {
            let store_weak = self.cert_store.as_ref().map(Arc::downgrade);
            pki.spawn_renewals(next_renewals, move || {
                let mut refreshed_l4: BTreeMap<String, i64> = BTreeMap::new();
                for (host, exp) in &l4_static_expiries {
                    refreshed_l4
                        .entry(host.clone())
                        .and_modify(|e| *e = (*e).min(*exp))
                        .or_insert(*exp);
                }
                for resolver in &l4_internal_resolvers {
                    for (host, exp) in resolver.cert_expiry_entries() {
                        refreshed_l4
                            .entry(host)
                            .and_modify(|e| *e = (*e).min(exp))
                            .or_insert(exp);
                    }
                }
                let refreshed_vec: Vec<(String, i64)> = refreshed_l4.into_iter().collect();
                if let Some(store) = store_weak.as_ref().and_then(std::sync::Weak::upgrade) {
                    store.set_extra_cert_expiries(refreshed_vec);
                    let _ = store.refresh_internal_sites_from_pki();
                } else {
                    metrics::global().set_cert_expiries(refreshed_vec);
                }
            });
        }

        Ok(())
    }

    fn spawn_metrics_listener(&mut self, pending: PendingMetricsListener) {
        #[cfg(unix)]
        let (address, listener, socket_id) = pending.into_parts();
        #[cfg(not(unix))]
        let (address, listener) = pending.into_parts();
        let stop = CancellationToken::new();
        let tracker = TaskTracker::new();
        let task_stop = stop.clone();
        let drain = self.connections.drain.clone();
        let h2_drain = self.connections.h2_drain.clone();
        match &listener {
            BoundMetricsListener::Tcp(tcp) => {
                let bound_addr = tcp.local_addr().ok();
                tracing::info!(
                    address = %bound_addr.map(MetricsAddr::Tcp).unwrap_or_else(|| address.clone()),
                    "metrics listener ready"
                );
                let task_listener = Arc::clone(tcp);
                tracker.spawn(async move {
                    metrics::serve_metrics_listener_arc_with_drain(
                        task_listener,
                        task_stop,
                        drain,
                        h2_drain,
                    )
                    .await;
                });
            }
            #[cfg(unix)]
            BoundMetricsListener::Unix(unix) => {
                tracing::info!(address = %address, "metrics listener ready");
                let task_listener = Arc::clone(unix);
                tracker.spawn(async move {
                    metrics::serve_unix_metrics_listener_arc_with_drain(
                        task_listener,
                        task_stop,
                        drain,
                        h2_drain,
                    )
                    .await;
                });
            }
        }
        tracker.close();
        self.metrics_listener = Some(MetricsListenerGroup {
            address,
            stop,
            tracker,
            listener,
            #[cfg(unix)]
            socket_id,
        });
    }

    fn spawn_listener(&mut self, address: SocketAddr, stream: bool, sockets: Vec<TcpListener>) {
        let stop = CancellationToken::new();
        let tracker = TaskTracker::new();
        let mut retained = Vec::with_capacity(sockets.len());
        tracing::info!(%address, workers = sockets.len(), "listener ready");
        for socket in sockets {
            let socket = Arc::new(socket);
            retained.push(socket.clone());
            let token = tracker.token();
            let endpoints = self.endpoints.subscribe();
            let stop = stop.clone();
            let connections = self.connections.clone();
            let limit = self.limit.clone();
            let per_ip_limit = self.per_ip_limit.clone();
            self.workers.spawn(async move {
                let _token = token;
                accept(
                    address,
                    socket,
                    endpoints,
                    stop,
                    connections,
                    limit,
                    per_ip_limit,
                )
                .await
            });
        }
        tracker.close();
        self.listeners.insert(
            address,
            ListenerGroup {
                stop,
                tracker,
                stream,
                listeners: retained,
            },
        );
    }

    fn spawn_udp_listener(
        &mut self,
        address: SocketAddr,
        socket: tokio::net::UdpSocket,
        endpoint: Arc<crate::udp_proxy::UdpPortEndpoint>,
    ) {
        let stop = CancellationToken::new();
        let tracker = TaskTracker::new();
        let socket = Arc::new(socket);
        let (endpoint_tx, endpoint_rx) = watch::channel(Arc::clone(&endpoint));
        tracing::info!(%address, "UDP listener ready");
        let task_socket = Arc::clone(&socket);
        let task_stop = stop.clone();
        let task_dns = Arc::clone(&self.udp_dns_cache);
        let task_limit = Arc::clone(&self.limit);
        let task_per_ip = Arc::clone(&self.per_ip_limit);
        let token = tracker.token();
        self.workers.spawn(async move {
            let _token = token;
            crate::udp_proxy::serve_udp_listener_with_runtime(
                address,
                task_socket,
                endpoint_rx,
                task_dns,
                task_limit,
                task_per_ip,
                task_stop,
            )
            .await
        });
        tracker.close();
        self.udp_listeners.insert(
            address,
            UdpListenerGroup {
                stop,
                tracker,
                socket,
                endpoint_tx,
                last_endpoint: endpoint,
            },
        );
    }

    fn reap_finished_workers(&mut self) {
        while let Some(result) = self.workers.try_join_next() {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "listener worker exited with error"),
                Err(error) => tracing::warn!(%error, "listener worker failed"),
            }
        }
    }

    fn restart_renewals_if_needed(&mut self, renewals_paused: bool) {
        if renewals_paused && let Some(store) = &self.cert_store {
            let renewals = CancellationToken::new();
            self.renewals = renewals.clone();
            store.spawn_renewals(renewals);
        }
    }

    pub async fn wait(&mut self) -> Result<()> {
        while let Some(result) = self.workers.join_next().await {
            result??;
        }
        anyhow::bail!("no listeners running")
    }

    pub async fn shutdown(self, grace: Duration) {
        self.shutdown_with_force(grace, std::future::pending())
            .await;
    }

    pub async fn shutdown_with_force(
        mut self,
        grace: Duration,
        force_signal: impl std::future::Future<Output = ()>,
    ) {
        for group in self.listeners.values() {
            group.stop.cancel();
        }
        for group in self.udp_listeners.values() {
            group.stop.cancel();
        }
        self.renewals.cancel();
        self.generation.cancel();
        self.connections.drain.cancel();
        while let Some(result) = self.workers.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "listener failed during shutdown"),
                Err(error) => tracing::warn!(%error, "listener task failed during shutdown"),
            }
        }
        self.connections.tasks.close();
        let forced = tokio::select! {
            biased;
            _ = self.connections.tasks.wait() => false,
            _ = force_signal => {
                tracing::warn!(
                    remaining = self.connections.tasks.len(),
                    "second shutdown signal received; forcing immediate shutdown"
                );
                true
            }
            _ = sleep(grace) => {
                tracing::warn!(
                    remaining = self.connections.tasks.len(),
                    "shutdown grace period elapsed"
                );
                true
            }
        };
        if forced {
            self.connections.force.cancel();
            let _ = timeout(Duration::from_secs(5), self.connections.tasks.wait()).await;
        }
        if let Some(metrics_group) = self.metrics_listener.take() {
            metrics_group.stop_and_cleanup().await;
        }
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(unix)]
struct UpgradeChildGuard {
    child: Option<tokio::process::Child>,
}

#[cfg(unix)]
impl UpgradeChildGuard {
    fn new(child: tokio::process::Child) -> Self {
        Self { child: Some(child) }
    }

    fn disarm(&mut self) {
        self.child = None;
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.as_mut()?.try_wait().ok().flatten()
    }

    async fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
        }
    }
}

#[cfg(unix)]
impl Drop for UpgradeChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

#[cfg(unix)]
fn dup_cloexec(fd: libc::c_int) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::FromRawFd;
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(dup_fd) })
}

#[cfg(unix)]
fn create_cloexec_pipe() -> std::io::Result<(std::os::unix::io::OwnedFd, std::os::unix::io::OwnedFd)>
{
    use std::os::unix::io::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        unsafe {
            if libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC) < 0
                || libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC) < 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fds[0]);
                libc::close(fds[1]);
                return Err(err);
            }
        }
    }
    Ok(unsafe {
        (
            std::os::unix::io::OwnedFd::from_raw_fd(fds[0]),
            std::os::unix::io::OwnedFd::from_raw_fd(fds[1]),
        )
    })
}

type InheritedFds = (
    HashMap<SocketAddr, Vec<std::net::TcpListener>>,
    HashMap<SocketAddr, std::net::UdpSocket>,
    Option<InheritedMetricsListener>,
);

#[cfg(unix)]
fn adopt_inherited_fds_spec(
    raw: &str,
    reserved: &std::collections::HashSet<libc::c_int>,
) -> InheritedFds {
    use std::os::unix::io::{FromRawFd, IntoRawFd, OwnedFd};
    let mut listeners: HashMap<SocketAddr, Vec<std::net::TcpListener>> = HashMap::new();
    let mut udp_listeners: HashMap<SocketAddr, std::net::UdpSocket> = HashMap::new();
    let mut metrics_listener: Option<InheritedMetricsListener> = None;
    let mut seen_fds = std::collections::HashSet::new();
    for item in raw.split(',').filter(|s| !s.trim().is_empty()) {
        let Some((key, fd_str)) = item.trim().rsplit_once('=') else {
            continue;
        };
        let Ok(fd) = fd_str.parse::<libc::c_int>() else {
            continue;
        };
        if fd <= 2 {
            continue;
        }
        if reserved.contains(&fd) {
            tracing::warn!(
                fd,
                "ignoring inherited listener FD colliding with upgrade control pipe"
            );
            continue;
        }
        if !seen_fds.insert(fd) {
            tracing::warn!(fd, "ignoring duplicate FD in RADDY_INHERITED_FDS");
            continue;
        }
        // Restore FD_CLOEXEC and take ownership immediately so invalid specs still close the FD.
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        if let Some(raw_path) = key.strip_prefix("metrics-unix:") {
            let Some(path_str) = decode_inherited_path(raw_path) else {
                tracing::warn!(
                    path = raw_path,
                    fd,
                    "malformed percent-encoded Unix metrics path in RADDY_INHERITED_FDS; closing FD"
                );
                continue;
            };
            if path_str.is_empty() || path_str.contains('\0') {
                tracing::warn!(
                    path = path_str,
                    fd,
                    "invalid Unix metrics path in RADDY_INHERITED_FDS; closing FD"
                );
                continue;
            }
            let std_unix =
                unsafe { std::os::unix::net::UnixListener::from_raw_fd(owned_fd.into_raw_fd()) };
            if let Err(error) = std_unix.set_nonblocking(true) {
                tracing::warn!(
                    path = path_str,
                    fd,
                    %error,
                    "failed to set nonblocking on inherited Unix metrics listener"
                );
                continue;
            }
            metrics_listener = Some(InheritedMetricsListener::Unix(
                PathBuf::from(path_str),
                std_unix,
            ));
            continue;
        }
        if let Some(addr_str) = key.strip_prefix("udp:") {
            let Ok(addr) = addr_str.parse::<SocketAddr>() else {
                tracing::warn!(
                    addr = addr_str,
                    fd,
                    "invalid UDP address in RADDY_INHERITED_FDS; closing FD"
                );
                continue;
            };
            let std_udp = unsafe { std::net::UdpSocket::from_raw_fd(owned_fd.into_raw_fd()) };
            if let Err(error) = std_udp.set_nonblocking(true) {
                tracing::warn!(%addr, fd, %error, "failed to set nonblocking on inherited UDP listener");
                continue;
            };
            udp_listeners.insert(addr, std_udp);
            continue;
        }
        let (is_metrics, addr_str) = match key.strip_prefix("metrics:") {
            Some(rest) => (true, rest),
            None => (false, key),
        };
        let Ok(addr) = addr_str.parse::<SocketAddr>() else {
            tracing::warn!(
                addr = addr_str,
                fd,
                "invalid address in RADDY_INHERITED_FDS; closing FD"
            );
            continue;
        };
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(owned_fd.into_raw_fd()) };
        if let Err(error) = std_listener.set_nonblocking(true) {
            tracing::warn!(%addr, fd, %error, "failed to set nonblocking on inherited listener");
            continue;
        }
        if is_metrics {
            metrics_listener = Some(InheritedMetricsListener::Tcp(addr, std_listener));
        } else {
            listeners.entry(addr).or_default().push(std_listener);
        }
    }
    (listeners, udp_listeners, metrics_listener)
}

fn adopt_inherited_fds_from_env() -> InheritedFds {
    #[cfg(not(unix))]
    {
        (HashMap::new(), HashMap::new(), None)
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::io::FromRawFd;

        if INHERITED_FDS_CONSUMED.swap(true, Ordering::AcqRel) {
            return (HashMap::new(), HashMap::new(), None);
        }
        let mut reserved = std::collections::HashSet::new();
        for env_key in [
            "RADDY_UPGRADE_READY_FD",
            "RADDY_DRAIN_STATUS_FD",
            "RADDY_INHERITED_FDS_FD",
        ] {
            if let Ok(val) = std::env::var(env_key)
                && let Ok(fd) = val.trim().parse::<libc::c_int>()
                && fd > 2
            {
                reserved.insert(fd);
            }
        }
        let raw = if let Ok(fd_str) = std::env::var("RADDY_INHERITED_FDS_FD") {
            let Ok(fd) = fd_str.trim().parse::<libc::c_int>() else {
                return (HashMap::new(), HashMap::new(), None);
            };
            if fd <= 2 {
                return (HashMap::new(), HashMap::new(), None);
            }
            unsafe {
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut buf = Vec::new();
            if file.take(16 * 1024 * 1024).read_to_end(&mut buf).is_err() {
                return (HashMap::new(), HashMap::new(), None);
            }
            let Ok(s) = String::from_utf8(buf) else {
                return (HashMap::new(), HashMap::new(), None);
            };
            s
        } else if let Ok(s) = std::env::var("RADDY_INHERITED_FDS") {
            s
        } else {
            return (HashMap::new(), HashMap::new(), None);
        };
        adopt_inherited_fds_spec(&raw, &reserved)
    }
}

fn start_drain_status_reader_from_env() {
    #[cfg(unix)]
    {
        use std::io::BufRead as _;
        use std::os::unix::io::FromRawFd;
        if DRAIN_STATUS_FD_CONSUMED.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(raw) = std::env::var("RADDY_DRAIN_STATUS_FD") else {
            return;
        };
        let Ok(fd) = raw.trim().parse::<libc::c_int>() else {
            return;
        };
        if fd <= 2 {
            return;
        }
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        std::thread::spawn(move || {
            let reader = std::io::BufReader::new(file);
            for line in reader.lines() {
                match line {
                    Ok(txt) => {
                        if let Ok(val) = txt.trim().parse::<i64>() {
                            metrics::global()
                                .inherited_draining_connections
                                .store(val.max(0), Ordering::Relaxed);
                        }
                    }
                    Err(_) => break,
                }
            }
            metrics::global()
                .inherited_draining_connections
                .store(0, Ordering::Relaxed);
        });
    }
}

fn addrs_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let (ai, bi) = (a.ip(), b.ip());
    if ai == bi {
        return true;
    }
    if !ai.is_unspecified() && !bi.is_unspecified() {
        return false;
    }
    ai == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        || bi == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        || (ai.is_ipv4() == bi.is_ipv4())
}

async fn bind_sockets(
    address: SocketAddr,
    stream: bool,
    freebind: bool,
    max_stream_workers: usize,
) -> Result<Vec<TcpListener>> {
    let workers = if stream {
        crate::stream::listener_workers_for(address)
            .min(max_stream_workers)
            .max(1)
    } else {
        1
    };
    let label = if stream { "stream" } else { "HTTP(S)" };
    let mut sockets = Vec::with_capacity(workers);
    for _ in 0..workers {
        sockets.push(
            crate::stream::bind_listener_with_freebind(address, stream, freebind)
                .await
                .with_context(|| format!("could not bind {label} listener on {address}"))?,
        );
    }
    Ok(sockets)
}

async fn accept(
    address: SocketAddr,
    listener: Arc<TcpListener>,
    mut endpoints: watch::Receiver<Endpoints>,
    stop: CancellationToken,
    connections: Connections,
    limit: Arc<ConnectionLimit>,
    per_ip_limit: Arc<PerIpLimit>,
) -> Result<()> {
    let mut last_resource_warning: Option<Instant> = None;
    let mut last_conn_limit_warning: Option<Instant> = None;
    let mut last_per_ip_warning: Option<Instant> = None;
    let mut cached_endpoint = endpoints.borrow_and_update().get(&address).cloned();
    loop {
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            changed = endpoints.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                cached_endpoint = endpoints.borrow_and_update().get(&address).cloned();
                continue;
            }
            result = listener.accept() => result,
        };
        let (socket, peer) = match result {
            Ok(pair) => pair,
            Err(error) if is_transient_accept_error(&error) => continue,
            Err(error) if is_resource_accept_error(&error) => {
                if last_resource_warning
                    .is_none_or(|previous| previous.elapsed() >= Duration::from_secs(5))
                {
                    tracing::warn!(%address, %error, "accept resource limit; backing off");
                    last_resource_warning = Some(Instant::now());
                }
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    _ = sleep(Duration::from_millis(100)) => continue,
                }
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to accept on {address}"));
            }
        };
        let _ = socket.set_nodelay(true);
        if let Some(endpoint) = &cached_endpoint {
            let admission = if endpoint.max_connections == 0 {
                None
            } else {
                let Some(admission) = limit.admit(endpoint.max_connections) else {
                    if last_conn_limit_warning
                        .is_none_or(|previous| previous.elapsed() >= Duration::from_secs(5))
                    {
                        tracing::warn!(
                            %address,
                            max_connections = endpoint.max_connections,
                            "connection limit reached"
                        );
                        last_conn_limit_warning = Some(Instant::now());
                    }
                    drop(socket);
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        _ = sleep(Duration::from_millis(5)) => continue,
                    }
                };
                Some(admission)
            };
            if endpoint.trusted.is_none() {
                let per_ip = if endpoint.max_connections_per_ip == 0
                    || is_trusted_proxy(endpoint.trusted_proxies.as_deref(), peer.ip())
                {
                    None
                } else {
                    match per_ip_limit.try_acquire(peer.ip(), endpoint.max_connections_per_ip) {
                        Some(guard) => Some(PerIpAdmission {
                            _guard: Arc::new(guard),
                        }),
                        None => {
                            metrics::global()
                                .total_per_ip_rejected
                                .fetch_add(1, Ordering::Relaxed);
                            if last_per_ip_warning
                                .is_none_or(|previous| previous.elapsed() >= Duration::from_secs(5))
                            {
                                tracing::warn!(
                                    %address,
                                    %peer,
                                    max_connections_per_ip = endpoint.max_connections_per_ip,
                                    "per-IP connection limit reached"
                                );
                                last_per_ip_warning = Some(Instant::now());
                            }
                            drop(socket);
                            continue;
                        }
                    }
                };
                match &endpoint.handler {
                    Endpoint::Stream(proxy) => {
                        let proxy = proxy.clone();
                        let drain = connections.drain.clone();
                        let force = connections.force.clone();
                        connections.tasks.spawn(async move {
                            let _admission = admission;
                            let _per_ip = per_ip;
                            let addresses = if proxy.needs_addresses() {
                                local_destination(address, &socket).map(|destination| Addresses {
                                    source: peer,
                                    destination,
                                })
                            } else {
                                None
                            };
                            tokio::select! {
                                biased;
                                _ = force.cancelled() => {},
                                result = proxy.serve_socket_with_drain(socket, Some(peer.ip()), addresses, &drain) => {
                                    if let Err(error) = result {
                                        tracing::debug!(%peer, %error, "stream connection closed");
                                    }
                                }
                            }
                        });
                        continue;
                    }
                    Endpoint::Http(server) => {
                        let server = server.clone();
                        let mut conn = connections.clone();
                        conn.admission = admission;
                        conn.per_ip = per_ip;
                        conn.addresses =
                            local_destination(address, &socket).map(|destination| Addresses {
                                source: peer,
                                destination,
                            });
                        let force = connections.force.clone();
                        connections.tasks.spawn(async move {
                            tokio::select! {
                                biased;
                                _ = force.cancelled() => {},
                                _ = server.serve_socket(socket, peer, None, conn) => {},
                            }
                        });
                        continue;
                    }
                    Endpoint::Tls(_) => {
                        let endpoint = endpoint.clone();
                        let mut conn = connections.clone();
                        conn.admission = admission;
                        conn.per_ip = per_ip;
                        let force = connections.force.clone();
                        connections.tasks.spawn(async move {
                            tokio::select! {
                                biased;
                                _ = force.cancelled() => {},
                                _ = serve(address, endpoint, socket, peer, conn, None) => {},
                            }
                        });
                        continue;
                    }
                }
            }
            let endpoint = endpoint.clone();
            let mut conn = connections.clone();
            conn.admission = admission;
            let deferred_per_ip =
                (endpoint.max_connections_per_ip > 0).then(|| per_ip_limit.clone());
            let force = connections.force.clone();
            connections.tasks.spawn(async move {
                tokio::select! {
                    biased;
                    _ = force.cancelled() => {},
                    _ = serve(address, endpoint, socket, peer, conn, deferred_per_ip) => {},
                }
            });
        }
    }
}

#[inline]
fn local_destination(address: SocketAddr, socket: &TcpStream) -> Option<SocketAddr> {
    if address.ip().is_unspecified() || address.port() == 0 {
        socket.local_addr().ok()
    } else {
        Some(address)
    }
}

async fn serve(
    address: SocketAddr,
    endpoint: ListenerEndpoint,
    mut socket: TcpStream,
    mut peer: SocketAddr,
    mut connections: Connections,
    per_ip_limit: Option<Arc<PerIpLimit>>,
) {
    let ListenerEndpoint {
        handler,
        trusted,
        trusted_proxies,
        max_connections_per_ip,
        ..
    } = endpoint;
    if let Some(destination) = local_destination(address, &socket) {
        connections.addresses = Some(Addresses {
            source: peer,
            destination,
        });
    }
    let mut allow_tcp_fallback = true;
    if let Some(policy) = trusted {
        let source = peer.ip().to_canonical();
        if policy
            .networks
            .iter()
            .any(|network| network.contains(&source))
        {
            match tokio::select! {
                biased;
                _ = connections.drain.cancelled() => return,
                result = timeout(
                    proxy_protocol::HEADER_TIMEOUT,
                    Box::pin(proxy_protocol::read(&mut socket)),
                ) => result,
            } {
                Ok(Ok(Some(addresses))) => {
                    peer = addresses.source;
                    connections.addresses = Some(addresses);
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    tracing::debug!(%peer, %error, "invalid PROXY protocol header");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "PROXY protocol header timed out");
                    return;
                }
            }
        } else if policy.direct_tls {
            allow_tcp_fallback = false;
        } else {
            tracing::debug!(%peer, "untrusted peer on PROXY protocol listener");
            return;
        }
    }
    if max_connections_per_ip > 0
        && let Some(limit) = per_ip_limit
        && !is_trusted_proxy(trusted_proxies.as_deref(), peer.ip())
    {
        match limit.try_acquire(peer.ip(), max_connections_per_ip) {
            Some(guard) => {
                connections.per_ip = Some(PerIpAdmission {
                    _guard: Arc::new(guard),
                });
            }
            None => {
                metrics::global()
                    .total_per_ip_rejected
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    %peer,
                    max_connections_per_ip,
                    "per-IP connection limit reached"
                );
                return;
            }
        }
    }
    match handler {
        Endpoint::Http(server) => {
            Box::pin(server.serve_socket(socket, peer, None, connections)).await;
        }
        Endpoint::Tls(endpoint) => {
            let dispatch = match endpoint
                .inspect(
                    &mut socket,
                    peer.ip(),
                    &connections.drain,
                    allow_tcp_fallback,
                )
                .await
            {
                Ok(dispatch) => dispatch,
                Err(error) => {
                    tracing::debug!(%peer, %error, "TLS listener connection closed");
                    return;
                }
            };
            match dispatch {
                TlsDispatch::Closed => {}
                TlsDispatch::HttpsDirect { server, acceptor } => {
                    Box::pin(server.serve_socket(socket, peer, Some(acceptor), connections)).await;
                }
                TlsDispatch::HttpsBuffered {
                    server,
                    acceptor,
                    prefix,
                } => {
                    configure_tcp_socket_with(&socket, server.tcp_keepalive());
                    if server.needs_conn_monitor() {
                        let local_addr = connections
                            .addresses
                            .map(|a| a.destination)
                            .or_else(|| socket.local_addr().ok())
                            .map_or_else(|| "unknown".to_owned(), |a| a.to_string());
                        let monitor = crate::blocking_telemetry::global().new_conn_monitor(
                            peer.ip().to_canonical(),
                            local_addr,
                            &socket,
                        );
                        connections.monitor = Some(monitor.clone());
                        let buffered = BufferedStream::new(prefix, socket);
                        let wrapped =
                            crate::blocking_telemetry::MonitoredTcpStream::new(buffered, monitor);
                        Box::pin(server.serve_tls(wrapped, peer, acceptor, connections)).await;
                    } else {
                        Box::pin(server.serve_tls(
                            BufferedStream::new(prefix, socket),
                            peer,
                            acceptor,
                            connections,
                        ))
                        .await;
                    }
                }
                TlsDispatch::Stream {
                    proxy,
                    route_index,
                    prefix,
                    sni,
                    handshake_budget,
                } => {
                    let Connections {
                        drain,
                        addresses,
                        admission: _admission,
                        per_ip: _per_ip,
                        ..
                    } = connections;
                    if let Err(error) = Box::pin(proxy.relay_by_index(
                        socket,
                        route_index,
                        prefix,
                        sni,
                        addresses,
                        Some(&drain),
                        handshake_budget,
                    ))
                    .await
                    {
                        tracing::debug!(%peer, %error, "TLS listener connection closed");
                    }
                }
            }
        }
        Endpoint::Stream(proxy) => {
            if let Err(error) = Box::pin(proxy.serve_socket_with_drain(
                socket,
                Some(peer.ip()),
                connections.addresses,
                &connections.drain,
            ))
            .await
            {
                tracing::debug!(%peer, %error, "stream connection closed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::config::{StreamConfig, StreamRouteConfig};

    static CERT_METRICS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn tcp_stream_config(
        listen: SocketAddr,
        upstream: SocketAddr,
        handshake_timeout_secs: u64,
    ) -> StreamConfig {
        StreamConfig {
            listen,
            mode: StreamMode::Tcp,
            certificates: Vec::new(),
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            tls_alpn: Vec::new(),
            routes: vec![StreamRouteConfig {
                sni: None,
                upstreams: vec![upstream.to_string()],
                proxy_protocol: None,
                ..Default::default()
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs,
            max_handshake_bytes: 16384,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        }
    }

    async fn free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    #[test]
    fn connection_limit_admission_counts_clones_as_single_slot() {
        let limit = Arc::new(ConnectionLimit::default());
        let a = limit.admit(2).unwrap();
        let b = limit.admit(2).unwrap();
        assert!(limit.admit(2).is_none());
        // Cloning an Admission (e.g. WebSocket upgrade handoff) must NOT double-count the slot.
        let b_clone = b.clone();
        assert_eq!(limit.active.load(Ordering::Relaxed), 2);
        drop(b);
        assert_eq!(limit.active.load(Ordering::Relaxed), 2);
        drop(a);
        assert_eq!(limit.active.load(Ordering::Relaxed), 1);
        let c = limit.admit(2).unwrap();
        assert_eq!(limit.active.load(Ordering::Relaxed), 2);
        drop(b_clone);
        assert_eq!(limit.active.load(Ordering::Relaxed), 1);
        drop(c);
        assert_eq!(limit.active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn idle_accept_worker_releases_previous_generation_on_reload() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let port = free_port().await;
        let listen = SocketAddr::from(([127, 0, 0, 1], port));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                streams: vec![tcp_stream_config(listen, backend_addr, 2)],
                ..Default::default()
            })
            .await
            .unwrap();

        let weak_old = {
            let map = runtime.endpoints.borrow();
            match &map.get(&listen).unwrap().handler {
                Endpoint::Stream(proxy) => Arc::downgrade(proxy),
                _ => panic!("expected stream endpoint"),
            }
        };
        assert!(weak_old.upgrade().is_some());

        // Reload without sending any new TCP connection to the idle listener.
        runtime
            .apply(Config {
                streams: vec![tcp_stream_config(listen, backend_addr, 3)],
                ..Default::default()
            })
            .await
            .unwrap();

        // Idle accept() worker must wake via endpoints.changed() and drop the old Arc.
        let deadline = Instant::now() + Duration::from_secs(2);
        while weak_old.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "idle accept worker still pinning previous generation Arc"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn reload_changes_bind_ip_on_same_port_and_closes_removed_listeners() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let port = free_port().await;
        let port_b = free_port().await;

        let mut runtime = Runtime::new();
        let cfg = Config {
            streams: vec![
                tcp_stream_config(SocketAddr::from(([0, 0, 0, 0], port)), backend_addr, 2),
                tcp_stream_config(SocketAddr::from(([127, 0, 0, 1], port_b)), backend_addr, 2),
            ],
            ..Default::default()
        };
        runtime.apply(cfg).await.unwrap();
        assert!(!runtime.connections.drain.is_cancelled());

        // Reload: change port from 0.0.0.0 -> 127.0.0.1 on the same port and remove port_b.
        let cfg2 = Config {
            streams: vec![tcp_stream_config(
                SocketAddr::from(([127, 0, 0, 1], port)),
                backend_addr,
                2,
            )],
            ..Default::default()
        };
        runtime.apply(cfg2).await.unwrap();

        // Reload must NOT cancel active connection shutdown drain token.
        assert!(!runtime.connections.drain.is_cancelled());

        // Removed listener on port_b must already be closed before apply() returns.
        assert!(
            TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port_b)))
                .await
                .is_err()
        );

        // Re-adding port_b immediately must succeed without EADDRINUSE.
        let cfg3 = Config {
            streams: vec![
                tcp_stream_config(SocketAddr::from(([127, 0, 0, 1], port)), backend_addr, 2),
                tcp_stream_config(SocketAddr::from(([127, 0, 0, 1], port_b)), backend_addr, 2),
            ],
            ..Default::default()
        };
        runtime.apply(cfg3).await.unwrap();
        assert!(
            TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port_b)))
                .await
                .is_ok()
        );

        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn tls_endpoint_falls_back_to_tcp_on_short_0x16_prefix_and_uses_tcp_timeout() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = backend.accept().await.unwrap();
                let mut data = Vec::new();
                sock.read_to_end(&mut data).await.unwrap();
                sock.write_all(&data).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let endpoint = Arc::new(TlsEndpoint {
            https: None,
            passthrough: None,
            terminate: None,
            tcp: Some(Arc::new(StreamProxy::new(tcp_stream_config(
                "127.0.0.1:9443".parse().unwrap(),
                backend_addr,
                1,
            )))),
        });

        // Case 1: client sends 2 bytes starting with 0x16 and half-closes.
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = frontend.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (mut client, (mut downstream, peer)) = (client.unwrap(), accepted.unwrap());
        let ep = endpoint.clone();
        let task = tokio::spawn(async move {
            match ep
                .inspect(&mut downstream, peer.ip(), &CancellationToken::new(), true)
                .await?
            {
                TlsDispatch::Stream {
                    proxy,
                    route_index,
                    prefix,
                    sni,
                    handshake_budget,
                } => {
                    proxy
                        .relay_by_index(
                            downstream,
                            route_index,
                            prefix,
                            sni,
                            None,
                            None,
                            handshake_budget,
                        )
                        .await
                }
                _ => panic!("expected TCP fallback stream dispatch"),
            }
        });
        client.write_all(&[0x16, 0x00]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, vec![0x16, 0x00]);
        task.await.unwrap().unwrap();

        // Case 2: client sends 1 byte 0x16 and waits -> tcp handshake_timeout (1s) triggers fallback!
        let (client, accepted) = tokio::join!(TcpStream::connect(front_addr), frontend.accept());
        let (mut client, (mut downstream, peer)) = (client.unwrap(), accepted.unwrap());
        let ep = endpoint.clone();
        let task = tokio::spawn(async move {
            match ep
                .inspect(&mut downstream, peer.ip(), &CancellationToken::new(), true)
                .await?
            {
                TlsDispatch::Stream {
                    proxy,
                    route_index,
                    prefix,
                    sni,
                    handshake_budget,
                } => {
                    proxy
                        .relay_by_index(
                            downstream,
                            route_index,
                            prefix,
                            sni,
                            None,
                            None,
                            handshake_budget,
                        )
                        .await
                }
                _ => panic!("expected TCP fallback stream dispatch"),
            }
        });
        let started = Instant::now();
        client.write_all(&[0x16]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, vec![0x16]);
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "expected tcp handshake_timeout (1s), not 10s default"
        );
        task.await.unwrap().unwrap();
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_with_force_interrupts_long_grace_period() {
        let runtime = Runtime::new();
        let force = runtime.connections.force.clone();
        runtime.connections.tasks.spawn(async move {
            force.cancelled().await;
        });
        let trigger = tokio::sync::Notify::new();
        let started = Instant::now();
        let (_, ()) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                trigger.notify_one();
            },
            runtime.shutdown_with_force(Duration::from_secs(30), trigger.notified()),
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "second shutdown signal did not interrupt 30s grace period"
        );
    }

    fn build_tls_client_hello_record(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut handshake = vec![1];
        let body_len = body.len() as u32;
        handshake.extend_from_slice(&body_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[tokio::test]
    async fn shared_tls_port_reload_drops_previous_server_while_passthrough_tunnel_stays_open() {
        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let cert = rcgen::generate_simple_self_signed(vec!["web.example.com".to_owned()]).unwrap();
        let temp_dir = std::env::temp_dir().join(format!(
            "raddy-shared-tls-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let cert_path = temp_dir.join("cert.pem");
        let key_path = temp_dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let http_port = free_port().await;
        let shared_port = free_port().await;
        let http_addr = SocketAddr::from(([127, 0, 0, 1], http_port));
        let shared_addr = SocketAddr::from(([127, 0, 0, 1], shared_port));

        let make_config = |idle_timeout_secs: u64| Config {
            http_addr,
            https_addr: shared_addr,
            data_dir: temp_dir.clone(),
            sites: vec![crate::config::SiteConfig {
                hosts: vec!["web.example.com".to_owned()],
                tls: true,
                certificate_file: Some(cert_path.clone()),
                private_key_file: Some(key_path.clone()),
                upstreams: vec!["http://127.0.0.1:9".to_owned()],
                ..Default::default()
            }],
            streams: vec![StreamConfig {
                listen: shared_addr,
                mode: StreamMode::TlsPassthrough,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![StreamRouteConfig {
                    sni: Some("reality.example.com".to_owned()),
                    upstreams: vec![backend_addr.to_string()],
                    proxy_protocol: None,
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs,
                handshake_timeout_secs: 5,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            }],
            ..Default::default()
        };

        let mut runtime = Runtime::new();
        runtime.apply(make_config(30)).await.unwrap();

        let (weak_tls_endpoint, weak_https_server, weak_http_server) = {
            let map = runtime.endpoints.borrow();
            let (weak_tls, weak_https) = match &map.get(&shared_addr).unwrap().handler {
                Endpoint::Tls(tls) => (
                    Arc::downgrade(tls),
                    Arc::downgrade(&tls.https.as_ref().unwrap().server),
                ),
                _ => panic!("expected shared TLS endpoint"),
            };
            let weak_http = match &map.get(&http_addr).unwrap().handler {
                Endpoint::Http(server) => Arc::downgrade(server),
                _ => panic!("expected HTTP endpoint"),
            };
            (weak_tls, weak_https, weak_http)
        };
        assert!(weak_tls_endpoint.upgrade().is_some());
        assert!(weak_https_server.upgrade().is_some());
        assert!(weak_http_server.upgrade().is_some());

        // Open a long-lived REALITY-style TLS passthrough tunnel on the shared HTTPS port.
        let hello = build_tls_client_hello_record("reality.example.com");
        let mut client = TcpStream::connect(shared_addr).await.unwrap();
        client.write_all(&hello).await.unwrap();

        let (mut backend_sock, _) = timeout(Duration::from_secs(3), backend.accept())
            .await
            .unwrap()
            .unwrap();
        let mut received_hello = vec![0u8; hello.len()];
        backend_sock.read_exact(&mut received_hello).await.unwrap();
        assert_eq!(received_hello, hello);
        backend_sock.write_all(b"reality-ok").await.unwrap();
        let mut ack = [0u8; 10];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"reality-ok");

        // Trigger a reload (SIGUSR1 equivalent) while the passthrough tunnel remains open.
        runtime.apply(make_config(45)).await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while weak_tls_endpoint.upgrade().is_some()
            || weak_https_server.upgrade().is_some()
            || weak_http_server.upgrade().is_some()
        {
            assert!(
                Instant::now() < deadline,
                "active TLS passthrough tunnel pinned previous generation Server/TlsEndpoint after reload"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Confirm the open passthrough tunnel continues relaying after reload.
        client.write_all(b"after-reload").await.unwrap();
        let mut msg = [0u8; 12];
        backend_sock.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"after-reload");
        backend_sock.write_all(b"still-open").await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"still-open");

        drop(client);
        drop(backend_sock);
        runtime.shutdown(Duration::from_secs(1)).await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn serve_future_is_compact_when_https_tail_calls_are_boxed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (_client, (socket, peer)) = (client.unwrap(), accepted.unwrap());
        let endpoint = ListenerEndpoint {
            handler: Endpoint::Tls(Arc::new(TlsEndpoint::default())),
            trusted: None,
            trusted_proxies: None,
            max_connections: 0,
            max_connections_per_ip: 0,
        };
        let fut = serve(addr, endpoint, socket, peer, Connections::default(), None);
        let fut_size = std::mem::size_of_val(&fut);
        assert!(
            fut_size < 2048,
            "serve() future size ({fut_size} bytes) is unexpectedly large; HTTPS tail calls should stay boxed"
        );
    }

    #[tokio::test]
    async fn shared_tls_port_ip_filtered_passthrough_falls_back_to_https_for_non_matching_ip() {
        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let cert = rcgen::generate_simple_self_signed(vec!["web.example.com".to_owned()]).unwrap();
        let temp_dir = std::env::temp_dir().join(format!(
            "raddy-shared-ip-fallback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let cert_path = temp_dir.join("cert.pem");
        let key_path = temp_dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let passthrough_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let passthrough_addr = passthrough_backend.local_addr().unwrap();
        let http_port = free_port().await;
        let shared_port = free_port().await;
        let http_addr = SocketAddr::from(([127, 0, 0, 1], http_port));
        let shared_addr = SocketAddr::from(([127, 0, 0, 1], shared_port));

        let mut proxy_protocol_accept = BTreeMap::new();
        proxy_protocol_accept.insert(
            shared_port,
            crate::config::ProxyAccept::Required(vec!["127.0.0.1/32".to_owned()]),
        );

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                http_addr,
                https_addr: shared_addr,
                data_dir: temp_dir.clone(),
                proxy_protocol_accept,
                sites: vec![crate::config::SiteConfig {
                    hosts: vec!["web.example.com".to_owned()],
                    tls: true,
                    certificate_file: Some(cert_path),
                    private_key_file: Some(key_path),
                    upstreams: vec!["http://127.0.0.1:9".to_owned()],
                    ..Default::default()
                }],
                streams: vec![StreamConfig {
                    listen: shared_addr,
                    mode: StreamMode::TlsPassthrough,
                    certificates: Vec::new(),
                    tls_alpn: Vec::new(),
                    routes: vec![StreamRouteConfig {
                        sni: Some("web.example.com".to_owned()),
                        remote_ip: vec!["198.51.100.0/24".to_owned()],
                        upstreams: vec![passthrough_addr.to_string()],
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
                }],
                ..Default::default()
            })
            .await
            .unwrap();

        let tls_ep = {
            let map = runtime.endpoints.borrow();
            match &map.get(&shared_addr).unwrap().handler {
                Endpoint::Tls(ep) => ep.clone(),
                _ => panic!("expected shared TLS endpoint"),
            }
        };

        let hello = build_tls_client_hello_record("web.example.com");

        // 1) Non-matching IP on shared port 443 where no passthrough route can match that IP
        // must take the zero-overhead HttpsDirect fast path without reading from the socket.
        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(TcpStream::connect(probe_addr), probe_listener.accept());
        let (_client, (mut downstream, _)) = (client.unwrap(), accepted.unwrap());
        let dispatch = tls_ep
            .clone()
            .inspect(
                &mut downstream,
                "203.0.113.10".parse().unwrap(),
                &CancellationToken::new(),
                true,
            )
            .await
            .unwrap();
        assert!(
            matches!(dispatch, TlsDispatch::HttpsDirect { .. }),
            "non-matching IP should bypass SNI inspection via HttpsDirect when no passthrough route can match it"
        );

        // 2) When another passthrough route can match the IP (e.g., unconditional SNI),
        // non-matching IP sending `web.example.com` still falls through cleanly to HttpsBuffered.
        let mixed_ep = Arc::new(TlsEndpoint {
            https: tls_ep.https.as_ref().map(|h| HttpsEndpoint {
                server: h.server.clone(),
                acceptor: h.acceptor.clone(),
            }),
            terminate: None,
            passthrough: Some(Arc::new(
                StreamProxy::try_new(StreamConfig {
                    listen: shared_addr,
                    mode: StreamMode::TlsPassthrough,
                    certificates: Vec::new(),
                    tls_alpn: Vec::new(),
                    routes: vec![
                        StreamRouteConfig {
                            sni: Some("web.example.com".to_owned()),
                            remote_ip: vec!["198.51.100.0/24".to_owned()],
                            upstreams: vec![passthrough_addr.to_string()],
                            ..Default::default()
                        },
                        StreamRouteConfig {
                            sni: Some("other.example.com".to_owned()),
                            upstreams: vec![passthrough_addr.to_string()],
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
                .unwrap(),
            )),
            tcp: None,
        });
        let (client2, accepted2) =
            tokio::join!(TcpStream::connect(probe_addr), probe_listener.accept());
        let (mut client2, (mut downstream2, _)) = (client2.unwrap(), accepted2.unwrap());
        client2.write_all(&hello).await.unwrap();
        let dispatch2 = mixed_ep
            .inspect(
                &mut downstream2,
                "203.0.113.10".parse().unwrap(),
                &CancellationToken::new(),
                true,
            )
            .await
            .unwrap();
        assert!(
            matches!(dispatch2, TlsDispatch::HttpsBuffered { .. }),
            "non-matching IP on mixed passthrough listener should fall through to HttpsBuffered"
        );

        // 3) Matching IP via incoming PROXY protocol v2 end-to-end on shared port 443 goes to passthrough.
        let pp_v2 = proxy_protocol::encode(
            proxy_protocol::Version::V2,
            Some(Addresses {
                source: "198.51.100.42:40000".parse().unwrap(),
                destination: shared_addr,
            }),
        );
        let mut matched_client = TcpStream::connect(shared_addr).await.unwrap();
        matched_client.write_all(pp_v2.as_slice()).await.unwrap();
        matched_client.write_all(&hello).await.unwrap();

        let (mut backend_sock, _) = timeout(Duration::from_secs(3), passthrough_backend.accept())
            .await
            .unwrap()
            .unwrap();
        let mut received = vec![0u8; hello.len()];
        backend_sock.read_exact(&mut received).await.unwrap();
        assert_eq!(received, hello);
        backend_sock.write_all(b"pt-ok").await.unwrap();
        let mut reply = [0u8; 5];
        matched_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pt-ok");

        drop(matched_client);
        drop(backend_sock);
        runtime.shutdown(Duration::from_secs(1)).await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn layer4_proxy_protocol_source_ip_drives_remote_ip_routing_end_to_end() {
        let mobile_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mobile_addr = mobile_backend.local_addr().unwrap();
        let default_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let default_addr = default_backend.local_addr().unwrap();
        let port = free_port().await;
        let listen = SocketAddr::from(([127, 0, 0, 1], port));

        let mobile_task = tokio::spawn(async move {
            let (mut sock, _) = mobile_backend.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"mob!").await.unwrap();
        });
        let default_task = tokio::spawn(async move {
            let (mut sock, _) = default_backend.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"def!").await.unwrap();
        });

        let mut proxy_protocol_accept = BTreeMap::new();
        proxy_protocol_accept.insert(
            port,
            crate::config::ProxyAccept::Required(vec!["127.0.0.1/32".to_owned()]),
        );

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                proxy_protocol_accept,
                streams: vec![StreamConfig {
                    listen,
                    mode: StreamMode::Tcp,
                    certificates: Vec::new(),
                    tls_alpn: Vec::new(),
                    routes: vec![
                        StreamRouteConfig {
                            remote_ip: vec!["100.64.0.0/10".to_owned()],
                            upstreams: vec![mobile_addr.to_string()],
                            ..Default::default()
                        },
                        StreamRouteConfig {
                            upstreams: vec![default_addr.to_string()],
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
                }],
                ..Default::default()
            })
            .await
            .unwrap();

        for (src_ip, expected) in [
            ("100.64.9.9:50001", b"mob!"),
            ("203.0.113.9:50002", b"def!"),
        ] {
            let header = proxy_protocol::encode(
                proxy_protocol::Version::V2,
                Some(Addresses {
                    source: src_ip.parse().unwrap(),
                    destination: listen,
                }),
            );
            let mut client = TcpStream::connect(listen).await.unwrap();
            client.write_all(header.as_slice()).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 4];
            client.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, expected);
        }

        mobile_task.await.unwrap();
        default_task.await.unwrap();
        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn max_connections_per_ip_enforces_limit_with_proxy_protocol_and_cleans_up() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let port = free_port().await;
        let listen = SocketAddr::from(([127, 0, 0, 1], port));

        let backend_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = sock.write_all(b"ok").await;
                    let mut buf = [0u8; 16];
                    while sock.read(&mut buf).await.unwrap_or(0) > 0 {}
                });
            }
        });

        let mut proxy_protocol_accept = BTreeMap::new();
        proxy_protocol_accept.insert(
            port,
            crate::config::ProxyAccept::Required(vec!["127.0.0.1/32".to_owned()]),
        );

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                max_connections_per_ip: 1,
                proxy_protocol_accept,
                streams: vec![tcp_stream_config(listen, backend_addr, 2)],
                ..Default::default()
            })
            .await
            .unwrap();

        let connect_as = |src: &'static str| async move {
            let header = proxy_protocol::encode(
                proxy_protocol::Version::V2,
                Some(Addresses {
                    source: src.parse().unwrap(),
                    destination: listen,
                }),
            );
            let mut client = TcpStream::connect(listen).await.unwrap();
            client.write_all(header.as_slice()).await.unwrap();
            client
        };

        // First connection from 198.51.100.1 succeeds.
        let mut c1 = connect_as("198.51.100.1:40001").await;
        let mut ack = [0u8; 2];
        c1.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");

        // Second simultaneous connection from SAME PROXY source IP 198.51.100.1 is rejected!
        let rejected_before = metrics::global()
            .total_per_ip_rejected
            .load(Ordering::Relaxed);
        let mut c1_dup = connect_as("198.51.100.1:40002").await;
        let mut buf = [0u8; 2];
        assert!(
            c1_dup.read_exact(&mut buf).await.is_err(),
            "second concurrent connection from same IP must be rejected"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while metrics::global()
            .total_per_ip_rejected
            .load(Ordering::Relaxed)
            == rejected_before
        {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Distinct PROXY source IP 198.51.100.2 (still arriving from trusted 127.0.0.1!) succeeds!
        let mut c2 = connect_as("198.51.100.2:40003").await;
        c2.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");

        // Closing c1 releases its per-IP slot so 198.51.100.1 can connect again.
        drop(c1);
        let deadline = Instant::now() + Duration::from_secs(2);
        while runtime
            .per_ip_limit
            .current_count("198.51.100.1".parse().unwrap())
            > 0
        {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut c3 = connect_as("198.51.100.1:40004").await;
        c3.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");

        drop(c2);
        drop(c3);
        backend_task.await.unwrap();
        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn metrics_listener_starts_reloads_and_stops_cleanly() {
        let port1 = free_port().await;
        let port2 = free_port().await;
        let addr1 = SocketAddr::from(([127, 0, 0, 1], port1));
        let addr2 = SocketAddr::from(([127, 0, 0, 1], port2));
        let stream_port = free_port().await;
        let stream_addr = SocketAddr::from(([127, 0, 0, 1], stream_port));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                metrics_addr: Some(addr1.into()),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();

        let scrape = |addr: SocketAddr, path: &'static str| async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        };

        let prom = scrape(addr1, "/metrics").await;
        assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(prom.contains("raddy_active_connections{kind=\"stream\"}"));

        let json = scrape(addr1, "/metrics?format=json").await;
        assert!(json.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(json.contains("\"active_connections\""));

        // Reload metrics_addr from addr1 -> addr2: addr1 closes and addr2 serves /healthz.
        runtime
            .apply(Config {
                metrics_addr: Some(addr2.into()),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(TcpStream::connect(addr1).await.is_err());
        let health = scrape(addr2, "/healthz").await;
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));

        // Reload metrics_addr -> None: addr2 closes cleanly.
        runtime
            .apply(Config {
                metrics_addr: None,
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(TcpStream::connect(addr2).await.is_err());

        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_metrics_listener_starts_reloads_protects_files_and_cleans_up() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let base = std::env::temp_dir().join(format!("raddy-um-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let sock1 = base.join("m1.sock");
        let sock2 = base.join("m2.sock");
        let regular_file = base.join("keep.txt");
        std::fs::write(&regular_file, b"important").unwrap();

        // Pre-create a stale socket at sock1 to verify safe stale-socket replacement.
        {
            let _stale = std::os::unix::net::UnixListener::bind(&sock1).unwrap();
        }
        assert!(sock1.exists());

        let stream_port = free_port().await;
        let stream_addr = SocketAddr::from(([127, 0, 0, 1], stream_port));

        let scrape_unix = |path: PathBuf, target: &'static str| async move {
            let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
            s.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        };

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(sock1.clone())),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();

        let meta1 = std::fs::symlink_metadata(&sock1).unwrap();
        assert_eq!(meta1.permissions().mode() & 0o777, 0o660);
        let ino1 = meta1.ino();

        let prom = scrape_unix(sock1.clone(), "/metrics").await;
        assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(prom.contains("raddy_uptime_since_reload_seconds"));

        let json = scrape_unix(sock1.clone(), "/metrics?format=json").await;
        assert!(json.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(json.contains("\"since_reload_seconds\""));

        // Reloading with the same Unix metrics_addr keeps the existing socket (same inode).
        runtime
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(sock1.clone())),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(std::fs::symlink_metadata(&sock1).unwrap().ino(), ino1);

        // Reloading to a regular file path must fail without touching the file or sock1.
        let err = runtime
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(regular_file.clone())),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await;
        assert!(err.is_err());
        assert_eq!(std::fs::read(&regular_file).unwrap(), b"important");
        assert!(
            scrape_unix(sock1.clone(), "/healthz")
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );

        // Reloading sock1 -> sock2 removes sock1 and serves /healthz on sock2 (0o660).
        runtime
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(sock2.clone())),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            !sock1.exists(),
            "previous Unix metrics socket must be unlinked"
        );
        assert_eq!(
            std::fs::symlink_metadata(&sock2)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o660
        );
        assert!(
            scrape_unix(sock2.clone(), "/healthz")
                .await
                .starts_with("HTTP/1.1 200 OK\r\n")
        );

        // Clean shutdown removes sock2.
        runtime.shutdown(Duration::from_secs(1)).await;
        assert!(
            !sock2.exists(),
            "Unix metrics socket must be removed on shutdown"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_metrics_refuses_active_hijack_preserves_symlink_alias_and_cleans_unused_inherited()
     {
        use std::os::unix::fs::MetadataExt;

        let base = std::env::temp_dir().join(format!("raddy-f03-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        let link_dir = base.join("link");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let real_sock = real_dir.join("m.sock");
        let alias_sock = link_dir.join("m.sock");

        let stream_port = free_port().await;
        let stream_addr = SocketAddr::from(([127, 0, 0, 1], stream_port));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(real_sock.clone())),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        let ino_before = std::fs::symlink_metadata(&real_sock).unwrap().ino();

        // F-03(a): Second process / bind attempt against an active socket must fail without hijacking it.
        let hijack_err = metrics::bind_unix_metrics_listener(&real_sock).unwrap_err();
        assert!(
            format!("{hijack_err:#}").contains("already in use"),
            "expected active socket refusal, got {hijack_err:#}"
        );
        assert_eq!(
            std::fs::symlink_metadata(&real_sock).unwrap().ino(),
            ino_before
        );

        // F-03(b): Reloading between symlink aliases must hit keep_metrics and keep the socket alive!
        runtime
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(alias_sock.clone())),
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            real_sock.exists(),
            "socket must not disappear on symlink alias reload"
        );
        assert_eq!(
            std::fs::symlink_metadata(&real_sock).unwrap().ino(),
            ino_before
        );

        // Verify live /healthz still responds through the symlink alias.
        let mut s = tokio::net::UnixStream::connect(&alias_sock).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .starts_with("HTTP/1.1 200 OK\r\n")
        );

        runtime.shutdown(Duration::from_secs(1)).await;
        assert!(!real_sock.exists());

        // F-06: Percent-encoding round-trips paths containing `,`, `=`, `%`, and unused inherited
        // Unix metrics socket is cleaned up when the new config removes `metrics_addr`.
        let tricky = "/tmp/a,b=c%20/metrics.sock";
        assert_eq!(
            decode_inherited_path(&encode_inherited_path(tricky)).as_deref(),
            Some(tricky)
        );

        let orphan_sock = real_dir.join("orphan.sock");
        let std_unix = std::os::unix::net::UnixListener::bind(&orphan_sock).unwrap();
        let mut child_rt = Runtime::new();
        child_rt.inherited_metrics = Some(InheritedMetricsListener::Unix(
            orphan_sock.clone(),
            std_unix,
        ));
        child_rt
            .apply(Config {
                metrics_addr: None,
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            !orphan_sock.exists(),
            "unused inherited Unix metrics socket must be unlinked when metrics_addr is removed"
        );

        // Implicit default metrics socket must be best-effort (warns and continues if path cannot bind).
        let blocked_dir = real_dir.join("not-a-dir");
        std::fs::write(&blocked_dir, b"file").unwrap();
        child_rt
            .apply(Config {
                metrics_addr: Some(MetricsAddr::Unix(blocked_dir.join("metrics.sock"))),
                metrics_addr_implicit: true,
                streams: vec![tcp_stream_config(
                    stream_addr,
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(child_rt.metrics_listener.is_none());

        child_rt.shutdown(Duration::from_secs(1)).await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn reload_swaps_ports_between_metrics_addr_and_regular_listener() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = backend.accept().await.unwrap();
                let mut buf = [0u8; 4];
                sock.read_exact(&mut buf).await.unwrap();
                sock.write_all(b"pong").await.unwrap();
            }
        });

        let port_a = free_port().await;
        let port_b = free_port().await;
        let addr_a = SocketAddr::from(([127, 0, 0, 1], port_a));
        let addr_b = SocketAddr::from(([127, 0, 0, 1], port_b));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                metrics_addr: Some(addr_b.into()),
                streams: vec![tcp_stream_config(addr_a, backend_addr, 2)],
                ..Default::default()
            })
            .await
            .unwrap();

        let mut s = TcpStream::connect(addr_a).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
        drop(s);

        // Simultaneously swap ports: stream moves A -> B, metrics moves B -> A!
        runtime
            .apply(Config {
                metrics_addr: Some(addr_a.into()),
                streams: vec![tcp_stream_config(addr_b, backend_addr, 2)],
                ..Default::default()
            })
            .await
            .unwrap();

        // New stream listener on addr_b works.
        let mut s2 = TcpStream::connect(addr_b).await.unwrap();
        s2.write_all(b"ping").await.unwrap();
        s2.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
        drop(s2);

        // New metrics listener on addr_a serves /healthz.
        let mut m = TcpStream::connect(addr_a).await.unwrap();
        m.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        m.read_to_end(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp)
                .unwrap()
                .starts_with("HTTP/1.1 200 OK\r\n")
        );

        echo.await.unwrap();
        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn cert_expiry_metrics_clear_on_https_removal_and_survive_failed_reload() {
        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let host_v1 = "cert-metrics-v1.example.com";
        let host_rejected = "cert-metrics-rejected.example.com";
        let cert1 = rcgen::generate_simple_self_signed(vec![host_v1.to_owned()]).unwrap();
        let cert2 = rcgen::generate_simple_self_signed(vec![host_rejected.to_owned()]).unwrap();
        let temp_dir = std::env::temp_dir().join(format!(
            "raddy-cert-metrics-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let cert1_path = temp_dir.join("cert1.pem");
        let key1_path = temp_dir.join("key1.pem");
        let cert2_path = temp_dir.join("cert2.pem");
        let key2_path = temp_dir.join("key2.pem");
        std::fs::write(&cert1_path, cert1.cert.pem()).unwrap();
        std::fs::write(&key1_path, cert1.signing_key.serialize_pem()).unwrap();
        std::fs::write(&cert2_path, cert2.cert.pem()).unwrap();
        std::fs::write(&key2_path, cert2.signing_key.serialize_pem()).unwrap();

        let http_port = free_port().await;
        let https_port = free_port().await;
        let http_addr = SocketAddr::from(([127, 0, 0, 1], http_port));
        let https_addr = SocketAddr::from(([127, 0, 0, 1], https_port));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                http_addr,
                https_addr,
                data_dir: temp_dir.clone(),
                sites: vec![crate::config::SiteConfig {
                    hosts: vec![host_v1.to_owned()],
                    tls: true,
                    certificate_file: Some(cert1_path),
                    private_key_file: Some(key1_path),
                    upstreams: vec!["http://127.0.0.1:9".to_owned()],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();

        assert!(
            metrics::global()
                .cert_expiries()
                .iter()
                .any(|(h, _)| h == host_v1),
            "initial apply must publish cert expiry after commit"
        );

        // Hold an occupied port so the next reload fails to bind `metrics_addr` AFTER provisioning cert2.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let failed = runtime
            .apply(Config {
                http_addr,
                https_addr,
                metrics_addr: Some(occupied_addr.into()),
                data_dir: temp_dir.clone(),
                sites: vec![crate::config::SiteConfig {
                    hosts: vec![host_rejected.to_owned()],
                    tls: true,
                    certificate_file: Some(cert2_path),
                    private_key_file: Some(key2_path),
                    upstreams: vec!["http://127.0.0.1:9".to_owned()],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await;
        assert!(
            failed.is_err(),
            "reload with occupied metrics_addr must fail"
        );
        let expiries_after_fail = metrics::global().cert_expiries();
        assert!(
            expiries_after_fail.iter().any(|(h, _)| h == host_v1),
            "failed reload must preserve active cert expiry metrics"
        );
        assert!(
            expiries_after_fail.iter().all(|(h, _)| h != host_rejected),
            "failed reload must not publish rejected config's cert expiries"
        );
        drop(occupied);

        // Successful reload removing all HTTPS sites must clear stale cert expiry metrics.
        let stream_port = free_port().await;
        runtime
            .apply(Config {
                streams: vec![tcp_stream_config(
                    SocketAddr::from(([127, 0, 0, 1], stream_port)),
                    "127.0.0.1:9".parse().unwrap(),
                    2,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            metrics::global()
                .cert_expiries()
                .iter()
                .all(|(h, _)| h != host_v1),
            "removing all HTTPS sites on reload must clear stale cert expiry entries"
        );

        runtime.shutdown(Duration::from_secs(1)).await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn trusted_proxies_are_exempt_from_max_connections_per_ip_while_untrusted_peers_are_capped()
     {
        let http_port = free_port().await;
        let http_addr = SocketAddr::from(([127, 0, 0, 1], http_port));
        let site = crate::config::SiteConfig {
            hosts: vec!["example.com".to_owned()],
            tls: false,
            responses: vec![crate::config::RespondConfig {
                path: None,
                status: 200,
                implicit_status: false,
                body: "ok".to_owned(),
                headers: Default::default(),
                headers_ordered: Vec::new(),
                close: false,
            }],
            ..Default::default()
        };

        // Part 1: Direct accept() path — 127.0.0.1 is in trusted_proxies, so 3 concurrent
        // keep-alive connections succeed despite max_connections_per_ip = 1.
        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                http_addr,
                max_connections_per_ip: 1,
                trusted_proxies: vec!["127.0.0.1/32".to_owned()],
                sites: vec![site.clone()],
                ..Default::default()
            })
            .await
            .unwrap();

        async fn send_http_req(stream: &mut TcpStream) {
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 256];
            let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let text = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(
                text.starts_with("HTTP/1.1 200 OK\r\n"),
                "unexpected response: {text:?}"
            );
        }

        let mut c1 = TcpStream::connect(http_addr).await.unwrap();
        let mut c2 = TcpStream::connect(http_addr).await.unwrap();
        let mut c3 = TcpStream::connect(http_addr).await.unwrap();
        send_http_req(&mut c1).await;
        send_http_req(&mut c2).await;
        send_http_req(&mut c3).await;
        drop((c1, c2, c3));

        // Part 2: PROXY protocol serve() path — trusted Cloudflare edge IPs are exempt while
        // untrusted direct client IPs are capped at max_connections_per_ip = 1.
        let mut proxy_protocol_accept = BTreeMap::new();
        proxy_protocol_accept.insert(
            http_port,
            crate::config::ProxyAccept::Required(vec!["127.0.0.1/32".to_owned()]),
        );
        runtime
            .apply(Config {
                http_addr,
                max_connections_per_ip: 1,
                trusted_proxies: vec!["cloudflare".to_owned()],
                proxy_protocol_accept,
                sites: vec![site],
                ..Default::default()
            })
            .await
            .unwrap();

        let connect_with_pp = |src: &'static str| async move {
            let header = proxy_protocol::encode(
                proxy_protocol::Version::V2,
                Some(Addresses {
                    source: src.parse().unwrap(),
                    destination: http_addr,
                }),
            );
            let mut client = TcpStream::connect(http_addr).await.unwrap();
            client.write_all(header.as_slice()).await.unwrap();
            client
        };

        // Three simultaneous connections from the same Cloudflare edge IP succeed.
        let mut cf1 = connect_with_pp("173.245.48.10:41001").await;
        let mut cf2 = connect_with_pp("173.245.48.10:41002").await;
        let mut cf3 = connect_with_pp("173.245.48.10:41003").await;
        send_http_req(&mut cf1).await;
        send_http_req(&mut cf2).await;
        send_http_req(&mut cf3).await;
        drop((cf1, cf2, cf3));

        // Untrusted client IP is still capped at 1 concurrent connection.
        let mut u1 = connect_with_pp("198.51.100.77:42001").await;
        send_http_req(&mut u1).await;

        let mut u2 = connect_with_pp("198.51.100.77:42002").await;
        let _ = u2
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await;
        let mut buf = [0u8; 64];
        let read_res = timeout(Duration::from_secs(2), u2.read(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "second concurrent connection from untrusted IP must be closed, got {read_res:?}"
        );

        drop((u1, u2));
        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn proxy_protocol_read_cancels_immediately_on_drain() {
        let port = free_port().await;
        let listen = SocketAddr::from(([127, 0, 0, 1], port));
        let mut proxy_protocol_accept = BTreeMap::new();
        proxy_protocol_accept.insert(
            port,
            crate::config::ProxyAccept::Required(vec!["127.0.0.1/32".to_owned()]),
        );

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                proxy_protocol_accept,
                streams: vec![tcp_stream_config(listen, "127.0.0.1:9".parse().unwrap(), 5)],
                ..Default::default()
            })
            .await
            .unwrap();

        // Connect from trusted 127.0.0.1 and stall without sending the PROXY protocol header.
        let _stalled = TcpStream::connect(listen).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Shutdown must cancel proxy_protocol::read immediately rather than waiting 5s HEADER_TIMEOUT.
        let started = Instant::now();
        runtime.shutdown(Duration::from_secs(10)).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown hung on stalled proxy_protocol::read ({:?})",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn shared_tls_and_tcp_ip_allowlisted_listener_rejects_non_matching_ip_immediately() {
        let port = free_port().await;
        let listen = SocketAddr::from(([127, 0, 0, 1], port));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                streams: vec![
                    StreamConfig {
                        listen,
                        mode: StreamMode::TlsPassthrough,
                        certificates: Vec::new(),
                        tls_alpn: Vec::new(),
                        routes: vec![StreamRouteConfig {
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
                    },
                    StreamConfig {
                        listen,
                        mode: StreamMode::Tcp,
                        certificates: Vec::new(),
                        tls_alpn: Vec::new(),
                        routes: vec![StreamRouteConfig {
                            sni: None,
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
                    },
                ],
                ..Default::default()
            })
            .await
            .unwrap();

        // Connect from 127.0.0.1 (not in 198.51.100.0/24) and send zero bytes.
        // TlsEndpoint::inspect must return TlsDispatch::Closed immediately without waiting 30s.
        let mut client = TcpStream::connect(listen).await.unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 16];
        let read_res = timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .expect("non-matching IP must be closed immediately without waiting handshake_timeout");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "expected immediate EOF/close, got {read_res:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "expected immediate rejection, took {:?}",
            started.elapsed()
        );

        runtime.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn trusted_proxies_exempt_layer4_stream_and_non_https_shared_tls_from_per_ip_limit() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = backend.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = sock.write_all(b"ok").await;
                    let mut buf = [0u8; 16];
                    while sock.read(&mut buf).await.unwrap_or(0) > 0 {}
                });
            }
        });

        // 1. Standalone Layer 4 Endpoint::Stream (sites is empty!) with max_connections_per_ip = 1
        //    and trusted_proxies = ["127.0.0.1/32"]: 3 concurrent connections from 127.0.0.1 succeed.
        let stream_port = free_port().await;
        let stream_addr = SocketAddr::from(([127, 0, 0, 1], stream_port));
        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                max_connections_per_ip: 1,
                trusted_proxies: vec!["127.0.0.1/32".to_owned()],
                streams: vec![tcp_stream_config(stream_addr, backend_addr, 2)],
                ..Default::default()
            })
            .await
            .unwrap();

        let mut s1 = TcpStream::connect(stream_addr).await.unwrap();
        let mut s2 = TcpStream::connect(stream_addr).await.unwrap();
        let mut s3 = TcpStream::connect(stream_addr).await.unwrap();
        let mut ack = [0u8; 2];
        s1.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        s2.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        s3.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        drop((s1, s2, s3));

        // 2. Non-HTTPS shared Endpoint::Tls (TlsPassthrough + Tcp on same port, sites is empty!)
        //    with PROXY protocol: Cloudflare trusted proxy IP is exempt, untrusted client IP is capped.
        let shared_port = free_port().await;
        let shared_addr = SocketAddr::from(([127, 0, 0, 1], shared_port));
        let mut proxy_protocol_accept = BTreeMap::new();
        proxy_protocol_accept.insert(
            shared_port,
            crate::config::ProxyAccept::Required(vec!["127.0.0.1/32".to_owned()]),
        );
        runtime
            .apply(Config {
                max_connections_per_ip: 1,
                trusted_proxies: vec!["cloudflare".to_owned()],
                proxy_protocol_accept,
                streams: vec![
                    StreamConfig {
                        listen: shared_addr,
                        mode: StreamMode::TlsPassthrough,
                        certificates: Vec::new(),
                        tls_alpn: Vec::new(),
                        routes: vec![StreamRouteConfig {
                            sni: Some("app.example.com".to_owned()),
                            upstreams: vec![backend_addr.to_string()],
                            ..Default::default()
                        }],
                        connect_timeout_secs: 2,
                        idle_timeout_secs: 5,
                        handshake_timeout_secs: 2,
                        max_handshake_bytes: 16384,
                        tls_internal: false,
                        tls_on_demand: false,
                        tls_acme: false,
                        dns_provider: None,
                        max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
                    },
                    tcp_stream_config(shared_addr, backend_addr, 2),
                ],
                ..Default::default()
            })
            .await
            .unwrap();

        let connect_pp_tcp = |src: &'static str| async move {
            let header = proxy_protocol::encode(
                proxy_protocol::Version::V2,
                Some(Addresses {
                    source: src.parse().unwrap(),
                    destination: shared_addr,
                }),
            );
            let mut client = TcpStream::connect(shared_addr).await.unwrap();
            client.write_all(header.as_slice()).await.unwrap();
            // Send non-TLS first byte so TlsEndpoint routes immediately to the TCP fallback backend.
            client.write_all(b"X").await.unwrap();
            client
        };

        let mut cf1 = connect_pp_tcp("173.245.48.20:43001").await;
        let mut cf2 = connect_pp_tcp("173.245.48.20:43002").await;
        cf1.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        cf2.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        drop((cf1, cf2));

        let mut u1 = connect_pp_tcp("198.51.100.55:44001").await;
        u1.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");

        let mut u2 = connect_pp_tcp("198.51.100.55:44002").await;
        let mut buf = [0u8; 2];
        assert!(
            timeout(Duration::from_secs(2), u2.read_exact(&mut buf))
                .await
                .unwrap()
                .is_err(),
            "second concurrent connection from untrusted IP must be rejected on non-HTTPS Endpoint::Tls"
        );

        drop((u1, u2));
        runtime.shutdown(Duration::from_secs(1)).await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn non_conflicting_metrics_addr_bind_failure_preserves_live_listeners_without_teardown() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = backend.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if sock.read_exact(&mut buf).await.is_ok() {
                        let _ = sock.write_all(b"pong").await;
                    }
                });
            }
        });

        let port = free_port().await;
        let initial_addr = SocketAddr::from(([0, 0, 0, 0], port));
        let rebound_addr = SocketAddr::from(([127, 0, 0, 1], port));

        let mut runtime = Runtime::new();
        runtime
            .apply(Config {
                streams: vec![tcp_stream_config(initial_addr, backend_addr, 2)],
                ..Default::default()
            })
            .await
            .unwrap();

        // Hold an occupied non-conflicting port so the reload fails on metrics_addr.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        // Reload attempts a conflicting bind-IP change on `port` PLUS an occupied non-conflicting
        // `metrics_addr`. Because non-conflicting `metrics_addr` is bound BEFORE stopping
        // conflicting listeners, the original `initial_addr` listener must remain untouched.
        let err = runtime
            .apply(Config {
                metrics_addr: Some(occupied_addr.into()),
                streams: vec![tcp_stream_config(rebound_addr, backend_addr, 2)],
                ..Default::default()
            })
            .await;
        assert!(err.is_err());
        assert!(
            runtime.listeners.contains_key(&initial_addr),
            "original listener must not have been removed before non-conflicting metrics bind failed"
        );

        let mut client = TcpStream::connect(rebound_addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");

        drop(occupied);
        runtime.shutdown(Duration::from_secs(1)).await;
        echo.abort();
    }

    #[cfg(unix)]
    #[test]
    fn sd_notify_sends_datagram_and_upgrade_executable_prefers_explicit_path() {
        let dir = std::env::temp_dir().join(format!("raddy-sd-notify-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&sock_path);
        let receiver = std::os::unix::net::UnixDatagram::bind(&sock_path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        send_sd_notify_to(sock_path.as_os_str(), "MAINPID=4242\nREADY=1");
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"MAINPID=4242\nREADY=1");
        let _ = std::fs::remove_dir_all(&dir);

        let explicit = PathBuf::from("/opt/custom/bin/raddy-new");
        let resolved = resolve_upgrade_executable(Some(&explicit)).unwrap();
        assert_eq!(resolved, explicit);
        let fallback = resolve_upgrade_executable(None).unwrap();
        assert!(!fallback.as_os_str().is_empty());

        let t1 = monotonic_usec();
        std::thread::sleep(Duration::from_millis(2));
        let t2 = monotonic_usec();
        assert!(t2 > t1, "monotonic_usec must advance monotonically");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_upgrade_is_cancel_safe_and_kills_child_on_drop() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "raddy-upgrade-cancel-{}-{}",
            std::process::id(),
            monotonic_usec()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("child.pid");
        let script = dir.join("slow_upgrade.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > \"{}\"\nexec sleep 30\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut runtime = Runtime::new();
        runtime.upgrade_binary = Some(script);

        {
            let mut upgrade_fut = Box::pin(runtime.spawn_upgrade(Duration::from_secs(30)));
            let wait_pid = async {
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if let Ok(text) = std::fs::read_to_string(&pid_file)
                        && let Ok(pid) = text.trim().parse::<libc::pid_t>()
                        && pid > 0
                    {
                        return pid;
                    }
                    sleep(Duration::from_millis(15)).await;
                }
                panic!("upgrade child did not write pid file in time");
            };
            let child_pid = tokio::select! {
                res = &mut upgrade_fut => panic!("spawn_upgrade unexpectedly finished early: {res:?}"),
                pid = wait_pid => pid,
            };
            // Drop upgrade_fut to simulate SIGINT/SIGTERM cancelling spawn_upgrade mid-flight.
            drop(upgrade_fut);

            let deadline = Instant::now() + Duration::from_secs(3);
            let mut gone = false;
            while Instant::now() < deadline {
                // Reap any zombie or probe liveness via kill(pid, 0).
                let _ = unsafe { libc::waitpid(child_pid, std::ptr::null_mut(), libc::WNOHANG) };
                let rc = unsafe { libc::kill(child_pid, 0) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    gone = true;
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
            assert!(
                gone,
                "cancelled spawn_upgrade left orphaned child pid {child_pid} alive"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn adopt_inherited_fds_deduplicates_skips_reserved_and_closes_invalid_addr_fds() {
        use std::os::unix::io::{AsRawFd, IntoRawFd};

        let base = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = base.local_addr().unwrap();
        let dup_good = dup_cloexec(base.as_raw_fd()).unwrap().into_raw_fd();
        let dup_bad_addr = dup_cloexec(base.as_raw_fd()).unwrap().into_raw_fd();
        let dup_reserved = dup_cloexec(base.as_raw_fd()).unwrap();
        let reserved_raw = dup_reserved.as_raw_fd();

        let mut reserved = std::collections::HashSet::new();
        reserved.insert(reserved_raw);
        let spec = format!(
            "{addr}={dup_good},{addr}={dup_good},{addr}={reserved_raw},not-an-addr={dup_bad_addr}"
        );

        let (listeners, udp_listeners, metrics) = adopt_inherited_fds_spec(&spec, &reserved);
        assert!(udp_listeners.is_empty());
        assert!(metrics.is_none());
        assert_eq!(listeners.get(&addr).map(Vec::len), Some(1));
        // Invalid-address FD must have been closed instead of leaked.
        assert_eq!(
            unsafe { libc::fcntl(dup_bad_addr, libc::F_GETFD) },
            -1,
            "invalid-address FD should have been closed"
        );
        // Reserved FD must remain open and owned by `dup_reserved`.
        assert!(
            unsafe { libc::fcntl(reserved_raw, libc::F_GETFD) } >= 0,
            "reserved FD must not be closed or adopted"
        );
        drop(listeners);
        drop(dup_reserved);
        drop(base);

        // MED-24: Runtime::new() must work synchronously outside a Tokio runtime.
        let _runtime = Runtime::new();
    }

    #[tokio::test]
    async fn tls_terminate_stream_decrypts_and_proxies_tcp_and_shares_port_with_passthrough() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-tls-term-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let alpha = rcgen::generate_simple_self_signed(vec!["alpha.example.test".into()]).unwrap();
        let beta = rcgen::generate_simple_self_signed(vec!["beta.example.test".into()]).unwrap();
        let alpha_crt = dir.join("alpha.crt");
        let alpha_key = dir.join("alpha.key");
        let beta_crt = dir.join("beta.crt");
        let beta_key = dir.join("beta.key");
        std::fs::write(&alpha_crt, alpha.cert.pem()).unwrap();
        std::fs::write(&alpha_key, alpha.signing_key.serialize_pem()).unwrap();
        std::fs::write(&beta_crt, beta.cert.pem()).unwrap();
        std::fs::write(&beta_key, beta.signing_key.serialize_pem()).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(alpha.cert.der().clone()).unwrap();
        roots.add(beta.cert.der().clone()).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client_tls);

        // Plaintext TCP backend 1 (for standalone catch-all + alpha with PROXY v2)
        let b1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b1_addr = b1.local_addr().unwrap();
        let b1_task = tokio::spawn(async move {
            // Conn 1: standalone plaintext echo
            let (mut s, _) = b1.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello-over-tls");
            s.write_all(b"reply-from-tcp").await.unwrap();
            s.shutdown().await.unwrap();

            // Conn 2: shared port alpha with PROXY protocol v2 + decrypted plaintext
            let (mut s2, _) = b1.accept().await.unwrap();
            let pp = crate::proxy_protocol::read(&mut s2).await.unwrap();
            assert!(pp.is_some(), "expected PROXY protocol v2 header");
            let n2 = s2.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n2], b"alpha-secret");
            s2.write_all(b"alpha-ok").await.unwrap();
            s2.shutdown().await.unwrap();
        });

        // Plaintext TCP backend 2 (beta SNI)
        let b2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b2_addr = b2.local_addr().unwrap();
        let b2_task = tokio::spawn(async move {
            let (mut s, _) = b2.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"beta-secret");
            s.write_all(b"beta-ok").await.unwrap();
            s.shutdown().await.unwrap();
        });

        // Raw TLS passthrough backend (expects encrypted TLS record 0x16 0x03 ...)
        let b_raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b_raw_addr = b_raw.local_addr().unwrap();
        let b_raw_task = tokio::spawn(async move {
            let (mut s, _) = b_raw.accept().await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf[0], 22, "passthrough must receive raw TLS record");
            assert_eq!(buf[1], 3);
            s.shutdown().await.unwrap();
        });

        // Reserve two free ephemeral ports.
        let p_standalone = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let p_shared = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let caddyfile = format!(
            r#"
tcp://127.0.0.1:{p_standalone} {{
    tls {alpha_crt} {alpha_key}
    proxy {b1_addr}
}}

tls://alpha.example.test:{p_shared} {{
    bind 127.0.0.1
    tls {alpha_crt} {alpha_key}
    proxy {b1_addr} {{
        proxy_protocol v2
    }}
}}

tls://beta.example.test:{p_shared} {{
    bind 127.0.0.1
    tls {beta_crt} {beta_key}
    proxy {b2_addr}
}}

tls://raw.example.test:{p_shared} {{
    bind 127.0.0.1
    proxy {b_raw_addr}
}}
"#,
            alpha_crt = alpha_crt.display(),
            alpha_key = alpha_key.display(),
            beta_crt = beta_crt.display(),
            beta_key = beta_key.display(),
        );
        let config = crate::caddyfile::parse(&caddyfile).unwrap();
        config.validate().unwrap();
        crate::acme::validate_configured_certificates(&config)
            .await
            .unwrap();

        let mut runtime = Runtime::new();
        runtime.apply(config).await.unwrap();

        // 1. Standalone catch-all TLS termination -> plaintext TCP
        {
            let tcp = TcpStream::connect(("127.0.0.1", p_standalone))
                .await
                .unwrap();
            let sni = rustls::pki_types::ServerName::try_from("alpha.example.test").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(b"hello-over-tls").await.unwrap();
            tls.flush().await.unwrap();
            let mut reply = Vec::new();
            tls.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply-from-tcp");
        }

        // 2. Shared port alpha SNI -> TLS termination + PROXY v2 -> plaintext TCP
        {
            let tcp = TcpStream::connect(("127.0.0.1", p_shared)).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("alpha.example.test").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(b"alpha-secret").await.unwrap();
            tls.flush().await.unwrap();
            let mut reply = Vec::new();
            tls.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"alpha-ok");
        }

        // 3. Shared port beta SNI -> multi-cert SAN selection -> beta plaintext TCP
        {
            let tcp = TcpStream::connect(("127.0.0.1", p_shared)).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("beta.example.test").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(b"beta-secret").await.unwrap();
            tls.flush().await.unwrap();
            let mut reply = Vec::new();
            tls.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"beta-ok");
        }

        // 4. Shared port raw.example.test -> TLS passthrough untouched
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", p_shared)).await.unwrap();
            let hello = build_tls_client_hello_record("raw.example.test");
            tcp.write_all(&hello).await.unwrap();
            let mut drain = [0u8; 16];
            let _ = tcp.read(&mut drain).await;
        }

        b1_task.await.unwrap();
        b2_task.await.unwrap();
        b_raw_task.await.unwrap();
        runtime.shutdown(Duration::from_secs(2)).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_l4_tls_terminate_reload_preserves_https_acme_renewals() {
        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-h02-renewals-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let cert = rcgen::generate_simple_self_signed(vec!["site.example.test".into()]).unwrap();
        let cert_path = dir.join("site.crt");
        let key_path = dir.join("site.key");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let http_port = free_port().await;
        let https_port = free_port().await;
        let stream_port = free_port().await;

        let base_cfg = Config {
            http_addr: SocketAddr::from(([127, 0, 0, 1], http_port)),
            https_addr: SocketAddr::from(([127, 0, 0, 1], https_port)),
            data_dir: dir.clone(),
            sites: vec![crate::config::SiteConfig {
                hosts: vec!["site.example.test".to_owned()],
                tls: true,
                certificate_file: Some(cert_path),
                private_key_file: Some(key_path),
                upstreams: vec!["http://127.0.0.1:9".to_owned()],
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut runtime = Runtime::new();
        runtime.apply(base_cfg.clone()).await.unwrap();
        assert!(runtime.cert_store.is_some());
        assert!(!runtime.renewals.is_cancelled());

        // Reload adds a broken L4 TlsTerminate stream (missing PEM files).
        let mut broken_cfg = base_cfg;
        broken_cfg.streams.push(StreamConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], stream_port)),
            mode: StreamMode::TlsTerminate,
            certificates: vec![crate::config::CertificateFilePair {
                certificate_file: dir.join("missing.crt"),
                private_key_file: dir.join("missing.key"),
            }],
            tls_alpn: Vec::new(),
            routes: vec![StreamRouteConfig {
                sni: Some("*".to_owned()),
                upstreams: vec!["127.0.0.1:8080".to_owned()],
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

        assert!(runtime.apply(broken_cfg).await.is_err());
        assert!(
            !runtime.renewals.is_cancelled(),
            "H-02 regression: failed L4 TlsTerminate reload must not leave HTTPS ACME renewals cancelled"
        );

        runtime.shutdown(Duration::from_secs(1)).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shared_port_ip_filtered_tls_terminate_beats_unconditional_passthrough() {
        let listen: SocketAddr = "127.0.0.1:9443".parse().unwrap();
        let passthrough = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen,
                mode: StreamMode::TlsPassthrough,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![StreamRouteConfig {
                    sni: Some("app.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:10001".to_owned()],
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
        let terminate = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen,
                mode: StreamMode::TlsTerminate,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![StreamRouteConfig {
                    sni: Some("app.example.test".to_owned()),
                    remote_ip: vec!["10.10.0.0/16".to_owned()],
                    upstreams: vec!["127.0.0.1:10002".to_owned()],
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
        let ep = Arc::new(TlsEndpoint {
            https: None,
            passthrough: Some(passthrough.clone()),
            terminate: Some(terminate.clone()),
            tcp: None,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hello = build_tls_client_hello_record("app.example.test");

        // Matching client IP -> IP-filtered TlsTerminate must win over unconditional TlsPassthrough.
        let (c1, a1) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut c1, (mut s1, _)) = (c1.unwrap(), a1.unwrap());
        c1.write_all(&hello).await.unwrap();
        match ep
            .clone()
            .inspect(
                &mut s1,
                "10.10.1.5".parse().unwrap(),
                &CancellationToken::new(),
                true,
            )
            .await
            .unwrap()
        {
            TlsDispatch::Stream { proxy, .. } => {
                assert!(
                    Arc::ptr_eq(&proxy, &terminate),
                    "M-02 regression: IP-filtered TlsTerminate must beat unconditional TlsPassthrough"
                );
            }
            _ => panic!("expected TlsDispatch::Stream"),
        }

        // Non-matching client IP -> unconditional TlsPassthrough handles it.
        let (c2, a2) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut c2, (mut s2, _)) = (c2.unwrap(), a2.unwrap());
        c2.write_all(&hello).await.unwrap();
        match ep
            .inspect(
                &mut s2,
                "198.51.100.7".parse().unwrap(),
                &CancellationToken::new(),
                true,
            )
            .await
            .unwrap()
        {
            TlsDispatch::Stream { proxy, .. } => {
                assert!(Arc::ptr_eq(&proxy, &passthrough));
            }
            _ => panic!("expected TlsDispatch::Stream"),
        }
    }

    #[tokio::test]
    async fn shared_port_inspect_uses_max_handshake_limits_across_stream_proxies() {
        let listen: SocketAddr = "127.0.0.1:9443".parse().unwrap();
        let passthrough = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen,
                mode: StreamMode::TlsPassthrough,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![StreamRouteConfig {
                    sni: Some("raw.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:10001".to_owned()],
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 2,
                max_handshake_bytes: 512,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap(),
        );
        let terminate = Arc::new(
            StreamProxy::try_new(StreamConfig {
                listen,
                mode: StreamMode::TlsTerminate,
                certificates: Vec::new(),
                tls_alpn: Vec::new(),
                routes: vec![StreamRouteConfig {
                    sni: Some("pq.example.test".to_owned()),
                    upstreams: vec!["127.0.0.1:10002".to_owned()],
                    ..Default::default()
                }],
                connect_timeout_secs: 2,
                idle_timeout_secs: 5,
                handshake_timeout_secs: 10,
                max_handshake_bytes: 16384,
                tls_internal: false,
                tls_on_demand: false,
                tls_acme: false,
                dns_provider: None,
                max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
            })
            .unwrap(),
        );
        let ep = Arc::new(TlsEndpoint {
            https: None,
            passthrough: Some(passthrough),
            terminate: Some(terminate.clone()),
            tcp: None,
        });

        // Construct a ~2.2 KiB ClientHello (simulating a PQ X25519MLKEM768 ClientHello) using
        // a TLS padding extension (0x0015) so it exceeds passthrough's 512-byte limit.
        let host = b"pq.example.test";
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        exts.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);
        exts.extend_from_slice(&21u16.to_be_bytes());
        exts.extend_from_slice(&2048u16.to_be_bytes());
        exts.extend_from_slice(&[0u8; 2048]);

        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut handshake = vec![1];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        assert!(record.len() > 2048);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, a) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut c, (mut s, peer)) = (c.unwrap(), a.unwrap());
        c.write_all(&record).await.unwrap();

        match ep
            .inspect(&mut s, peer.ip(), &CancellationToken::new(), true)
            .await
            .expect("M-04 regression: large ClientHello must use max(max_handshake_bytes)")
        {
            TlsDispatch::Stream { proxy, sni, .. } => {
                assert!(Arc::ptr_eq(&proxy, &terminate));
                assert_eq!(sni.as_deref(), Some("pq.example.test"));
            }
            _ => panic!("expected TlsDispatch::Stream"),
        }
    }

    #[tokio::test]
    async fn tls_terminate_per_route_alpn_cert_expiries_and_shared_port_drain() {
        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "raddy-m01-m03-m06-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let cert = rcgen::generate_simple_self_signed(vec![
            "a.alpn.test".into(),
            "b.alpn.test".into(),
            "c.alpn.test".into(),
        ])
        .unwrap();
        let crt_path = dir.join("multi.crt");
        let key_path = dir.join("multi.key");
        std::fs::write(&crt_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let listen_port = free_port().await;
        let listen_addr = SocketAddr::from(([127, 0, 0, 1], listen_port));
        let cfg = Config {
            streams: vec![
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::TlsTerminate,
                    certificates: vec![crate::config::CertificateFilePair {
                        certificate_file: crt_path,
                        private_key_file: key_path,
                    }],
                    tls_alpn: Vec::new(),
                    routes: vec![
                        StreamRouteConfig {
                            sni: Some("a.alpn.test".to_owned()),
                            tls_alpn: vec!["custom/1".to_owned()],
                            upstreams: vec![backend_addr.to_string()],
                            ..Default::default()
                        },
                        StreamRouteConfig {
                            sni: Some("b.alpn.test".to_owned()),
                            tls_alpn: Vec::new(),
                            upstreams: vec![backend_addr.to_string()],
                            ..Default::default()
                        },
                        StreamRouteConfig {
                            sni: Some("c.alpn.test".to_owned()),
                            tls_alpn: vec!["http/1.1".to_owned()],
                            upstreams: vec![backend_addr.to_string()],
                            ..Default::default()
                        },
                    ],
                    connect_timeout_secs: 2,
                    idle_timeout_secs: 5,
                    handshake_timeout_secs: 10,
                    max_handshake_bytes: 16384,
                    tls_internal: false,
                    tls_on_demand: false,
                    tls_acme: false,
                    dns_provider: None,
                    max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
                },
                // Share the port with a passthrough stream so we also exercise Endpoint::Tls
                // shared-port drain cancellation (M-03).
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::TlsPassthrough,
                    certificates: Vec::new(),
                    tls_alpn: Vec::new(),
                    routes: vec![StreamRouteConfig {
                        sni: Some("raw.alpn.test".to_owned()),
                        upstreams: vec![backend_addr.to_string()],
                        ..Default::default()
                    }],
                    connect_timeout_secs: 2,
                    idle_timeout_secs: 5,
                    handshake_timeout_secs: 10,
                    max_handshake_bytes: 16384,
                    tls_internal: false,
                    tls_on_demand: false,
                    tls_acme: false,
                    dns_provider: None,
                    max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
                },
            ],
            ..Default::default()
        };

        let mut runtime = Runtime::new();
        runtime.apply(cfg).await.unwrap();

        // M-06: Stream-only node exports L4 TlsTerminate cert expiries in metrics.
        let expiries = metrics::global().cert_expiries();
        for host in ["a.alpn.test", "b.alpn.test", "c.alpn.test"] {
            assert!(
                expiries.iter().any(|(h, ts)| h == host && *ts > 0),
                "M-06 regression: missing cert expiry metric for L4 host {host}; got {expiries:?}"
            );
        }

        let make_connector = |alpns: &[&[u8]]| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let mut cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        };

        // M-01: Client offering ["h2", "http/1.1"] succeeds on b.alpn.test (no ALPN leak!).
        let h2_h1 = make_connector(&[b"h2", b"http/1.1"]);
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("b.alpn.test").unwrap();
            let mut tls = h2_h1.connect(sni, tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), None);
            tls.write_all(b"hi-b").await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"hi-b");
        }

        // M-01: Same client negotiates "http/1.1" on c.alpn.test.
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("c.alpn.test").unwrap();
            let mut tls = h2_h1.connect(sni, tcp).await.unwrap();
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice())
            );
            tls.write_all(b"hi-c").await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"hi-c");
        }

        // M-01: Same client is rejected on a.alpn.test (custom/1), while custom/1 client succeeds.
        {
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("a.alpn.test").unwrap();
            assert!(
                h2_h1.connect(sni, tcp).await.is_err(),
                "a.alpn.test must enforce custom/1 ALPN"
            );
        }
        {
            let custom = make_connector(&[b"custom/1"]);
            let tcp = TcpStream::connect(listen_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("a.alpn.test").unwrap();
            let mut tls = custom.connect(sni, tcp).await.unwrap();
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"custom/1".as_slice())
            );
            tls.write_all(b"hi-a").await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"hi-a");
        }

        // M-03: Stalled handshake on shared-port TlsTerminate must exit promptly on shutdown drain.
        let mut stalled = TcpStream::connect(listen_addr).await.unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let sni = rustls::pki_types::ServerName::try_from("b.alpn.test").unwrap();
        let mut client_conn = rustls::ClientConnection::new(client_cfg, sni).unwrap();
        let mut hello = Vec::new();
        client_conn.write_tls(&mut hello).unwrap();
        stalled.write_all(&hello).await.unwrap();
        stalled.flush().await.unwrap();
        // Give the server a moment to complete inspect() and enter acceptor.accept().
        sleep(Duration::from_millis(100)).await;

        let shutdown_started = Instant::now();
        runtime.shutdown(Duration::from_secs(5)).await;
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(2),
            "M-03 regression: shared-port TlsTerminate stalled handshake ignored drain cancellation"
        );
        drop(stalled);
        backend_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_internal_https_l4_on_demand_reload_metrics_and_webroot_protection() {
        let _cert_metrics_guard = CERT_METRICS_LOCK.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();

        let dir = std::env::temp_dir().join(format!(
            "raddy-rt-tls-internal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let webroot = dir.join("www");
        let data_dir = webroot.join("state");
        std::fs::create_dir_all(&webroot).unwrap();
        std::fs::write(webroot.join("hello.txt"), b"public-ok").unwrap();

        let http_port = free_port().await;
        let https_port = free_port().await;
        let catchall_port = free_port().await;
        let l4_port = free_port().await;

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let caddyfile_v1 = format!(
            r#"
{{
    data_dir "{data_dir}"
    http_addr 127.0.0.1:{http_port}
    https_addr 127.0.0.1:{https_port}
    metrics_addr off
    layer4 {{
        127.0.0.1:{l4_port} {{
            tls internal
            tls_alpn custom/1 http/1.1
            @named {{
                tls sni l4.example.local
            }}
            route @named {{
                proxy {echo_addr}
            }}
            route {{
                proxy {echo_addr}
            }}
        }}
    }}
}}

http://localhost:{http_port}, https://localhost:{https_port} {{
    tls internal
    respond "mixed-localhost"
}}

example.local:{https_port}, *.example.local:{https_port} {{
    tls internal
    root * "{webroot}"
    file_server
}}

https://127.0.0.1:{https_port} {{
    tls internal
    respond "ip-literal-v4"
}}

:{} {{
    bind 127.0.0.1
    tls internal {{
        on_demand
    }}
    respond "catchall-on-demand"
}}
"#,
            catchall_port,
            data_dir = data_dir.display(),
            webroot = webroot.display(),
        );

        let config_v1 = crate::caddyfile::parse(&caddyfile_v1).expect("parse v1 tls internal");
        config_v1.validate().expect("validate v1 tls internal");

        let mut runtime = Runtime::new();
        runtime
            .apply(config_v1)
            .await
            .expect("apply v1 tls internal");

        let root_crt_path = data_dir.join("pki/local/root.crt");
        let root_key_path = data_dir.join("pki/local/root.key");
        assert!(root_crt_path.is_file(), "root.crt must be persisted");
        assert!(root_key_path.is_file(), "root.key must be persisted");
        let root_pem_v1 = std::fs::read(&root_crt_path).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        use rustls::pki_types::pem::PemObject as _;
        let root_der = rustls::pki_types::CertificateDer::from_pem_slice(&root_pem_v1).unwrap();
        roots.add(root_der).unwrap();
        let roots = Arc::new(roots);

        let make_http_connector = |alpn: &[&[u8]]| {
            let mut cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        };
        let connector = make_http_connector(&[b"http/1.1"]);

        // 1. Plain HTTP side of mixed block works on http_port.
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
            tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            tcp.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf);
            assert!(text.starts_with("HTTP/1.1 200"), "got: {text}");
            assert!(text.ends_with("mixed-localhost"));
        }

        // 2. HTTPS side of mixed block, named host, wildcard host, and IPv4 literal (no SNI!) all verify against root.crt!
        for (sni_str, host_hdr, path, expected_status, expected_sub) in [
            ("localhost", "localhost", "/", "200", "mixed-localhost"),
            (
                "example.local",
                "example.local",
                "/hello.txt",
                "200",
                "public-ok",
            ),
            (
                "api.example.local",
                "api.example.local",
                "/hello.txt",
                "200",
                "public-ok",
            ),
            // Webroot protection: state/pki/local/root.key inside webroot must return 404!
            (
                "example.local",
                "example.local",
                "/state/pki/local/root.key",
                "404",
                "",
            ),
            ("127.0.0.1", "127.0.0.1", "/", "200", "ip-literal-v4"),
        ] {
            let tcp = TcpStream::connect(("127.0.0.1", https_port)).await.unwrap();
            let server_name = rustls::pki_types::ServerName::try_from(sni_str.to_owned()).unwrap();
            let mut tls = connector.connect(server_name, tcp).await.unwrap();
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.starts_with(&format!("HTTP/1.1 {expected_status}")),
                "unexpected status for {sni_str}{path}: {text}"
            );
            if !expected_sub.is_empty() {
                assert!(
                    text.contains(expected_sub),
                    "missing {expected_sub:?} in {text}"
                );
            }
        }

        // 3. Catchall hostless listener (:catchall_port) mints per-SNI on-demand leaf AND serves IP literal without SNI!
        let on_demand_serial_before = {
            let tcp = TcpStream::connect(("127.0.0.1", catchall_port))
                .await
                .unwrap();
            let sni = rustls::pki_types::ServerName::try_from("dynamic1.dev.internal").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            let peer_certs = tls.get_ref().1.peer_certificates().unwrap();
            assert_eq!(peer_certs.len(), 2, "must send leaf + intermediate chain");
            let leaf_bytes = peer_certs[0].as_ref().to_vec();
            tls.write_all(
                b"GET / HTTP/1.1\r\nHost: dynamic1.dev.internal\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf).contains("catchall-on-demand"));
            leaf_bytes
        };
        {
            // Raw IP connect to catchall port (no SNI in ClientHello) verifies via fallback SANs!
            let tcp = TcpStream::connect(("127.0.0.1", catchall_port))
                .await
                .unwrap();
            let ip_name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
            let mut tls = connector.connect(ip_name, tcp).await.unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf).contains("catchall-on-demand"));
        }

        // 4. Layer 4 tls_terminate with tls internal works for both named SNI and on-demand catchall SNI!
        let l4_conn = make_http_connector(&[b"custom/1"]);
        for sni_name in ["l4.example.local", "arbitrary.l4.internal"] {
            let tcp = TcpStream::connect(("127.0.0.1", l4_port)).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from(sni_name.to_owned()).unwrap();
            let mut tls = l4_conn.connect(sni, tcp).await.unwrap();
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"custom/1".as_slice())
            );
            tls.write_all(b"ping-l4").await.unwrap();
            tls.flush().await.unwrap();
            let mut reply = [0u8; 7];
            tls.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ping-l4");
        }

        // 5. Prometheus metrics include raddy_cert_expiry_seconds for tls internal hosts.
        let rendered_metrics = metrics::global().render_prometheus();
        assert!(
            rendered_metrics.contains("raddy_cert_expiry_seconds{host=\"example.local\"}"),
            "missing example.local expiry metric in:\n{rendered_metrics}"
        );
        assert!(
            rendered_metrics.contains("raddy_cert_expiry_seconds{host=\"l4.example.local\"}"),
            "missing l4.example.local expiry metric in:\n{rendered_metrics}"
        );

        // 6. SIGUSR1 reload (Runtime::apply with updated config) preserves root.crt AND cached on-demand leaf!
        let caddyfile_v2 = caddyfile_v1.replace("catchall-on-demand", "reloaded-catchall");
        let config_v2 = crate::caddyfile::parse(&caddyfile_v2).unwrap();
        runtime
            .apply(config_v2)
            .await
            .expect("reload tls internal config");
        assert_eq!(
            std::fs::read(&root_crt_path).unwrap(),
            root_pem_v1,
            "Root CA must never regenerate across SIGUSR1 reload"
        );
        {
            let tcp = TcpStream::connect(("127.0.0.1", catchall_port))
                .await
                .unwrap();
            let sni = rustls::pki_types::ServerName::try_from("dynamic1.dev.internal").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            let leaf_after_reload = tls.get_ref().1.peer_certificates().unwrap()[0]
                .as_ref()
                .to_vec();
            assert_eq!(
                leaf_after_reload, on_demand_serial_before,
                "valid cached on-demand leaf must be preserved across SIGUSR1 reload"
            );
            tls.write_all(
                b"GET / HTTP/1.1\r\nHost: dynamic1.dev.internal\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf).contains("reloaded-catchall"));
        }

        runtime.shutdown(Duration::from_secs(2)).await;
        echo_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
