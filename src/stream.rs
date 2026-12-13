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
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use hickory_resolver::{Resolver, TokioResolver};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, Sleep, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    config::{StreamConfig, StreamMode},
    proxy_protocol::{self, Addresses, Version},
};

const INITIAL_PREFIX_CAP: usize = 2048;
const MAX_HANDSHAKE_RECORDS: usize = 64;
const SCRATCH_BUF_SIZE: usize = 16 * 1024;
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
struct DnsCache {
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

    fn invalidate(&self, host: &str) {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            guard.remove(&host.to_ascii_lowercase());
        } else {
            guard.remove(host);
        }
    }

    async fn resolve_fresh(&self, host: &str, port: u16) -> io::Result<Arc<[IpAddr]>> {
        let dns = self.resolver.get_or_init(|| {
            let mut options = hickory_resolver::config::ResolverOpts::default();
            // Disable Hickory's internal LRU cache so DnsCache::invalidate always fetches fresh DNS.
            options.cache_size = 0;
            Resolver::builder_tokio()
                .ok()
                .and_then(|b| b.with_options(options).build().ok())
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
                    // Cached IP failed (refused or timed out) after >= 1s; invalidate and refresh once.
                    self.invalidate(host);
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
}

enum UpstreamTarget {
    Addr(SocketAddr),
    Host(String, u16),
    Raw(String),
}

impl UpstreamTarget {
    fn parse(raw: &str) -> Self {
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

    async fn connect(&self, dns_cache: &DnsCache, budget: Duration) -> io::Result<TcpStream> {
        match self {
            Self::Addr(addr) => timeout(budget, TcpStream::connect(*addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?,
            Self::Host(host, port) => Box::pin(dns_cache.connect(host, *port, budget)).await,
            Self::Raw(raw) => timeout(budget, TcpStream::connect(raw.as_str()))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?,
        }
    }
}

impl fmt::Display for UpstreamTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addr(addr) => write!(f, "{addr}"),
            Self::Host(host, port) => write!(f, "{host}:{port}"),
            Self::Raw(raw) => f.write_str(raw),
        }
    }
}

pub(crate) struct StreamRoute {
    sni: Option<String>,
    upstreams: Vec<UpstreamTarget>,
    next_upstream: AtomicUsize,
    proxy_protocol: Option<Version>,
}

impl StreamProxy {
    pub fn new(config: StreamConfig) -> Self {
        let routes = config
            .routes
            .iter()
            .map(|route| StreamRoute {
                sni: route
                    .sni
                    .as_deref()
                    .map(|name| name.trim_end_matches('.').to_ascii_lowercase()),
                upstreams: route
                    .upstreams
                    .iter()
                    .map(|raw| UpstreamTarget::parse(raw))
                    .collect(),
                next_upstream: AtomicUsize::new(0),
                proxy_protocol: route.proxy_protocol,
            })
            .collect::<Vec<_>>();
        let needs_addresses = routes.iter().any(|route| route.proxy_protocol.is_some());
        Self {
            listener: config,
            routes: routes.into(),
            needs_addresses,
            dns_cache: DnsCache::default(),
        }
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
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if reuse_port && address.port() != 0 {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::from(address))?;
    socket.listen(4096)?;
    TcpListener::from_std(socket.into()).map_err(Into::into)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn bind_listener(address: SocketAddr, _reuse_port: bool) -> Result<TcpListener> {
    Ok(TcpListener::bind(address).await?)
}

pub(crate) fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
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
        self.serve_socket_inner(client, addresses, None).await
    }

    pub(crate) async fn serve_socket_with_drain(
        &self,
        client: TcpStream,
        addresses: Option<Addresses>,
        drain: &CancellationToken,
    ) -> Result<()> {
        self.serve_socket_inner(client, addresses, Some(drain))
            .await
    }

    async fn serve_socket_inner(
        &self,
        mut client: TcpStream,
        addresses: Option<Addresses>,
        drain: Option<&CancellationToken>,
    ) -> Result<()> {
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
        };
        let route = self.route(sni.as_deref()).ok_or_else(|| {
            anyhow!(
                "no TLS passthrough route for SNI {}",
                sni.as_deref().unwrap_or("<absent>")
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

    pub(crate) async fn relay_by_index(
        &self,
        client: TcpStream,
        route_index: usize,
        prefix: BytesMut,
        sni: Option<String>,
        addresses: Option<Addresses>,
    ) -> Result<()> {
        let route = self
            .routes
            .get(route_index)
            .ok_or_else(|| anyhow!("stream route index {route_index} out of bounds"))?;
        self.relay(client, route, prefix, sni, addresses).await
    }

    pub(crate) async fn relay(
        &self,
        mut client: TcpStream,
        route: &StreamRoute,
        prefix: BytesMut,
        sni: Option<String>,
        addresses: Option<Addresses>,
    ) -> Result<()> {
        configure_tcp_socket(&client);
        let (mut upstream, upstream_address) = self.connect_upstream(route).await?;
        configure_tcp_socket(&upstream);
        let idle = Duration::from_secs(self.listener.idle_timeout_secs);
        if route.proxy_protocol.is_some() || !prefix.is_empty() {
            timeout(idle, async {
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
        copy_bidirectional_idle(&mut client, &mut upstream, idle).await?;
        Ok(())
    }

    async fn connect_upstream<'a>(
        &self,
        route: &'a StreamRoute,
    ) -> Result<(TcpStream, &'a UpstreamTarget)> {
        let count = route.upstreams.len();
        if count == 0 {
            bail!("stream route has no upstreams");
        }
        let total_budget = Duration::from_secs(self.listener.connect_timeout_secs);
        if count == 1 {
            let target = &route.upstreams[0];
            return match target.connect(&self.dns_cache, total_budget).await {
                Ok(stream) => Ok((stream, target)),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    Err(anyhow!("timed out connecting to upstream {target}"))
                }
                Err(error) => Err(anyhow::Error::new(error)
                    .context(format!("failed to connect to upstream {target}"))),
            };
        }
        let start = route.next_upstream.fetch_add(1, Ordering::Relaxed) % count;
        let deadline = Instant::now() + total_budget;
        let mut last_error: Option<anyhow::Error> = None;
        for attempt in 0..count {
            let target = &route.upstreams[(start + attempt) % count];
            let remaining = if attempt == 0 {
                total_budget
            } else {
                deadline.saturating_duration_since(Instant::now())
            };
            if remaining.is_zero() {
                return Err(last_error
                    .unwrap_or_else(|| anyhow!("timed out connecting to upstream {target}")));
            }
            let left = (count - attempt) as u32;
            let per_attempt = remaining / left;
            match target.connect(&self.dns_cache, per_attempt).await {
                Ok(stream) => return Ok((stream, target)),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    debug!(upstream = %target, attempt = attempt + 1, count, "stream upstream connect timed out");
                    last_error = Some(anyhow!("timed out connecting to upstream {target}"));
                }
                Err(error) => {
                    debug!(upstream = %target, %error, attempt = attempt + 1, count, "stream upstream connect failed");
                    last_error = Some(
                        anyhow::Error::new(error)
                            .context(format!("failed to connect to upstream {target}")),
                    );
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("failed to connect to any upstream")))
    }

    pub(crate) fn route_index(&self, sni: Option<&str>) -> Option<usize> {
        match self.listener.mode {
            StreamMode::Tcp => (!self.routes.is_empty()).then_some(0),
            StreamMode::TlsPassthrough => {
                let fallback = || {
                    self.routes
                        .iter()
                        .position(|route| route.sni.as_deref() == Some("*"))
                };
                let Some(sni) = sni.map(|sni| sni.trim_end_matches('.').to_ascii_lowercase())
                else {
                    return fallback();
                };
                self.routes
                    .iter()
                    .position(|route| route.sni.as_deref() == Some(sni.as_str()))
                    .or_else(|| {
                        self.routes.iter().position(|route| {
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

    pub(crate) fn route_specificity(&self, index: usize) -> u8 {
        self.routes.get(index).map_or(0, StreamRoute::specificity)
    }

    pub(crate) fn route(&self, sni: Option<&str>) -> Option<&StreamRoute> {
        self.route_index(sni).map(|index| &self.routes[index])
    }
}

async fn write_all_vectored_pair(
    stream: &mut TcpStream,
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
        match self.sni.as_deref() {
            None | Some("*") => 0,
            Some(name) if name.starts_with("*.") => 1,
            Some(_) => 2,
        }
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

fn parse_client_hello(data: &[u8]) -> Result<Option<String>> {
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
}

impl Direction {
    #[inline]
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            written: 0,
            read_done: false,
            write_shutdown: false,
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
}

enum DirOutcome {
    Done,
    Pending,
    Yielded,
}

#[inline]
fn poll_direction(
    dir: &mut Direction,
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    cx: &mut TaskContext<'_>,
    scratch: &mut [MaybeUninit<u8>; SCRATCH_BUF_SIZE],
    activity: &mut bool,
) -> io::Result<DirOutcome> {
    if dir.write_shutdown {
        return Ok(DirOutcome::Done);
    }

    for _ in 0..MAX_ITERS_PER_POLL {
        while dir.has_pending() {
            match Pin::new(&mut *writer).poll_write(cx, &dir.pending[dir.written..]) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    dir.written += n;
                    *activity = true;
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
                    dir.write_shutdown = true;
                    Ok(DirOutcome::Done)
                }
                Poll::Ready(Err(err)) => Err(err),
                Poll::Pending => Ok(DirOutcome::Pending),
            };
        }

        let mut read_buf = ReadBuf::uninit(scratch);
        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => return Ok(DirOutcome::Pending),
            Poll::Ready(Err(err)) => return Err(err),
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    dir.read_done = true;
                    continue;
                }
                let mut offset = 0;
                while offset < filled.len() {
                    match Pin::new(&mut *writer).poll_write(cx, &filled[offset..]) {
                        Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                        Poll::Ready(Ok(n)) => {
                            offset += n;
                            *activity = true;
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

struct BiCopy<'a> {
    client: &'a mut TcpStream,
    upstream: &'a mut TcpStream,
    c2u: Direction,
    u2c: Direction,
    tick: Duration,
    max_quiet_ticks: u32,
    quiet_ticks: u32,
    activity: bool,
    sleep: Pin<&'a mut Sleep>,
}

impl Future for BiCopy<'_> {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut scratch = [MaybeUninit::<u8>::uninit(); SCRATCH_BUF_SIZE];
        let mut made_progress = false;

        let c2u = poll_direction(
            &mut this.c2u,
            this.client,
            this.upstream,
            cx,
            &mut scratch,
            &mut made_progress,
        )?;
        let u2c = poll_direction(
            &mut this.u2c,
            this.upstream,
            this.client,
            cx,
            &mut scratch,
            &mut made_progress,
        )?;

        if matches!(c2u, DirOutcome::Done) && matches!(u2c, DirOutcome::Done) {
            return Poll::Ready(Ok(()));
        }

        if made_progress {
            this.activity = true;
        }

        if matches!(c2u, DirOutcome::Yielded) || matches!(u2c, DirOutcome::Yielded) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        while this.sleep.as_mut().poll(cx).is_ready() {
            if this.activity {
                this.activity = false;
                this.quiet_ticks = 0;
            } else {
                this.quiet_ticks += 1;
                if this.quiet_ticks >= this.max_quiet_ticks {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "stream idle timeout",
                    )
                    .into()));
                }
            }
            if let Some(next_deadline) = Instant::now().checked_add(this.tick) {
                this.sleep.as_mut().reset(next_deadline);
            }
        }

        Poll::Pending
    }
}

fn idle_tick_schedule(idle: Duration) -> (Duration, u32) {
    let quarter = idle / 4;
    if quarter.is_zero() {
        (idle, 1)
    } else {
        (quarter, 4)
    }
}

async fn copy_bidirectional_idle(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    idle: Duration,
) -> Result<()> {
    let (tick, max_quiet_ticks) = idle_tick_schedule(idle);
    let sleep = tokio::time::sleep(tick);
    tokio::pin!(sleep);
    BiCopy {
        client,
        upstream,
        c2u: Direction::new(),
        u2c: Direction::new(),
        tick,
        max_quiet_ticks,
        quiet_ticks: 0,
        activity: false,
        sleep,
    }
    .await
}

pub async fn run_all(configs: Vec<StreamConfig>) -> Result<()> {
    run_proxies(configs.into_iter().map(StreamProxy::new)).await
}

async fn run_proxies(proxies: impl IntoIterator<Item = StreamProxy>) -> Result<()> {
    let mut listeners = Vec::new();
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
        info!(%address, mode = ?proxy.listener.mode, workers, "TCP stream listening");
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
            routes: ["*.example.com", "*", "app.example.com"]
                .into_iter()
                .map(|name| crate::config::StreamRouteConfig {
                    sni: Some(name.to_owned()),
                    upstreams: vec!["127.0.0.1:443".to_owned()],
                    proxy_protocol: None,
                })
                .collect(),
            connect_timeout_secs: 10,
            idle_timeout_secs: 300,
            handshake_timeout_secs: 10,
            max_handshake_bytes: 16384,
        };
        let proxy = StreamProxy::new(config);
        for (sni, pattern) in [
            (Some("app.example.com"), "app.example.com"),
            (Some("www.example.com"), "*.example.com"),
            (Some("other.test"), "*"),
            (None, "*"),
        ] {
            assert_eq!(proxy.route(sni).unwrap().sni.as_deref(), Some(pattern));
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
            routes: vec![crate::config::StreamRouteConfig {
                sni: None,
                upstreams: vec![dead_addr.to_string(), live_addr.to_string()],
                proxy_protocol: None,
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 5,
            max_handshake_bytes: 16384,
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
            routes: Vec::new(),
            connect_timeout_secs: 1,
            idle_timeout_secs: 1,
            handshake_timeout_secs: 1,
            max_handshake_bytes: 16384,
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
            let relay =
                copy_bidirectional_idle(&mut downstream, &mut upstream, Duration::from_secs(3));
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
                let error = copy_bidirectional_idle(&mut relay_client, &mut relay_upstream, idle)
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
        cache.invalidate("ORIGIN.RADDY.TEST.");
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
            let relay =
                copy_bidirectional_idle(&mut downstream, &mut upstream, Duration::from_secs(3));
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

    #[tokio::test]
    async fn tls_passthrough_serve_socket_with_drain_exits_on_cancelled_drain() {
        let proxy = StreamProxy::new(StreamConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            mode: StreamMode::TlsPassthrough,
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("*".to_owned()),
                upstreams: vec!["127.0.0.1:9".to_owned()],
                proxy_protocol: None,
            }],
            connect_timeout_secs: 2,
            idle_timeout_secs: 5,
            handshake_timeout_secs: 30,
            max_handshake_bytes: 16384,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (_client, (server, _)) = (client.unwrap(), accepted.unwrap());

        let drain = CancellationToken::new();
        let drain_trigger = drain.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drain_trigger.cancel();
        });

        let started = Instant::now();
        let res = proxy.serve_socket_with_drain(server, None, &drain).await;
        assert!(res.is_ok());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "serve_socket_with_drain did not exit promptly on drain cancellation"
        );
    }
}
