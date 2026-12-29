#[cfg(unix)]
use std::path::PathBuf;
use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes, BytesMut};
use http::StatusCode;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::{
    config::ProxyPolicy,
    server::{BoxError, HeaderOpValue, HeaderOperation, ProxyHandler, Server, Site, Upstream},
};

const MAX_IDLE: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADERS: usize = 64;
const MAX_RESPONSE_HEADERS: usize = 1024;
const MAX_CUSTOM_HOP: usize = 8;
const INITIAL_BUF_CAP: usize = 8 * 1024;
const SHRINK_BUF_THRESHOLD: usize = 64 * 1024;
const COALESCE_LIMIT: usize = 32 * 1024;
const MAX_INLINE_REQ_BODY: usize = 64 * 1024;
const MAX_LEADING_EMPTY_LINES: usize = 8;

/// Strict RFC 3986 origin-form (`absolute-path [ "?" query ]`) allowed bytes:
/// unreserved, sub-delims, `/`, `?`, `:`, `@`, `%`.
/// Rejects `#`, `\`, `"`, `<`, `>`, `{`, `}`, `|`, `^`, `` ` ``, `[`, `]`, SP, CTLs, non-ASCII.
const ORIGIN_FORM_URI_BYTES: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        table[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'/'
                    | b'?'
                    | b':'
                    | b'@'
                    | b'%'
            );
        b += 1;
    }
    table
};

/// RFC 9110 §5.6.2 HTTP `tchar` lookup table for validating trailer field names.
const HTTP_TOKEN_BYTES: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        table[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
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
            );
        b += 1;
    }
    table
};

#[inline]
fn is_valid_origin_form(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| ORIGIN_FORM_URI_BYTES[b as usize])
}

#[inline]
fn is_http_token_byte(b: u8) -> bool {
    HTTP_TOKEN_BYTES[b as usize]
}

#[inline]
fn has_invalid_header_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

pub(crate) type Span = (u32, u32);
pub(crate) type HeaderSpan = (Span, Span);

#[inline]
fn slice(buf: &[u8], span: Span) -> &[u8] {
    &buf[span.0 as usize..span.1 as usize]
}

/// Unified upstream transport stream for TCP and Unix domain sockets.
pub(crate) enum UpstreamStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl UpstreamStream {
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.try_read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.try_read(buf),
        }
    }

    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.try_write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.try_write(buf),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Pre-parsed dial target for an `http://` or `unix://` upstream (avoids per-connect DNS/URI parsing).
#[derive(Clone, Debug)]
pub(crate) enum UpstreamTarget {
    Addr(SocketAddr),
    Host(String, u16),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl UpstreamTarget {
    pub(crate) fn from_authority(authority: &http::uri::Authority, default_port: u16) -> Self {
        let port = authority.port_u16().unwrap_or(default_port);
        let host = authority.host();
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            Self::Addr(SocketAddr::new(ip, port))
        } else {
            Self::Host(host.to_owned(), port)
        }
    }

    #[cfg(unix)]
    pub(crate) fn from_unix(path: PathBuf) -> Self {
        Self::Unix(path)
    }

    async fn connect(
        &self,
        connect_timeout: Duration,
        tcp_keepalive: crate::config::TcpKeepaliveConfig,
    ) -> io::Result<UpstreamStream> {
        match self {
            Self::Addr(addr) => {
                let stream = timeout(connect_timeout, TcpStream::connect(*addr))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out")
                    })??;
                crate::stream::configure_tcp_socket_with(&stream, tcp_keepalive);
                Ok(UpstreamStream::Tcp(stream))
            }
            Self::Host(host, port) => {
                let stream = timeout(connect_timeout, TcpStream::connect((host.as_str(), *port)))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out")
                    })??;
                crate::stream::configure_tcp_socket_with(&stream, tcp_keepalive);
                Ok(UpstreamStream::Tcp(stream))
            }
            #[cfg(unix)]
            Self::Unix(path) => {
                let stream = timeout(connect_timeout, UnixStream::connect(path))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out")
                    })??;
                Ok(UpstreamStream::Unix(stream))
            }
        }
    }
}

/// Lightweight raw TCP/Unix keep-alive pool for the single-task HTTP/1.1 fast path.
#[derive(Default)]
pub(crate) struct RawTcpPool {
    idle: Mutex<VecDeque<(Instant, UpstreamStream)>>,
    sweeper: OnceLock<JoinHandle<()>>,
}

impl Drop for RawTcpPool {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.get() {
            task.abort();
        }
    }
}

impl RawTcpPool {
    fn take_verified(&self) -> Option<UpstreamStream> {
        loop {
            let candidate = {
                let mut evicted = Vec::new();
                let popped = {
                    let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    let mut chosen = None;
                    while let Some((since, stream)) = idle.pop_back() {
                        if now.saturating_duration_since(since) >= IDLE_TIMEOUT {
                            evicted.push(stream);
                            continue;
                        }
                        chosen = Some(stream);
                        break;
                    }
                    chosen
                };
                drop(evicted);
                popped
            };
            let stream = candidate?;
            if is_socket_clean_idle(&stream) {
                return Some(stream);
            }
            drop(stream);
        }
    }

    fn put(self: &Arc<Self>, stream: UpstreamStream) {
        if !is_socket_clean_idle(&stream) {
            return;
        }
        let mut evicted = Vec::new();
        {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            while idle
                .front()
                .is_some_and(|(since, _)| now.saturating_duration_since(*since) >= IDLE_TIMEOUT)
            {
                if let Some((_, old)) = idle.pop_front() {
                    evicted.push(old);
                }
            }
            if idle.len() >= MAX_IDLE
                && let Some((_, old)) = idle.pop_front()
            {
                evicted.push(old);
            }
            idle.push_back((now, stream));
        }
        drop(evicted);
        self.sweeper.get_or_init(|| {
            let pool = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(pool) = pool.upgrade() else { break };
                    let snapshot = {
                        let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                        std::mem::take(&mut *idle)
                    };
                    let now = Instant::now();
                    let mut survivors = VecDeque::with_capacity(snapshot.len());
                    for (since, stream) in snapshot {
                        if now.saturating_duration_since(since) < IDLE_TIMEOUT
                            && is_socket_clean_idle(&stream)
                        {
                            survivors.push_back((since, stream));
                        }
                        // Dropped outside the mutex!
                    }
                    let mut overflow = Vec::new();
                    let next = {
                        let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                        // Re-prepend older survivors before any newly pushed entries.
                        while let Some(entry) = survivors.pop_back() {
                            if idle.len() < MAX_IDLE {
                                idle.push_front(entry);
                            } else {
                                overflow.push(entry.1);
                            }
                        }
                        idle.front().map_or(now, |(since, _)| *since) + IDLE_TIMEOUT
                    };
                    drop(overflow);
                    drop(pool);
                    tokio::time::sleep_until(next).await;
                }
            })
        });
    }
}

fn is_socket_clean_idle(stream: &UpstreamStream) -> bool {
    let mut probe = [0u8; 1];
    loop {
        match stream.try_read(&mut probe) {
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => return true,
            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
            _ => return false,
        }
    }
}

/// Generic buffered stream used to seamlessly hand off untouched request bytes
/// to Hyper for any request not handled by the HTTP/1.1 fast path.
struct GenericBufferedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> GenericBufferedStream<S> {
    fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GenericBufferedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GenericBufferedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct HeldUpstream {
    upstream_id: usize,
    pool: Arc<RawTcpPool>,
    stream: Option<UpstreamStream>,
}

impl HeldUpstream {
    fn new(upstream_id: usize, pool: Arc<RawTcpPool>, stream: UpstreamStream) -> Self {
        Self {
            upstream_id,
            pool,
            stream: Some(stream),
        }
    }

    fn take_stream(mut self) -> Option<UpstreamStream> {
        self.stream.take()
    }

    fn release(mut self) {
        if let Some(stream) = self.stream.take() {
            self.pool.put(stream);
        }
    }
}

impl Drop for HeldUpstream {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            self.pool.put(stream);
        }
    }
}

enum FastExit<S> {
    Done,
    Delegate(S, Bytes),
}

pub(crate) async fn serve_connection_with_drain<S>(
    stream: S,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match run_fast_loop(
        stream,
        &server,
        peer,
        secure,
        &connections.drain,
        &connections.h2_drain,
        connections.monitor.as_ref(),
    )
    .await?
    {
        FastExit::Done => Ok(()),
        FastExit::Delegate(stream, prefix) => {
            delegate_to_hyper(stream, prefix, server, peer, secure, connections).await
        }
    }
}

async fn run_fast_loop<S>(
    mut stream: S,
    server: &Server,
    peer: SocketAddr,
    secure: bool,
    drain: &CancellationToken,
    h2_drain: &CancellationToken,
    monitor: Option<&Arc<crate::blocking_telemetry::TcpConnMonitor>>,
) -> Result<FastExit<S>, BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let max_header_size = server.max_header_size();
    let max_request_line_size = server.max_request_line_size();
    let nginx_http1 = server.http1_profile() == crate::config::Http1Profile::Nginx;
    let server_header = server.server_header();
    let server_header_apply = server.server_header_for_apply();
    let client_header_timeout = server.client_header_timeout();
    let client_idle_timeout = server.keepalive_timeout();
    let direct_ip = peer.ip().to_canonical();
    let mut down_read = BytesMut::with_capacity(2048);
    let mut up_write = BytesMut::new();
    let mut up_read = BytesMut::new();
    let mut down_write = BytesMut::new();
    let mut header_spans: Vec<HeaderSpan> = Vec::with_capacity(16);
    let mut peer_ip: Option<String> = None;
    let mut held: Option<HeldUpstream> = None;
    let mut requests_served: u64 = 0;

    loop {
        if down_read.is_empty() && down_read.capacity() > SHRINK_BUF_THRESHOLD {
            down_read = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        if up_read.is_empty() && up_read.capacity() > SHRINK_BUF_THRESHOLD {
            up_read = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        if up_write.capacity() > SHRINK_BUF_THRESHOLD {
            up_write = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        if down_write.capacity() > SHRINK_BUF_THRESHOLD {
            down_write = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        if header_spans.capacity() > 64 {
            header_spans.clear();
            header_spans.shrink_to(16);
        }

        let initial_wait_timeout = if requests_served == 0 {
            client_header_timeout
        } else {
            client_idle_timeout
        };
        // Read until complete HTTP/1.1 request headers are buffered.
        let read_result = read_request_headers(
            &mut stream,
            &mut down_read,
            &mut header_spans,
            &mut held,
            max_header_size,
            max_request_line_size,
            nginx_http1,
            client_header_timeout,
            initial_wait_timeout,
            drain,
            h2_drain,
        )
        .await;
        let parsed = match read_result {
            Ok(ReadHead::Closed) => {
                if let Some(h) = held.take() {
                    h.release();
                }
                return Ok(FastExit::Done);
            }
            Ok(ReadHead::Delegate) => {
                if let Some(h) = held.take() {
                    h.release();
                }
                return Ok(FastExit::Delegate(stream, down_read.freeze()));
            }
            Ok(ReadHead::ErrorClose { status, is_head }) => {
                if let Some(h) = held.take() {
                    h.release();
                }
                let in_bytes = down_read.len() as u64;
                let msg = if status == StatusCode::URI_TOO_LONG {
                    "request URI too large\n"
                } else {
                    "bad request\n"
                };
                let out_bytes = write_error_response(
                    &mut stream,
                    status,
                    msg,
                    is_head,
                    true,
                    nginx_http1,
                    server_header,
                )
                .await
                .unwrap_or(0);
                let g = crate::metrics::global();
                if in_bytes > 0 {
                    g.total_http_bytes_in
                        .fetch_add(in_bytes, std::sync::atomic::Ordering::Relaxed);
                }
                if out_bytes > 0 {
                    g.total_http_bytes_out
                        .fetch_add(out_bytes, std::sync::atomic::Ordering::Relaxed);
                }
                let _ = timeout(WRITE_TIMEOUT, stream.shutdown()).await;
                return Ok(FastExit::Done);
            }
            Ok(ReadHead::Ready(meta)) => meta,
            Err(err) if nginx_http1 && err.kind() == io::ErrorKind::TimedOut => {
                if let Some(h) = held.take() {
                    h.release();
                }
                let _ = timeout(WRITE_TIMEOUT, stream.shutdown()).await;
                return Ok(FastExit::Done);
            }
            Err(err) => return Err(err.into()),
        };

        // Resolve client IP (when trusted_proxies is configured) and target route/proxy.
        let (client_ip, peer_was_trusted, from_dedicated_header) =
            server.resolve_client_ip_from_spans(direct_ip, &down_read, &header_spans);
        let target = {
            let host = match parsed.host_normalized(&down_read) {
                Some(host) => host,
                None => {
                    if let Some(h) = held.take() {
                        h.release();
                    }
                    return Ok(FastExit::Delegate(stream, down_read.freeze()));
                }
            };
            let method = slice(&down_read, parsed.method);
            let path = slice(&down_read, parsed.path);
            let (Ok(method_str), Ok(path_str)) =
                (std::str::from_utf8(method), std::str::from_utf8(path))
            else {
                if let Some(h) = held.take() {
                    h.release();
                }
                return Ok(FastExit::Delegate(stream, down_read.freeze()));
            };
            let path_only = path_str.split_once('?').map_or(path_str, |(p, _)| p);
            server.resolve_fast_proxy(&host, method_str, path_only, secure, direct_ip, client_ip)
        };

        let Some((site, proxy)) = target else {
            if let Some(h) = held.take() {
                h.release();
            }
            return Ok(FastExit::Delegate(stream, down_read.freeze()));
        };

        // For requests with a Content-Length body, check if the full body is already buffered
        // (doing at most one non-blocking poll to drain an already-queued packet/TLS record).
        // Slow-trickle, duplex, or large streaming uploads delegate cleanly to Hyper.
        let body_len = parsed.content_length;
        if body_len > 0 {
            if body_len > MAX_INLINE_REQ_BODY {
                if let Some(h) = held.take() {
                    h.release();
                }
                return Ok(FastExit::Delegate(stream, down_read.freeze()));
            }
            let total_needed = parsed.header_len + body_len;
            if down_read.len() < total_needed {
                down_read.reserve(total_needed - down_read.len());
                let _ = try_read_nonblocking(&mut stream, &mut down_read, total_needed).await;
            }
            if secure && down_read.len() < total_needed {
                let _ = timeout(Duration::from_millis(5), async {
                    while down_read.len() < total_needed {
                        down_read.reserve(total_needed - down_read.len());
                        match stream.read_buf(&mut down_read).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                })
                .await;
            }
            if down_read.len() < total_needed {
                if let Some(h) = held.take() {
                    h.release();
                }
                return Ok(FastExit::Delegate(stream, down_read.freeze()));
            }
        }

        // Lazily initialize fast-proxy buffers only once a request actually takes the fast path.
        if up_write.capacity() == 0 {
            up_write.reserve(4 * 1024);
        }
        if up_read.capacity() == 0 {
            up_read.reserve(INITIAL_BUF_CAP);
        }
        if down_write.capacity() == 0 {
            down_write.reserve(INITIAL_BUF_CAP);
        }
        let peer_ip_str = peer_ip.get_or_insert_with(|| direct_ip.to_string());
        let client_ip_owned = (client_ip != direct_ip).then(|| client_ip.to_string());
        let client_ip_str = client_ip_owned.as_deref().unwrap_or(peer_ip_str.as_str());
        let strip_headers = if peer_was_trusted {
            &[][..]
        } else {
            server.untrusted_strip_headers()
        };

        // Format upstream HTTP/1.1 request (headers + inline body) directly into `up_write`.
        format_upstream_request(
            &mut up_write,
            &down_read,
            &parsed,
            &header_spans,
            peer_ip_str,
            client_ip_str,
            peer_was_trusted,
            from_dedicated_header,
            strip_headers,
            secure,
            proxy.header_up(),
        );
        let method = slice(&down_read, parsed.method);
        let is_head = method == b"HEAD";
        let replayable = body_len == 0 && (method == b"GET" || is_head || method == b"OPTIONS");
        let client_close = parsed.client_close;

        let req_started = Instant::now();
        let req_wire_bytes = (parsed.header_len + body_len) as u64;
        let site_metrics = site.metrics();
        let _site_active = site_metrics.track_active();
        site_metrics.record_bytes_in(req_wire_bytes);

        // Request bytes are now copied into `up_write`; release them from `down_read`.
        down_read.advance(parsed.header_len + body_len);

        // Execute upstream exchange with retries, pooling, and streaming response relay.
        let close_downstream = client_close || drain.is_cancelled() || h2_drain.is_cancelled();
        let mut telemetry_guard = monitor.map(|m| m.begin_stream());
        if body_len > 0
            && let Some(g) = telemetry_guard.as_mut()
        {
            g.add_upload_bytes(body_len as u64);
        }
        let (outcome, dl_bytes, resp_wire_bytes, resp_status) = forward_exchange(
            &mut stream,
            server,
            site,
            proxy,
            &up_write,
            &mut up_read,
            &mut down_write,
            &mut header_spans,
            &mut held,
            is_head,
            replayable,
            close_downstream,
            server_header_apply,
            telemetry_guard.as_mut(),
            req_started,
        )
        .await?;
        site_metrics.record_bytes_out(resp_wire_bytes);
        site_metrics.record_request_complete(resp_status, req_started.elapsed());
        drop(_site_active);
        requests_served = requests_served.saturating_add(1);
        if let Some(mut g) = telemetry_guard.take() {
            if dl_bytes > 0 {
                g.defer_until_acked(dl_bytes);
            } else if g.upload_bytes() > 0 {
                g.defer_until_acked(0);
            } else {
                g.mark_clean();
            }
        }

        if outcome == ExchangeOutcome::CloseDownstream || close_downstream {
            if let Some(h) = held.take() {
                h.release();
            }
            let _ = timeout(WRITE_TIMEOUT, stream.shutdown()).await;
            return Ok(FastExit::Done);
        }
    }
}

async fn delegate_to_hyper<S>(
    stream: S,
    prefix: Bytes,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let buffered = GenericBufferedStream::new(prefix, stream);
    if secure {
        crate::server::serve_http1_with_drain(buffered, server, peer, true, connections).await
    } else {
        crate::server::serve_connection_with_drain(buffered, server, peer, false, connections).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExchangeOutcome {
    KeepAlive,
    CloseDownstream,
}

struct ParsedRequest {
    header_len: usize,
    method: Span,
    path: Span,
    host_raw: Span,
    host_slice: Span,
    host_has_upper: bool,
    content_length: usize,
    client_close: bool,
    custom_hop: [Span; MAX_CUSTOM_HOP],
    custom_hop_len: usize,
}

impl ParsedRequest {
    fn host_normalized<'a>(&self, buf: &'a [u8]) -> Option<std::borrow::Cow<'a, str>> {
        let host = std::str::from_utf8(slice(buf, self.host_slice)).ok()?;
        if !self.host_has_upper {
            Some(std::borrow::Cow::Borrowed(host))
        } else {
            Some(std::borrow::Cow::Owned(host.to_ascii_lowercase()))
        }
    }
}

enum ReadHead {
    Closed,
    Delegate,
    ErrorClose { status: StatusCode, is_head: bool },
    Ready(ParsedRequest),
}

fn check_request_line_limit(buf: &[u8], limit: usize) -> Option<(StatusCode, bool)> {
    let lf_pos = buf.iter().position(|&b| b == b'\n');
    let is_head = buf.starts_with(b"HEAD ");
    if let Some(pos) = lf_pos {
        let line_len = pos + 1;
        if line_len <= limit {
            return None;
        }
        let raw_line = &buf[..pos];
        if pos == 0 || buf[pos - 1] != b'\r' {
            return Some((StatusCode::BAD_REQUEST, is_head));
        }
        let line = &raw_line[..raw_line.len() - 1];
        if has_invalid_header_ctl(line) {
            return Some((StatusCode::BAD_REQUEST, is_head));
        }
        let mut parts = line.split(|&b| b == b' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Some((StatusCode::BAD_REQUEST, is_head));
        };
        if method.is_empty()
            || !method.iter().all(|&b| is_http_token_byte(b))
            || target.is_empty()
            || !(version == b"HTTP/1.1" || version == b"HTTP/1.0")
        {
            return Some((StatusCode::BAD_REQUEST, is_head));
        }
        Some((StatusCode::URI_TOO_LONG, is_head))
    } else if buf.len() > limit {
        if has_invalid_header_ctl(buf) {
            return Some((StatusCode::BAD_REQUEST, is_head));
        }
        if let Some(sp) = buf.iter().position(|&b| b == b' ') {
            let method = &buf[..sp];
            if !method.is_empty() && method.iter().all(|&b| is_http_token_byte(b)) {
                return Some((StatusCode::URI_TOO_LONG, is_head));
            }
        }
        Some((StatusCode::BAD_REQUEST, is_head))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_request_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    header_spans: &mut Vec<HeaderSpan>,
    held: &mut Option<HeldUpstream>,
    max_header_size: usize,
    max_request_line_size: Option<usize>,
    nginx_http1: bool,
    client_header_timeout: Option<Duration>,
    initial_wait_timeout: Option<Duration>,
    drain: &CancellationToken,
    h2_drain: &CancellationToken,
) -> io::Result<ReadHead> {
    let mut header_deadline: Option<Instant> = None;
    let mut skipped_empty_lines = 0usize;
    loop {
        while skipped_empty_lines < MAX_LEADING_EMPTY_LINES && buf.starts_with(b"\r\n") {
            buf.advance(2);
            skipped_empty_lines += 1;
        }
        if skipped_empty_lines >= MAX_LEADING_EMPTY_LINES && buf.starts_with(b"\r\n") {
            return Ok(ReadHead::ErrorClose {
                status: StatusCode::BAD_REQUEST,
                is_head: false,
            });
        }
        if !buf.is_empty() {
            if let Some(limit) = max_request_line_size
                && let Some((status, is_head)) = check_request_line_limit(buf, limit)
            {
                return Ok(ReadHead::ErrorClose { status, is_head });
            }
            match try_parse_request(buf, header_spans, nginx_http1) {
                ParseAttempt::Complete(parsed) => {
                    if parsed.header_len > max_header_size {
                        return Ok(ReadHead::Delegate);
                    }
                    return Ok(ReadHead::Ready(parsed));
                }
                ParseAttempt::Delegate => return Ok(ReadHead::Delegate),
                ParseAttempt::Partial => {
                    if let Some(h) = held.take() {
                        h.release();
                    }
                    if buf.len() >= max_header_size {
                        return Ok(ReadHead::Delegate);
                    }
                    if header_deadline.is_none()
                        && let Some(dur) = client_header_timeout
                    {
                        header_deadline = Some(Instant::now() + dur);
                    }
                }
            }
        } else if skipped_empty_lines > 0 {
            if let Some(h) = held.take() {
                h.release();
            }
            if header_deadline.is_none()
                && let Some(dur) = client_header_timeout
            {
                header_deadline = Some(Instant::now() + dur);
            }
        }

        if buf.capacity() - buf.len() < 2048 {
            buf.reserve(4096);
        }

        let n = read_downstream_next(
            stream,
            buf,
            held,
            header_deadline,
            initial_wait_timeout,
            drain,
            h2_drain,
        )
        .await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(ReadHead::Closed);
            }
            return Ok(ReadHead::Delegate);
        }
    }
}

async fn read_downstream_next<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    held: &mut Option<HeldUpstream>,
    header_deadline: Option<Instant>,
    initial_wait_timeout: Option<Duration>,
    drain: &CancellationToken,
    h2_drain: &CancellationToken,
) -> io::Result<usize> {
    // Fast path: try one non-blocking read before arming any idle/header timer.
    // If we hold a sticky upstream connection and the next request is already ready,
    // we keep it with 0 mutex locks; if Pending, release it to the pool immediately
    // so idle clients never hoard backend sockets.
    if header_deadline.is_none() {
        if let Some(res) = try_read_nonblocking_once(stream, buf).await {
            return res;
        }
        if let Some(h) = held.take() {
            h.release();
        }
    }

    let wait_dur = match header_deadline {
        Some(deadline) => {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return if buf.is_empty() {
                    Ok(0)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "client header read timed out",
                    ))
                };
            }
            Some(rem)
        }
        None if buf.is_empty() => {
            if let Some(dur) = initial_wait_timeout
                && dur.is_zero()
            {
                return Ok(0);
            }
            initial_wait_timeout
        }
        None => None,
    };

    match wait_dur {
        Some(dur) => {
            tokio::select! {
                biased;
                _ = drain.cancelled(), if buf.is_empty() => Ok(0),
                _ = h2_drain.cancelled(), if buf.is_empty() => Ok(0),
                result = timeout(dur, stream.read_buf(buf)) => match result {
                    Ok(read) => read,
                    Err(_) => {
                        if buf.is_empty() {
                            Ok(0)
                        } else {
                            Err(io::Error::new(io::ErrorKind::TimedOut, "client header read timed out"))
                        }
                    }
                }
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = drain.cancelled(), if buf.is_empty() => Ok(0),
                _ = h2_drain.cancelled(), if buf.is_empty() => Ok(0),
                result = stream.read_buf(buf) => result,
            }
        }
    }
}

async fn try_read_nonblocking_once<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Option<io::Result<usize>> {
    poll_fn(|cx| {
        let before = buf.len();
        buf.reserve(4096);
        let spare = buf.spare_capacity_mut();
        let mut read_buf = ReadBuf::uninit(spare);
        match Pin::new(&mut *stream).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                // SAFETY: `poll_read` initialized `n` bytes in `spare`.
                unsafe {
                    buf.set_len(before + n);
                }
                Poll::Ready(Some(Ok(n)))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Ready(None),
        }
    })
    .await
}

async fn try_read_nonblocking<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    target_len: usize,
) -> io::Result<()> {
    while buf.len() < target_len {
        match try_read_nonblocking_once(stream, buf).await {
            Some(Ok(0)) | None => break,
            Some(Ok(_)) => continue,
            Some(Err(err)) => return Err(err),
        }
    }
    Ok(())
}

enum ParseAttempt {
    Partial,
    Delegate,
    Complete(ParsedRequest),
}

#[inline]
fn has_bare_lf(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
}

fn try_parse_request(
    buf: &[u8],
    header_spans: &mut Vec<HeaderSpan>,
    nginx_http1: bool,
) -> ParseAttempt {
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut raw_headers);
    let header_len = match req.parse(buf) {
        Ok(httparse::Status::Partial) => return ParseAttempt::Partial,
        Ok(httparse::Status::Complete(len)) => len,
        Err(_) => return ParseAttempt::Delegate,
    };
    if has_bare_lf(&buf[..header_len]) {
        return ParseAttempt::Delegate;
    }
    let is_http10 = req.version == Some(0);
    if req.version != Some(1) && !(nginx_http1 && is_http10) {
        return ParseAttempt::Delegate;
    }
    let (Some(method), Some(path)) = (req.method, req.path) else {
        return ParseAttempt::Delegate;
    };
    if method.eq_ignore_ascii_case("CONNECT")
        || !path.starts_with('/')
        || !is_valid_origin_form(path.as_bytes())
    {
        return ParseAttempt::Delegate;
    }

    let base = buf.as_ptr() as usize;
    let span_of = |slice: &[u8]| -> Span {
        if slice.is_empty() {
            return (0, 0);
        }
        let start = (slice.as_ptr() as usize - base) as u32;
        (start, start + slice.len() as u32)
    };

    header_spans.clear();
    let mut host_raw: Option<Span> = None;
    let mut host_slice: Span = (0, 0);
    let mut host_has_upper = false;
    let mut content_length: Option<usize> = None;
    let mut client_close = is_http10;
    let mut custom_hop = [(0u32, 0u32); MAX_CUSTOM_HOP];
    let mut custom_hop_len = 0usize;

    for header in req.headers.iter() {
        let name = header.name.as_bytes();
        let value = header.value;
        // Reject invalid control chars in header values.
        if has_invalid_header_ctl(value) {
            return ParseAttempt::Delegate;
        }
        if name.eq_ignore_ascii_case(b"host") {
            if host_raw.is_some() {
                // Duplicate Host header -> delegate to Hyper/handle for 400.
                return ParseAttempt::Delegate;
            }
            let Some((h_start, h_end, upper)) = parse_fast_host_span(value) else {
                return ParseAttempt::Delegate;
            };
            let v_span = span_of(value);
            host_raw = Some(v_span);
            host_slice = (v_span.0 + h_start as u32, v_span.0 + h_end as u32);
            host_has_upper = upper;
        } else if name.eq_ignore_ascii_case(b"upgrade") || name.eq_ignore_ascii_case(b"expect") {
            return ParseAttempt::Delegate;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return ParseAttempt::Delegate;
            }
            let Some(cl) = parse_strict_content_length(value) else {
                return ParseAttempt::Delegate;
            };
            content_length = Some(cl);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            // Delegate chunked/TE requests (and TE+CL smuggling) to Hyper.
            return ParseAttempt::Delegate;
        } else if name.eq_ignore_ascii_case(b"connection") {
            for part in value.split(|&b| b == b',') {
                let token = trim_ows(part);
                if token.is_empty() {
                    continue;
                }
                if token.eq_ignore_ascii_case(b"close") {
                    client_close = true;
                } else if token.eq_ignore_ascii_case(b"keep-alive")
                    || token.eq_ignore_ascii_case(b"content-length")
                    || token.eq_ignore_ascii_case(b"host")
                    || is_standard_hop_by_hop(token)
                {
                    continue;
                } else {
                    if custom_hop_len >= MAX_CUSTOM_HOP {
                        return ParseAttempt::Delegate;
                    }
                    custom_hop[custom_hop_len] = span_of(token);
                    custom_hop_len += 1;
                }
            }
        }
        header_spans.push((span_of(name), span_of(value)));
    }

    let Some(host_raw) = host_raw else {
        return ParseAttempt::Delegate;
    };

    ParseAttempt::Complete(ParsedRequest {
        header_len,
        method: span_of(method.as_bytes()),
        path: span_of(path.as_bytes()),
        host_raw,
        host_slice,
        host_has_upper,
        content_length: content_length.unwrap_or(0),
        client_close,
        custom_hop,
        custom_hop_len,
    })
}

/// Fast strict ASCII `Host` validator returning `(host_start, host_end, has_uppercase)`.
pub(crate) fn parse_fast_host_span(raw: &[u8]) -> Option<(usize, usize, bool)> {
    if raw.is_empty() {
        return None;
    }
    let (host_start, host_end) = if raw[0] == b'[' {
        let close = raw.iter().position(|&b| b == b']')?;
        let inner = &raw[1..close];
        if inner.is_empty()
            || !inner
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let inner_str = std::str::from_utf8(inner).ok()?;
        inner_str.parse::<std::net::Ipv6Addr>().ok()?;
        let rest = &raw[close + 1..];
        if !rest.is_empty() {
            let port_bytes = rest.strip_prefix(b":")?;
            validate_port_bytes(port_bytes)?;
        }
        (0, close + 1)
    } else {
        let mut colon = None;
        for (i, &b) in raw.iter().enumerate() {
            if b == b':' {
                if colon.is_some() {
                    return None;
                }
                colon = Some(i);
            } else if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
                return None;
            }
        }
        let mut end = match colon {
            Some(pos) => {
                validate_port_bytes(&raw[pos + 1..])?;
                pos
            }
            None => raw.len(),
        };
        if end > 0 && raw[end - 1] == b'.' {
            end -= 1;
        }
        if end == 0
            || raw[0] == b'.'
            || raw[end - 1] == b'.'
            || raw[..end].windows(2).any(|w| w == b"..")
        {
            return None;
        }
        (0, end)
    };
    let has_upper = raw[host_start..host_end].iter().any(u8::is_ascii_uppercase);
    Some((host_start, host_end, has_upper))
}

fn validate_port_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty()
        || bytes.len() > 5
        || bytes[0] == b'0'
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let mut port: u32 = 0;
    for &b in bytes {
        port = port * 10 + u32::from(b - b'0');
    }
    u16::try_from(port).ok()
}

fn parse_strict_content_length(raw: &[u8]) -> Option<usize> {
    let trimmed = trim_ows(raw);
    if trimmed.is_empty() || !trimmed.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val: u64 = 0;
    for &b in trimmed {
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    usize::try_from(val).ok()
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn is_standard_hop_by_hop(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"proxy-connection")
        || name.eq_ignore_ascii_case(b"proxy-authenticate")
        || name.eq_ignore_ascii_case(b"proxy-authorization")
        || name.eq_ignore_ascii_case(b"te")
        || name.eq_ignore_ascii_case(b"trailer")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"upgrade")
}

fn header_op_suppresses(ops: &[HeaderOperation], name: &[u8]) -> bool {
    ops.iter().any(|op| {
        (!op.append() || op.value().is_none())
            && op.name().as_str().as_bytes().eq_ignore_ascii_case(name)
    })
}

fn write_fast_header_template(out: &mut BytesMut, template: &str, client_ip: &str, peer_ip: &str) {
    let mut rest = template;
    while let Some((literal, after_open)) = rest.split_once('{') {
        out.extend_from_slice(literal.as_bytes());
        let Some((name, tail)) = after_open.split_once('}') else {
            out.extend_from_slice(b"{");
            out.extend_from_slice(after_open.as_bytes());
            return;
        };
        match name {
            "client_ip" | "http.vars.client_ip" => out.extend_from_slice(client_ip.as_bytes()),
            "remote_ip" | "remote_host" | "http.request.remote.ip" | "http.request.remote.host" => {
                out.extend_from_slice(peer_ip.as_bytes())
            }
            _ => {
                out.extend_from_slice(b"{");
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(b"}");
            }
        }
        rest = tail;
    }
    out.extend_from_slice(rest.as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn format_upstream_request(
    out: &mut BytesMut,
    buf: &[u8],
    parsed: &ParsedRequest,
    header_spans: &[HeaderSpan],
    peer_ip: &str,
    client_ip: &str,
    peer_was_trusted: bool,
    from_dedicated_header: bool,
    strip_headers: &[http::HeaderName],
    secure: bool,
    header_up: &[HeaderOperation],
) {
    out.clear();
    out.extend_from_slice(slice(buf, parsed.method));
    out.extend_from_slice(b" ");
    out.extend_from_slice(slice(buf, parsed.path));
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let has_ops = !header_up.is_empty();
    let has_strip = !strip_headers.is_empty();
    for &(name_span, val_span) in header_spans {
        let name = slice(buf, name_span);
        if is_standard_hop_by_hop(name)
            || name.eq_ignore_ascii_case(b"x-forwarded-for")
            || name.eq_ignore_ascii_case(b"x-forwarded-host")
            || name.eq_ignore_ascii_case(b"x-forwarded-proto")
        {
            continue;
        }
        if has_strip
            && strip_headers
                .iter()
                .any(|h| h.as_str().as_bytes().eq_ignore_ascii_case(name))
        {
            continue;
        }
        if parsed.custom_hop_len > 0
            && parsed.custom_hop[..parsed.custom_hop_len]
                .iter()
                .any(|&span| slice(buf, span).eq_ignore_ascii_case(name))
        {
            continue;
        }
        if has_ops && header_op_suppresses(header_up, name) {
            continue;
        }
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(slice(buf, val_span));
        out.extend_from_slice(b"\r\n");
    }

    if !has_ops || !header_op_suppresses(header_up, b"x-forwarded-host") {
        out.extend_from_slice(b"x-forwarded-host: ");
        out.extend_from_slice(slice(buf, parsed.host_raw));
        out.extend_from_slice(b"\r\n");
    }
    if !has_ops || !header_op_suppresses(header_up, b"x-forwarded-proto") {
        let preserved_proto = if peer_was_trusted {
            let proto_custom_hop = parsed.custom_hop_len > 0
                && parsed.custom_hop[..parsed.custom_hop_len]
                    .iter()
                    .any(|&span| slice(buf, span).eq_ignore_ascii_case(b"x-forwarded-proto"));
            if proto_custom_hop {
                None
            } else {
                let mut found: Option<&[u8]> = None;
                let mut valid = true;
                for &(name_span, val_span) in header_spans {
                    if slice(buf, name_span).eq_ignore_ascii_case(b"x-forwarded-proto") {
                        if found.is_some() {
                            valid = false;
                            break;
                        }
                        let trimmed = trim_ows(slice(buf, val_span));
                        if trimmed.eq_ignore_ascii_case(b"http")
                            || trimmed.eq_ignore_ascii_case(b"https")
                        {
                            found = Some(trimmed);
                        } else {
                            valid = false;
                            break;
                        }
                    }
                }
                if valid { found } else { None }
            }
        } else {
            None
        };
        if let Some(proto) = preserved_proto {
            out.extend_from_slice(b"x-forwarded-proto: ");
            out.extend_from_slice(proto);
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(if secure {
                b"x-forwarded-proto: https\r\n"
            } else {
                b"x-forwarded-proto: http\r\n"
            });
        }
    }
    if !has_ops || !header_op_suppresses(header_up, b"x-forwarded-for") {
        out.extend_from_slice(b"x-forwarded-for: ");
        if peer_was_trusted {
            if from_dedicated_header {
                if client_ip != peer_ip {
                    out.extend_from_slice(client_ip.as_bytes());
                    out.extend_from_slice(b", ");
                }
            } else {
                let xff_custom_hop = parsed.custom_hop_len > 0
                    && parsed.custom_hop[..parsed.custom_hop_len]
                        .iter()
                        .any(|&span| slice(buf, span).eq_ignore_ascii_case(b"x-forwarded-for"));
                let has_non_ascii_xff = !xff_custom_hop
                    && header_spans.iter().any(|&(name_span, val_span)| {
                        slice(buf, name_span).eq_ignore_ascii_case(b"x-forwarded-for")
                            && !slice(buf, val_span).is_ascii()
                    });
                let mut wrote_existing = false;
                if !xff_custom_hop && !has_non_ascii_xff {
                    for &(name_span, val_span) in header_spans {
                        if slice(buf, name_span).eq_ignore_ascii_case(b"x-forwarded-for") {
                            let existing = trim_ows(slice(buf, val_span));
                            if !existing.is_empty() {
                                out.extend_from_slice(existing);
                                out.extend_from_slice(b", ");
                                wrote_existing = true;
                            }
                        }
                    }
                }
                if !wrote_existing && client_ip != peer_ip {
                    out.extend_from_slice(client_ip.as_bytes());
                    out.extend_from_slice(b", ");
                }
            }
        }
        out.extend_from_slice(peer_ip.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if has_ops {
        for op in header_up {
            if let Some(value) = op.value() {
                out.extend_from_slice(op.name().as_str().as_bytes());
                out.extend_from_slice(b": ");
                match value {
                    HeaderOpValue::Static(val) => out.extend_from_slice(val.as_bytes()),
                    HeaderOpValue::Dynamic(tpl) => {
                        write_fast_header_template(out, tpl, client_ip, peer_ip);
                    }
                }
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    if parsed.content_length > 0 {
        out.extend_from_slice(&buf[parsed.header_len..parsed.header_len + parsed.content_length]);
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    downstream: &mut S,
    server: &Server,
    site: &Site,
    proxy: &ProxyHandler,
    req_bytes: &[u8],
    up_read: &mut BytesMut,
    down_write: &mut BytesMut,
    header_spans: &mut Vec<HeaderSpan>,
    held: &mut Option<HeldUpstream>,
    is_head: bool,
    replayable: bool,
    close_downstream: bool,
    server_header_apply: Option<&str>,
    mut telemetry_guard: Option<&mut crate::blocking_telemetry::StreamDropGuard>,
    req_started: Instant,
) -> Result<(ExchangeOutcome, u64, u64, u16), BoxError> {
    let settings = proxy.settings();
    let connect_timeout = Duration::from_secs(settings.connect_timeout_secs.unwrap_or(10));
    let header_timeout = settings.effective_response_header_timeout(server.request_timeout());
    let stream_idle_timeout = settings.effective_stream_idle_timeout();
    let upstreams = proxy.upstreams();
    let start = match settings.lb_policy {
        ProxyPolicy::RoundRobin if upstreams.len() > 1 => proxy.next_upstream_index(),
        _ => 0,
    };
    let fail_duration = settings.effective_fail_duration(upstreams.len());
    let (mut now_ms, any_not_in_cooldown) = if fail_duration.is_some() {
        let now_ms = crate::server::monotonic_ms();
        let any = upstreams
            .iter()
            .any(|u| u.is_healthy() && !u.is_in_cooldown(now_ms));
        (now_ms, any)
    } else {
        (0, false)
    };
    let mut retries = if replayable { settings.lb_retries } else { 0 };
    let mut any_healthy = false;
    let mut any_attempted = false;
    let mut skipped_cooldown = false;
    let mut last_failed_idx: Option<usize> = None;
    let mut last_was_timeout = false;
    let mut last_error: Option<(&Upstream, io::Error)> = None;
    let passes: &[bool] = if any_not_in_cooldown {
        &[true, false]
    } else {
        &[false]
    };

    'passes: for &skip_cooldown in passes {
        if !skip_cooldown && any_attempted && !skipped_cooldown && retries == 0 {
            break;
        }
        let pass_start = match last_failed_idx {
            Some(idx) if !skip_cooldown && upstreams.len() > 1 => (idx + 1) % upstreams.len(),
            _ => start,
        };
        for offset in 0..upstreams.len() {
            let idx = (pass_start + offset) % upstreams.len();
            let upstream = &upstreams[idx];
            if !upstream.is_healthy() {
                continue;
            }
            any_healthy = true;
            if skip_cooldown && upstream.is_in_cooldown(now_ms) {
                skipped_cooldown = true;
                continue;
            }
            if any_attempted {
                if retries == 0 {
                    break 'passes;
                }
                retries -= 1;
            }
            any_attempted = true;
            let upstream_id = upstream as *const Upstream as usize;
            let pool = upstream.raw_pool();

            match send_and_read_headers(
                upstream,
                upstream_id,
                pool,
                held,
                req_bytes,
                up_read,
                header_spans,
                connect_timeout,
                header_timeout,
                server.tcp_keepalive(),
                replayable,
                is_head,
            )
            .await
            {
                Ok((up_stream, resp)) => {
                    if fail_duration.is_some() {
                        upstream.clear_passive_unhealthy();
                    }
                    let resp_status = resp.status;
                    crate::metrics::global().record_http_status(resp_status);
                    let (outcome, dl_bytes) = match relay_response(
                        downstream,
                        up_stream,
                        upstream_id,
                        pool,
                        held,
                        site.proxy_response_headers_ordered(),
                        proxy.header_down(),
                        up_read,
                        down_write,
                        header_spans,
                        resp,
                        stream_idle_timeout,
                        close_downstream,
                        server.http1_profile() == crate::config::Http1Profile::Nginx,
                        server_header_apply,
                        telemetry_guard.as_deref_mut(),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            site.metrics()
                                .record_request_complete(resp_status, req_started.elapsed());
                            return Err(err);
                        }
                    };
                    return Ok((outcome, dl_bytes, dl_bytes, resp_status));
                }
                Err(SendError::Timeout) => {
                    crate::metrics::global()
                        .total_upstream_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    site.metrics().record_upstream_error();
                    if let Some(dur) = fail_duration {
                        upstream.mark_passive_unhealthy(dur);
                        now_ms = crate::server::monotonic_ms();
                    }
                    if replayable && retries > 0 {
                        last_was_timeout = true;
                        last_error = None;
                        last_failed_idx = Some(idx);
                        continue;
                    }
                    let out_bytes = match write_error_response(
                        downstream,
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream request timed out\n",
                        is_head,
                        close_downstream,
                        server.http1_profile() == crate::config::Http1Profile::Nginx,
                        server.server_header(),
                    )
                    .await
                    {
                        Ok(n) => n,
                        Err(err) => {
                            site.metrics().record_request_complete(
                                StatusCode::GATEWAY_TIMEOUT.as_u16(),
                                req_started.elapsed(),
                            );
                            return Err(err.into());
                        }
                    };
                    return Ok((
                        if close_downstream {
                            ExchangeOutcome::CloseDownstream
                        } else {
                            ExchangeOutcome::KeepAlive
                        },
                        0,
                        out_bytes,
                        StatusCode::GATEWAY_TIMEOUT.as_u16(),
                    ));
                }
                Err(SendError::Io(err)) => {
                    crate::metrics::global()
                        .total_upstream_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    site.metrics().record_upstream_error();
                    if let Some(dur) = fail_duration {
                        upstream.mark_passive_unhealthy(dur);
                        now_ms = crate::server::monotonic_ms();
                    }
                    last_was_timeout = false;
                    last_error = Some((upstream, err));
                    last_failed_idx = Some(idx);
                    if retries == 0 {
                        break 'passes;
                    }
                }
            }
        }
    }

    let nginx_http1 = server.http1_profile() == crate::config::Http1Profile::Nginx;
    let server_header = server.server_header();
    let (err_status, err_wire_bytes) = if let Some((upstream, err)) = last_error {
        warn!(upstream = %upstream.authority_str(), error = %err, "upstream request failed");
        let n = match write_error_response(
            downstream,
            StatusCode::BAD_GATEWAY,
            "upstream request failed\n",
            is_head,
            close_downstream,
            nginx_http1,
            server_header,
        )
        .await
        {
            Ok(n) => n,
            Err(io_err) => {
                site.metrics().record_request_complete(
                    StatusCode::BAD_GATEWAY.as_u16(),
                    req_started.elapsed(),
                );
                return Err(io_err.into());
            }
        };
        (StatusCode::BAD_GATEWAY.as_u16(), n)
    } else if last_was_timeout {
        let n = match write_error_response(
            downstream,
            StatusCode::GATEWAY_TIMEOUT,
            "upstream request timed out\n",
            is_head,
            close_downstream,
            nginx_http1,
            server_header,
        )
        .await
        {
            Ok(n) => n,
            Err(io_err) => {
                site.metrics().record_request_complete(
                    StatusCode::GATEWAY_TIMEOUT.as_u16(),
                    req_started.elapsed(),
                );
                return Err(io_err.into());
            }
        };
        (StatusCode::GATEWAY_TIMEOUT.as_u16(), n)
    } else if !any_healthy {
        crate::metrics::global()
            .total_upstream_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        site.metrics().record_upstream_error();
        let n = match write_error_response(
            downstream,
            StatusCode::SERVICE_UNAVAILABLE,
            "no healthy upstream available\n",
            is_head,
            close_downstream,
            nginx_http1,
            server_header,
        )
        .await
        {
            Ok(n) => n,
            Err(io_err) => {
                site.metrics().record_request_complete(
                    StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                    req_started.elapsed(),
                );
                return Err(io_err.into());
            }
        };
        (StatusCode::SERVICE_UNAVAILABLE.as_u16(), n)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE.as_u16(), 0)
    };
    Ok((
        if close_downstream {
            ExchangeOutcome::CloseDownstream
        } else {
            ExchangeOutcome::KeepAlive
        },
        0,
        err_wire_bytes,
        err_status,
    ))
}

enum SendError {
    Timeout,
    Io(io::Error),
}

#[derive(Clone, Copy)]
enum RespBodyMode {
    None,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

struct ParsedResponse {
    header_len: usize,
    status: u16,
    reason: Span,
    body_mode: RespBodyMode,
    upstream_close: bool,
    duplicate_content_length: bool,
    custom_hop: [Span; MAX_CUSTOM_HOP],
    custom_hop_len: usize,
    extra_custom_hop: Vec<Span>,
}

#[allow(clippy::too_many_arguments)]
async fn send_and_read_headers(
    upstream: &Upstream,
    upstream_id: usize,
    pool: &Arc<RawTcpPool>,
    held: &mut Option<HeldUpstream>,
    req_bytes: &[u8],
    up_read: &mut BytesMut,
    header_spans: &mut Vec<HeaderSpan>,
    connect_timeout: Duration,
    header_timeout: Option<Duration>,
    tcp_keepalive: crate::config::TcpKeepaliveConfig,
    replayable: bool,
    is_head: bool,
) -> Result<(UpstreamStream, ParsedResponse), SendError> {
    let mut deadline: Option<Instant> = None;

    // Acquire a reused socket (sticky first, then shared pool) or dial fresh.
    let mut reused = false;
    let mut up_stream = if let Some(h) = held.take() {
        if h.upstream_id == upstream_id {
            if let Some(stream) = h.take_stream()
                && is_socket_clean_idle(&stream)
            {
                reused = true;
                Some(stream)
            } else {
                None
            }
        } else {
            h.release();
            None
        }
    } else {
        None
    };

    if up_stream.is_none() {
        up_stream = pool.take_verified();
        if up_stream.is_some() {
            reused = true;
        }
    }

    loop {
        let mut stream = match up_stream.take() {
            Some(s) => s,
            None => {
                reused = false;
                let (dial_timeout, header_limited) = if let Some(ht) = header_timeout {
                    let dl = *deadline.get_or_insert_with(|| Instant::now() + ht);
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(SendError::Timeout);
                    }
                    (connect_timeout.min(remaining), remaining <= connect_timeout)
                } else {
                    (connect_timeout, false)
                };
                crate::metrics::global()
                    .total_pool_dials
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                upstream
                    .fast_target()
                    .connect(dial_timeout, tcp_keepalive)
                    .await
                    .map_err(|err| {
                        if err.kind() == io::ErrorKind::TimedOut && header_limited {
                            SendError::Timeout
                        } else {
                            SendError::Io(err)
                        }
                    })?
            }
        };

        // Fast non-blocking write of full request to upstream (0 timers, 0 clock_gettime on fast path).
        match stream.try_write(req_bytes) {
            Ok(n) if n == req_bytes.len() => {}
            Ok(n) => {
                let write_budget = if let Some(ht) = header_timeout {
                    let dl = *deadline.get_or_insert_with(|| Instant::now() + ht);
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(SendError::Timeout);
                    }
                    remaining
                } else {
                    WRITE_TIMEOUT
                };
                match timeout(write_budget, stream.write_all(&req_bytes[n..])).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) if reused && replayable => {
                        let _ = err;
                        continue;
                    }
                    Ok(Err(err)) => return Err(SendError::Io(err)),
                    Err(_) => return Err(SendError::Timeout),
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                let write_budget = if let Some(ht) = header_timeout {
                    let dl = *deadline.get_or_insert_with(|| Instant::now() + ht);
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(SendError::Timeout);
                    }
                    remaining
                } else {
                    WRITE_TIMEOUT
                };
                match timeout(write_budget, stream.write_all(req_bytes)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) if reused && replayable => {
                        let _ = err;
                        continue;
                    }
                    Ok(Err(err)) => return Err(SendError::Io(err)),
                    Err(_) => return Err(SendError::Timeout),
                }
            }
            Err(err) if reused && replayable => {
                let _ = err;
                continue;
            }
            Err(err) => return Err(SendError::Io(err)),
        }

        // Read upstream response headers (skipping any 1xx interim responses except 101).
        up_read.clear();
        let read_result = if let Some(ht) = header_timeout {
            let dl = *deadline.get_or_insert_with(|| Instant::now() + ht);
            let read_budget = dl.saturating_duration_since(Instant::now());
            if read_budget.is_zero() {
                return Err(SendError::Timeout);
            }
            match timeout(
                read_budget,
                read_upstream_response_headers(&mut stream, up_read, header_spans, is_head),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => return Err(SendError::Timeout),
            }
        } else {
            read_upstream_response_headers(&mut stream, up_read, header_spans, is_head).await
        };
        match read_result {
            Ok(resp) => {
                if reused {
                    crate::metrics::global()
                        .total_pool_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                return Ok((stream, resp));
            }
            Err(ReadRespError::EarlyClosed(err)) if reused && replayable => {
                let _ = err;
                continue;
            }
            Err(ReadRespError::EarlyClosed(err)) | Err(ReadRespError::Io(err)) => {
                return Err(SendError::Io(err));
            }
        }
    }
}

enum ReadRespError {
    EarlyClosed(io::Error),
    Io(io::Error),
}

const MAX_INTERIM_RESPONSES: usize = 16;

async fn read_upstream_response_headers(
    stream: &mut UpstreamStream,
    buf: &mut BytesMut,
    header_spans: &mut Vec<HeaderSpan>,
    is_head: bool,
) -> Result<ParsedResponse, ReadRespError> {
    let mut received_any = false;
    let mut interim_count = 0usize;
    loop {
        if !buf.is_empty() {
            match parse_upstream_response(buf, header_spans, is_head) {
                RespParse::Complete(resp) => {
                    if resp.header_len > 128 * 1024 {
                        return Err(ReadRespError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "upstream response headers too large",
                        )));
                    }
                    if (100..200).contains(&resp.status) {
                        if resp.status == 101 {
                            return Err(ReadRespError::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected upstream protocol switch",
                            )));
                        }
                        interim_count += 1;
                        if interim_count > MAX_INTERIM_RESPONSES {
                            return Err(ReadRespError::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "too many interim 1xx upstream responses",
                            )));
                        }
                        received_any = true;
                        buf.advance(resp.header_len);
                        continue;
                    }
                    return Ok(resp);
                }
                RespParse::Partial => {
                    if buf.len() >= 128 * 1024 {
                        return Err(ReadRespError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "upstream response headers too large",
                        )));
                    }
                }
                RespParse::Invalid(msg) => {
                    return Err(ReadRespError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        msg,
                    )));
                }
            }
        }

        if buf.capacity() - buf.len() < 4096 {
            buf.reserve(8 * 1024);
        }
        let n = match stream.read_buf(buf).await {
            Ok(n) => n,
            Err(err) => {
                if !received_any
                    && buf.is_empty()
                    && matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                    )
                {
                    return Err(ReadRespError::EarlyClosed(err));
                }
                return Err(ReadRespError::Io(err));
            }
        };
        if n == 0 {
            let err = io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before message completed",
            );
            if !received_any && buf.is_empty() {
                return Err(ReadRespError::EarlyClosed(err));
            }
            return Err(ReadRespError::Io(err));
        }
        received_any = true;
    }
}

enum RespParse {
    Partial,
    Invalid(&'static str),
    Complete(ParsedResponse),
}

fn parse_upstream_response(
    buf: &[u8],
    header_spans: &mut Vec<HeaderSpan>,
    is_head: bool,
) -> RespParse {
    let mut stack_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut heap_headers: Vec<httparse::Header<'_>>;
    let (header_len, version, status, reason_opt, headers): (
        usize,
        Option<u8>,
        Option<u16>,
        Option<&str>,
        &[httparse::Header<'_>],
    ) = {
        let mut resp = httparse::Response::new(&mut stack_headers);
        match resp.parse(buf) {
            Ok(httparse::Status::Partial) => return RespParse::Partial,
            Ok(httparse::Status::Complete(len)) => {
                (len, resp.version, resp.code, resp.reason, resp.headers)
            }
            Err(httparse::Error::TooManyHeaders) => {
                heap_headers = vec![httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
                let mut resp = httparse::Response::new(&mut heap_headers);
                match resp.parse(buf) {
                    Ok(httparse::Status::Partial) => return RespParse::Partial,
                    Ok(httparse::Status::Complete(len)) => {
                        (len, resp.version, resp.code, resp.reason, resp.headers)
                    }
                    Err(_) => return RespParse::Invalid("invalid upstream HTTP response"),
                }
            }
            Err(_) => return RespParse::Invalid("invalid upstream HTTP response"),
        }
    };
    if has_bare_lf(&buf[..header_len]) {
        return RespParse::Invalid("bare LF in upstream HTTP response");
    }
    let (Some(version), Some(status)) = (version, status) else {
        return RespParse::Invalid("incomplete upstream HTTP status line");
    };
    if status < 100 {
        return RespParse::Invalid("invalid upstream HTTP status code");
    }
    if let Some(reason_str) = reason_opt
        && has_invalid_header_ctl(reason_str.as_bytes())
    {
        return RespParse::Invalid("invalid upstream reason phrase");
    }
    let base = buf.as_ptr() as usize;
    let span_of = |slice: &[u8]| -> Span {
        if slice.is_empty() {
            return (0, 0);
        }
        let start = (slice.as_ptr() as usize - base) as u32;
        (start, start + slice.len() as u32)
    };
    let reason = reason_opt.map(|r| span_of(r.as_bytes())).unwrap_or((0, 0));

    header_spans.clear();
    let mut content_length: Option<usize> = None;
    let mut duplicate_content_length = false;
    let mut chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut custom_hop = [(0u32, 0u32); MAX_CUSTOM_HOP];
    let mut custom_hop_len = 0usize;
    let mut extra_custom_hop: Vec<Span> = Vec::new();

    for header in headers.iter() {
        let name = header.name.as_bytes();
        let value = header.value;
        if has_invalid_header_ctl(value) {
            return RespParse::Invalid("invalid upstream header value");
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            let Some(cl) = parse_strict_content_length(value) else {
                return RespParse::Invalid("invalid upstream Content-Length");
            };
            if let Some(prev) = content_length {
                if prev != cl {
                    return RespParse::Invalid("conflicting upstream Content-Length");
                }
                duplicate_content_length = true;
            } else {
                content_length = Some(cl);
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if chunked {
                return RespParse::Invalid("duplicate upstream Transfer-Encoding");
            }
            let trimmed = trim_ows(value);
            if !trimmed.eq_ignore_ascii_case(b"chunked") {
                return RespParse::Invalid("unsupported upstream Transfer-Encoding");
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case(b"connection") {
            for part in value.split(|&b| b == b',') {
                let token = trim_ows(part);
                if token.is_empty() {
                    continue;
                }
                if token.eq_ignore_ascii_case(b"close") {
                    conn_close = true;
                } else if token.eq_ignore_ascii_case(b"keep-alive") {
                    conn_keep_alive = true;
                } else if token.eq_ignore_ascii_case(b"content-length")
                    || is_standard_hop_by_hop(token)
                {
                    continue;
                } else if custom_hop_len < MAX_CUSTOM_HOP {
                    custom_hop[custom_hop_len] = span_of(token);
                    custom_hop_len += 1;
                } else {
                    extra_custom_hop.push(span_of(token));
                }
            }
        }
        header_spans.push((span_of(name), span_of(value)));
    }

    if chunked && content_length.is_some() {
        return RespParse::Invalid(
            "upstream response has both Transfer-Encoding and Content-Length",
        );
    }
    if chunked && (version == 0 || matches!(status, 100..=199 | 204)) {
        return RespParse::Invalid("upstream response has disallowed Transfer-Encoding");
    }
    if matches!(status, 100..=199) && content_length.is_some() {
        return RespParse::Invalid("upstream 1xx response has disallowed Content-Length");
    }

    let bodyless = is_head || matches!(status, 100..=199 | 204 | 304);
    let body_mode = if bodyless {
        RespBodyMode::None
    } else if chunked {
        RespBodyMode::Chunked
    } else if let Some(cl) = content_length {
        if cl == 0 {
            RespBodyMode::None
        } else {
            RespBodyMode::ContentLength(cl)
        }
    } else {
        RespBodyMode::CloseDelimited
    };

    let upstream_close = conn_close
        || (version == 0 && !conn_keep_alive)
        || matches!(body_mode, RespBodyMode::CloseDelimited)
        || (status == 204 && content_length.is_some_and(|cl| cl > 0));

    RespParse::Complete(ParsedResponse {
        header_len,
        status,
        reason,
        body_mode,
        upstream_close,
        duplicate_content_length,
        custom_hop,
        custom_hop_len,
        extra_custom_hop,
    })
}

#[allow(clippy::too_many_arguments)]
fn format_downstream_response_headers(
    out: &mut BytesMut,
    buf: &[u8],
    resp: &ParsedResponse,
    header_spans: &[HeaderSpan],
    site_headers: &[(String, String)],
    header_down: &[HeaderOperation],
    close_downstream: bool,
    nginx_http1: bool,
    server_header: Option<&str>,
) {
    out.clear();
    out.extend_from_slice(b"HTTP/1.1 ");
    let mut code_buf = [0u8; 3];
    code_buf[0] = b'0' + (resp.status / 100) as u8;
    code_buf[1] = b'0' + ((resp.status / 10) % 10) as u8;
    code_buf[2] = b'0' + (resp.status % 10) as u8;
    out.extend_from_slice(&code_buf);
    out.extend_from_slice(b" ");
    if resp.reason.1 > resp.reason.0 {
        out.extend_from_slice(slice(buf, resp.reason));
    } else if let Ok(status) = StatusCode::from_u16(resp.status)
        && let Some(reason) = status.canonical_reason()
    {
        out.extend_from_slice(reason.as_bytes());
    }
    out.extend_from_slice(b"\r\n");

    let has_site = !site_headers.is_empty();
    let has_down = !header_down.is_empty();
    let check_cl = resp.status == 204 || resp.duplicate_content_length;
    let mut emitted_cl = false;
    let site_sets_server = site_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("server"));
    let down_replaces_or_deletes_server = header_down.iter().any(|op| {
        op.name().as_str().eq_ignore_ascii_case("server") && (!op.append() || op.value().is_none())
    });
    let explicit_server_override = down_replaces_or_deletes_server || site_sets_server;
    let replace_upstream_server = server_header.is_some() || explicit_server_override;

    if nginx_http1 {
        type HeaderEntry<'a> = (std::borrow::Cow<'a, [u8]>, std::borrow::Cow<'a, [u8]>);
        let mut collected: Vec<HeaderEntry<'_>> = Vec::with_capacity(header_spans.len() + 4);
        let mut has_server = false;
        let mut has_date = false;
        for &(name_span, val_span) in header_spans {
            let name = slice(buf, name_span);
            if is_standard_hop_by_hop(name) {
                continue;
            }
            if check_cl && name.eq_ignore_ascii_case(b"content-length") {
                if resp.status == 204 || emitted_cl {
                    continue;
                }
                emitted_cl = true;
            }
            if resp.custom_hop_len > 0
                && (resp.custom_hop[..resp.custom_hop_len]
                    .iter()
                    .any(|&span| slice(buf, span).eq_ignore_ascii_case(name))
                    || resp
                        .extra_custom_hop
                        .iter()
                        .any(|&span| slice(buf, span).eq_ignore_ascii_case(name)))
            {
                continue;
            }
            if has_site
                && site_headers
                    .iter()
                    .any(|(k, _)| k.as_bytes().eq_ignore_ascii_case(name))
            {
                continue;
            }
            if has_down && header_op_suppresses(header_down, name) {
                continue;
            }
            if name.eq_ignore_ascii_case(b"server") {
                if replace_upstream_server {
                    continue;
                }
                has_server = true;
            } else if name.eq_ignore_ascii_case(b"date") {
                has_date = true;
            }
            collected.push((
                crate::nginx_parity::canonical_http1_header_name(name),
                std::borrow::Cow::Borrowed(slice(buf, val_span)),
            ));
        }
        if has_site {
            for (name, value) in site_headers {
                let raw = name.as_bytes();
                if has_down && header_op_suppresses(header_down, raw) {
                    continue;
                }
                if raw.eq_ignore_ascii_case(b"server") {
                    has_server = true;
                } else if raw.eq_ignore_ascii_case(b"date") {
                    has_date = true;
                }
                let out_name = if crate::nginx_parity::nginx_header_rank(raw) < 100 {
                    crate::nginx_parity::canonical_http1_header_name(raw)
                } else {
                    std::borrow::Cow::Borrowed(raw)
                };
                collected.push((out_name, std::borrow::Cow::Borrowed(value.as_bytes())));
            }
        }
        if !has_server
            && !explicit_server_override
            && let Some(srv) = server_header
            && !srv.is_empty()
        {
            collected.push((
                std::borrow::Cow::Borrowed(b"Server"),
                std::borrow::Cow::Borrowed(srv.as_bytes()),
            ));
            has_server = true;
        }
        if has_down {
            for (idx, op) in header_down.iter().enumerate() {
                if let Some(HeaderOpValue::Static(value)) = op.value() {
                    let raw = op.raw_name().as_bytes();
                    if header_op_suppresses(&header_down[idx + 1..], raw) {
                        continue;
                    }
                    if raw.eq_ignore_ascii_case(b"server") {
                        has_server = true;
                    } else if raw.eq_ignore_ascii_case(b"date") {
                        has_date = true;
                    }
                    let out_name = if crate::nginx_parity::nginx_header_rank(raw) < 100 {
                        crate::nginx_parity::canonical_http1_header_name(raw)
                    } else {
                        std::borrow::Cow::Borrowed(raw)
                    };
                    collected.push((out_name, std::borrow::Cow::Borrowed(value.as_bytes())));
                }
            }
        }
        let _ = has_server;
        if !has_date {
            let date = httpdate::fmt_http_date(std::time::SystemTime::now());
            collected.push((
                std::borrow::Cow::Borrowed(b"Date"),
                std::borrow::Cow::Owned(date.into_bytes()),
            ));
        }
        if matches!(resp.body_mode, RespBodyMode::Chunked) {
            collected.push((
                std::borrow::Cow::Borrowed(b"Transfer-Encoding"),
                std::borrow::Cow::Borrowed(b"chunked"),
            ));
        }
        collected.push((
            std::borrow::Cow::Borrowed(b"Connection"),
            std::borrow::Cow::Borrowed(if close_downstream {
                b"close".as_slice()
            } else {
                b"keep-alive".as_slice()
            }),
        ));
        collected.sort_by_key(|(name, _)| crate::nginx_parity::nginx_header_rank(name));
        for (name, val) in &collected {
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(val);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        return;
    }

    let mut has_server = false;
    for &(name_span, val_span) in header_spans {
        let name = slice(buf, name_span);
        if is_standard_hop_by_hop(name) {
            continue;
        }
        if check_cl && name.eq_ignore_ascii_case(b"content-length") {
            if resp.status == 204 || emitted_cl {
                continue;
            }
            emitted_cl = true;
        }
        if resp.custom_hop_len > 0
            && (resp.custom_hop[..resp.custom_hop_len]
                .iter()
                .any(|&span| slice(buf, span).eq_ignore_ascii_case(name))
                || resp
                    .extra_custom_hop
                    .iter()
                    .any(|&span| slice(buf, span).eq_ignore_ascii_case(name)))
        {
            continue;
        }
        if has_site
            && site_headers
                .iter()
                .any(|(k, _)| k.as_bytes().eq_ignore_ascii_case(name))
        {
            continue;
        }
        if has_down && header_op_suppresses(header_down, name) {
            continue;
        }
        if name.eq_ignore_ascii_case(b"server") {
            if replace_upstream_server {
                continue;
            }
            has_server = true;
        }
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(slice(buf, val_span));
        out.extend_from_slice(b"\r\n");
    }

    if has_site {
        for (name, value) in site_headers {
            if has_down && header_op_suppresses(header_down, name.as_bytes()) {
                continue;
            }
            if name.eq_ignore_ascii_case("server") {
                has_server = true;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    if !has_server
        && !explicit_server_override
        && let Some(srv) = server_header
        && !srv.is_empty()
    {
        out.extend_from_slice(b"server: ");
        out.extend_from_slice(srv.as_bytes());
        out.extend_from_slice(b"\r\n");
        has_server = true;
    }
    if has_down {
        for (idx, op) in header_down.iter().enumerate() {
            if let Some(HeaderOpValue::Static(value)) = op.value() {
                if header_op_suppresses(&header_down[idx + 1..], op.raw_name().as_bytes()) {
                    continue;
                }
                if op.name().as_str().eq_ignore_ascii_case("server") {
                    has_server = true;
                }
                out.extend_from_slice(op.raw_name().as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    let _ = has_server;
    if matches!(resp.body_mode, RespBodyMode::Chunked) {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    }
    if close_downstream {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[allow(clippy::too_many_arguments)]
async fn relay_response<S: AsyncWrite + Unpin>(
    downstream: &mut S,
    mut upstream: UpstreamStream,
    upstream_id: usize,
    pool: &Arc<RawTcpPool>,
    held: &mut Option<HeldUpstream>,
    site_headers: &[(String, String)],
    header_down: &[HeaderOperation],
    up_read: &mut BytesMut,
    down_write: &mut BytesMut,
    header_spans: &[HeaderSpan],
    resp: ParsedResponse,
    stream_idle_timeout: Option<Duration>,
    mut close_downstream: bool,
    nginx_http1: bool,
    server_header: Option<&str>,
    mut telemetry_guard: Option<&mut crate::blocking_telemetry::StreamDropGuard>,
) -> Result<(ExchangeOutcome, u64), BoxError> {
    if matches!(resp.body_mode, RespBodyMode::CloseDelimited) {
        close_downstream = true;
    }
    let custom_hop_names: Vec<Vec<u8>> = if matches!(resp.body_mode, RespBodyMode::Chunked)
        && (resp.custom_hop_len > 0 || !resp.extra_custom_hop.is_empty())
    {
        resp.custom_hop[..resp.custom_hop_len]
            .iter()
            .chain(resp.extra_custom_hop.iter())
            .map(|&sp| slice(up_read, sp).to_vec())
            .collect()
    } else {
        Vec::new()
    };
    format_downstream_response_headers(
        down_write,
        up_read,
        &resp,
        header_spans,
        site_headers,
        header_down,
        close_downstream,
        nginx_http1,
        server_header,
    );
    up_read.advance(resp.header_len);
    let mut dl_bytes = down_write.len() as u64;
    if let Some(g) = telemetry_guard.as_deref_mut() {
        if !matches!(resp.body_mode, RespBodyMode::None) || dl_bytes > 0 {
            g.set_has_download();
        }
        g.add_download_bytes(dl_bytes);
    }

    match resp.body_mode {
        RespBodyMode::None => {
            write_all_flush(downstream, down_write).await?;
            if !resp.upstream_close && up_read.is_empty() {
                *held = Some(HeldUpstream::new(upstream_id, pool.clone(), upstream));
            }
        }
        RespBodyMode::ContentLength(total) => {
            let mut remaining = total;
            let avail = up_read.len().min(remaining);
            dl_bytes = dl_bytes.saturating_add(avail as u64);
            if avail > 0
                && let Some(g) = telemetry_guard.as_deref_mut()
            {
                g.add_download_bytes(avail as u64);
            }
            if avail > 0 && down_write.len() + avail <= COALESCE_LIMIT {
                down_write.extend_from_slice(&up_read[..avail]);
                up_read.advance(avail);
                remaining -= avail;
                write_all_flush(downstream, down_write).await?;
            } else {
                write_all_timed(downstream, down_write).await?;
                if avail > 0 {
                    write_all_timed(downstream, &up_read[..avail]).await?;
                    up_read.advance(avail);
                    remaining -= avail;
                }
                flush_timed(downstream).await?;
            }
            while remaining > 0 {
                let want_cap = remaining.min(SHRINK_BUF_THRESHOLD);
                if up_read.capacity() < want_cap {
                    up_read.reserve(want_cap - up_read.len());
                }
                let n = read_upstream_body_buf(&mut upstream, up_read, stream_idle_timeout).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upstream truncated response body",
                    )
                    .into());
                }
                let take = up_read.len().min(remaining);
                dl_bytes = dl_bytes.saturating_add(take as u64);
                if take > 0
                    && let Some(g) = telemetry_guard.as_deref_mut()
                {
                    g.add_download_bytes(take as u64);
                }
                write_all_flush(downstream, &up_read[..take]).await?;
                up_read.advance(take);
                remaining -= take;
            }
            if !resp.upstream_close && up_read.is_empty() {
                *held = Some(HeldUpstream::new(upstream_id, pool.clone(), upstream));
            }
        }
        RespBodyMode::Chunked => {
            if up_read.is_empty() {
                write_all_flush(downstream, down_write).await?;
            } else {
                write_all_timed(downstream, down_write).await?;
            }
            let chunked_bytes = relay_chunked_body(
                &mut upstream,
                downstream,
                up_read,
                stream_idle_timeout,
                &custom_hop_names,
                header_down,
            )
            .await?;
            dl_bytes = dl_bytes.saturating_add(chunked_bytes);
            if chunked_bytes > 0
                && let Some(g) = telemetry_guard.as_deref_mut()
            {
                g.add_download_bytes(chunked_bytes);
            }
            if !resp.upstream_close && up_read.is_empty() {
                *held = Some(HeldUpstream::new(upstream_id, pool.clone(), upstream));
            }
        }
        RespBodyMode::CloseDelimited => {
            dl_bytes = dl_bytes.saturating_add(up_read.len() as u64);
            if !up_read.is_empty()
                && let Some(g) = telemetry_guard.as_deref_mut()
            {
                g.add_download_bytes(up_read.len() as u64);
            }
            if !up_read.is_empty() && down_write.len() + up_read.len() <= COALESCE_LIMIT {
                down_write.extend_from_slice(up_read);
                up_read.clear();
                write_all_flush(downstream, down_write).await?;
            } else {
                write_all_timed(downstream, down_write).await?;
                if !up_read.is_empty() {
                    write_all_timed(downstream, up_read).await?;
                    up_read.clear();
                }
                flush_timed(downstream).await?;
            }
            loop {
                if up_read.capacity() < SHRINK_BUF_THRESHOLD {
                    up_read.reserve(SHRINK_BUF_THRESHOLD - up_read.len());
                }
                let n = read_upstream_body_buf(&mut upstream, up_read, stream_idle_timeout).await?;
                if n == 0 {
                    break;
                }
                dl_bytes = dl_bytes.saturating_add(up_read.len() as u64);
                if !up_read.is_empty()
                    && let Some(g) = telemetry_guard.as_deref_mut()
                {
                    g.add_download_bytes(up_read.len() as u64);
                }
                write_all_flush(downstream, up_read).await?;
                up_read.clear();
            }
        }
    }

    Ok((
        if close_downstream {
            ExchangeOutcome::CloseDownstream
        } else {
            ExchangeOutcome::KeepAlive
        },
        dl_bytes,
    ))
}

async fn read_upstream_body_buf(
    upstream: &mut UpstreamStream,
    buf: &mut BytesMut,
    idle_timeout: Option<Duration>,
) -> Result<usize, BoxError> {
    let n = match idle_timeout {
        Some(dur) => timeout(dur, upstream.read_buf(buf)).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "upstream response body timed out")
        })??,
        None => upstream.read_buf(buf).await?,
    };
    Ok(n)
}

#[inline]
fn trim_trailing_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Validates RFC 9112 §7.1.1 chunk extensions after the first `;` (`BWS name [ "=" ( token / quoted-string ) ]`).
fn validate_chunk_extensions(ext: &[u8]) -> bool {
    let mut i = 0;
    loop {
        while i < ext.len() && (ext[i] == b' ' || ext[i] == b'\t') {
            i += 1;
        }
        let name_start = i;
        while i < ext.len() && is_http_token_byte(ext[i]) {
            i += 1;
        }
        if i == name_start {
            return false;
        }
        while i < ext.len() && (ext[i] == b' ' || ext[i] == b'\t') {
            i += 1;
        }
        if i < ext.len() && ext[i] == b'=' {
            i += 1;
            while i < ext.len() && (ext[i] == b' ' || ext[i] == b'\t') {
                i += 1;
            }
            if i >= ext.len() {
                return false;
            }
            if ext[i] == b'"' {
                i += 1;
                let mut closed = false;
                while i < ext.len() {
                    let b = ext[i];
                    if b == b'\\' {
                        i += 1;
                        if i >= ext.len() || (ext[i] < 0x20 && ext[i] != b'\t') || ext[i] == 0x7f {
                            return false;
                        }
                        i += 1;
                    } else if b == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else if (b < 0x20 && b != b'\t') || b == 0x7f {
                        return false;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return false;
                }
            } else {
                let val_start = i;
                while i < ext.len() && is_http_token_byte(ext[i]) {
                    i += 1;
                }
                if i == val_start {
                    return false;
                }
            }
            while i < ext.len() && (ext[i] == b' ' || ext[i] == b'\t') {
                i += 1;
            }
        }
        if i == ext.len() {
            return true;
        }
        if ext[i] != b';' {
            return false;
        }
        i += 1;
    }
}

#[inline]
fn format_canonical_chunk_size(size: usize, buf: &mut [u8; 20]) -> &[u8] {
    use std::io::Write as _;
    let mut cursor = io::Cursor::new(&mut buf[..]);
    let _ = write!(cursor, "{size:x}\r\n");
    let len = cursor.position() as usize;
    &buf[..len]
}

async fn relay_chunked_body<S: AsyncWrite + Unpin>(
    upstream: &mut UpstreamStream,
    downstream: &mut S,
    buf: &mut BytesMut,
    idle_timeout: Option<Duration>,
    custom_hop_names: &[Vec<u8>],
    header_down: &[HeaderOperation],
) -> Result<u64, BoxError> {
    let mut total_written = 0u64;
    loop {
        // Read chunk-size line ending in \r\n.
        let line_end = loop {
            if let Some(pos) = find_crlf(buf) {
                break pos;
            }
            if buf.len() >= 8 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk header line too long",
                )
                .into());
            }
            read_chunk_bytes(upstream, buf, idle_timeout).await?;
        };
        let size_line = &buf[..line_end];
        if has_invalid_header_ctl(size_line) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header").into());
        }
        if size_line.first().is_none_or(|b| !b.is_ascii_hexdigit()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size").into());
        }
        let (hex_bytes, ext_opt) = match size_line.iter().position(|&b| b == b';') {
            Some(semi) => (
                trim_trailing_ows(&size_line[..semi]),
                Some(&size_line[semi + 1..]),
            ),
            None => (size_line, None),
        };
        if hex_bytes.is_empty()
            || hex_bytes.len() > 32
            || !hex_bytes.iter().all(u8::is_ascii_hexdigit)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size").into());
        }
        if let Some(ext) = ext_opt
            && !validate_chunk_extensions(ext)
        {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "invalid chunk extension").into(),
            );
        }
        let hex_str = std::str::from_utf8(hex_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let chunk_size = usize::from_str_radix(hex_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let mut remaining = chunk_size
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;

        // Emit canonical chunk-size line (`<hex>\r\n`), stripping chunk extensions.
        let mut hdr_buf = [0u8; 20];
        let canonical = format_canonical_chunk_size(chunk_size, &mut hdr_buf);
        total_written = total_written.saturating_add(canonical.len() as u64);
        write_all_timed(downstream, canonical).await?;
        buf.advance(line_end + 2);

        if chunk_size == 0 {
            // Forward optional validated trailers (capped at 64 KiB cumulative) until empty line.
            let mut trailer_bytes = 0usize;
            loop {
                let trailer_end = loop {
                    if let Some(pos) = find_crlf(buf) {
                        break pos;
                    }
                    if trailer_bytes.saturating_add(buf.len()) >= 64 * 1024 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk trailers too large",
                        )
                        .into());
                    }
                    read_chunk_bytes(upstream, buf, idle_timeout).await?;
                };
                let line_len = trailer_end + 2;
                trailer_bytes = trailer_bytes.saturating_add(line_len);
                if trailer_bytes > 64 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailers too large",
                    )
                    .into());
                }
                if trailer_end == 0 {
                    total_written = total_written.saturating_add(2);
                    write_all_timed(downstream, b"\r\n").await?;
                    buf.advance(2);
                    flush_timed(downstream).await?;
                    return Ok(total_written);
                }
                let line = &buf[..trailer_end];
                let Some(colon) = line.iter().position(|&b| b == b':') else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid chunk trailer",
                    )
                    .into());
                };
                let name = &line[..colon];
                let value = &line[colon + 1..];
                if name.is_empty()
                    || !name.iter().all(|&b| is_http_token_byte(b))
                    || has_invalid_header_ctl(value)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid chunk trailer",
                    )
                    .into());
                }
                let forbidden = is_standard_hop_by_hop(name)
                    || custom_hop_names
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(name))
                    || header_down.iter().any(|op| {
                        op.value().is_none()
                            && op.name().as_str().as_bytes().eq_ignore_ascii_case(name)
                    })
                    || name.eq_ignore_ascii_case(b"content-length")
                    || name.eq_ignore_ascii_case(b"host")
                    || name.eq_ignore_ascii_case(b"authorization")
                    || name.eq_ignore_ascii_case(b"www-authenticate")
                    || name.eq_ignore_ascii_case(b"set-cookie")
                    || name.eq_ignore_ascii_case(b"location")
                    || name.eq_ignore_ascii_case(b"cache-control")
                    || name.eq_ignore_ascii_case(b"max-forwards")
                    || name.eq_ignore_ascii_case(b"expect")
                    || name.eq_ignore_ascii_case(b"range")
                    || name.eq_ignore_ascii_case(b"content-encoding")
                    || name.eq_ignore_ascii_case(b"content-type")
                    || name.eq_ignore_ascii_case(b"content-range");
                if !forbidden {
                    total_written = total_written.saturating_add(line_len as u64);
                    write_all_timed(downstream, &buf[..line_len]).await?;
                }
                buf.advance(line_len);
            }
        }

        // Stream chunk payload + trailing \r\n.
        while remaining > 0 {
            if buf.is_empty() {
                let want_cap = remaining.min(SHRINK_BUF_THRESHOLD);
                if buf.capacity() < want_cap {
                    buf.reserve(want_cap);
                }
                read_chunk_bytes(upstream, buf, idle_timeout).await?;
            }
            let take = buf.len().min(remaining);
            let crlf_ok = if remaining == 1 {
                buf[0] == b'\n'
            } else if remaining == 2 {
                if take == 2 {
                    &buf[..2] == b"\r\n"
                } else {
                    buf[0] == b'\r'
                }
            } else if take == remaining {
                &buf[take - 2..take] == b"\r\n"
            } else if take == remaining - 1 {
                buf[take - 1] == b'\r'
            } else {
                true
            };
            if !crlf_ok {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after chunk data",
                )
                .into());
            }
            total_written = total_written.saturating_add(take as u64);
            write_all_flush(downstream, &buf[..take]).await?;
            buf.advance(take);
            remaining -= take;
        }
    }
}

async fn read_chunk_bytes(
    upstream: &mut UpstreamStream,
    buf: &mut BytesMut,
    idle_timeout: Option<Duration>,
) -> Result<(), BoxError> {
    let n = match idle_timeout {
        Some(dur) => timeout(dur, upstream.read_buf(buf)).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "upstream chunked body timed out")
        })??,
        None => upstream.read_buf(buf).await?,
    };
    if n == 0 {
        return Err(
            io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed mid-chunk").into(),
        );
    }
    Ok(())
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn write_error_response<S: AsyncWrite + Unpin>(
    downstream: &mut S,
    status: StatusCode,
    body: &str,
    is_head: bool,
    close: bool,
    nginx_http1: bool,
    server_header: Option<&str>,
) -> io::Result<u64> {
    crate::metrics::global().record_http_status(status.as_u16());
    if nginx_http1 {
        let label = server_header.unwrap_or("nginx");
        let msg =
            crate::nginx_parity::format_nginx_error_http1(status.as_u16(), label, is_head, close);
        let len = msg.len() as u64;
        write_all_flush(downstream, &msg).await?;
        return Ok(len);
    }
    let reason = status.canonical_reason().unwrap_or("");
    let conn = if close { "connection: close\r\n" } else { "" };
    let payload = if is_head { "" } else { body };
    let msg = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\n{}\r\n{}",
        status.as_u16(),
        reason,
        body.len(),
        conn,
        payload
    );
    let len = msg.len() as u64;
    write_all_flush(downstream, msg.as_bytes()).await?;
    Ok(len)
}

async fn write_all_timed<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) -> io::Result<()> {
    timeout(WRITE_TIMEOUT, stream.write_all(data))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "downstream write timed out"))?
}

async fn flush_timed<S: AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    timeout(WRITE_TIMEOUT, stream.flush())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "downstream flush timed out"))?
}

async fn write_all_flush<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) -> io::Result<()> {
    // Fast path: write + flush non-blockingly with 0 timers / 0 clock_gettime when
    // the downstream socket/TLS writer has buffer space available.
    let mut written = 0usize;
    let fast = poll_fn(|cx| {
        while written < data.len() {
            match Pin::new(&mut *stream).poll_write(cx, &data[written..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ))));
                }
                Poll::Ready(Ok(n)) => written += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(err))),
                Poll::Pending => return Poll::Ready(None),
            }
        }
        match Pin::new(&mut *stream).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(()))),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Ready(None),
        }
    })
    .await;
    if let Some(res) = fast {
        return res;
    }
    timeout(WRITE_TIMEOUT, async {
        if written < data.len() {
            stream.write_all(&data[written..]).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "downstream write timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_host_validator_handles_valid_ipv6_ports_and_rejects_smuggling() {
        assert_eq!(parse_fast_host_span(b"example.com"), Some((0, 11, false)));
        assert_eq!(
            parse_fast_host_span(b"EXAMPLE.com.:8080"),
            Some((0, 11, true))
        );
        assert_eq!(
            parse_fast_host_span(b"[2001:DB8::1]:8443"),
            Some((0, 13, true))
        );
        assert_eq!(parse_fast_host_span(b"[::1]"), Some((0, 5, false)));
        assert_eq!(parse_fast_host_span(b""), None);
        assert_eq!(parse_fast_host_span(b"evil@example.com"), None);
        assert_eq!(parse_fast_host_span(b"3627733489/.example.com"), None);
        assert_eq!(parse_fast_host_span(b"evil\\.example.com"), None);
        assert_eq!(parse_fast_host_span(b"[2001:db8::1"), None);
        assert_eq!(parse_fast_host_span(b"[:::::]"), None);
        assert_eq!(parse_fast_host_span(b"[a]"), None);
        assert_eq!(parse_fast_host_span(b"[....]"), None);
        assert_eq!(parse_fast_host_span(b"[999.999]"), None);
        assert_eq!(parse_fast_host_span(b"example.com:99999"), None);
        assert_eq!(parse_fast_host_span(b"example.com:0"), None);
        assert_eq!(parse_fast_host_span(b"example.com:00080"), None);
        assert_eq!(parse_fast_host_span(b"example.com:"), None);
        assert_eq!(parse_fast_host_span(b".example.com"), None);
        assert_eq!(parse_fast_host_span(b"a..b"), None);
        assert_eq!(parse_fast_host_span(b"example.com.."), None);
    }

    #[test]
    fn strict_request_parser_delegates_smuggling_upgrades_and_multiple_hosts() {
        let mut spans = Vec::new();
        // Duplicate Host -> delegate
        let dup = b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n";
        assert!(matches!(
            try_parse_request(dup, &mut spans, false),
            ParseAttempt::Delegate
        ));

        // TE + CL -> delegate
        let te_cl = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            try_parse_request(te_cl, &mut spans, false),
            ParseAttempt::Delegate
        ));

        // Upgrade -> delegate
        let ws = b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert!(matches!(
            try_parse_request(ws, &mut spans, false),
            ParseAttempt::Delegate
        ));

        // Absolute-form URI -> delegate
        let abs = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert!(matches!(
            try_parse_request(abs, &mut spans, false),
            ParseAttempt::Delegate
        ));

        // Fragment / illegal origin-form URI chars -> delegate (prevents matcher bypass)
        for bad in [
            b"GET /admin#bypass HTTP/1.1\r\nHost: a.test\r\n\r\n".as_slice(),
            b"GET /admin\\secret HTTP/1.1\r\nHost: a.test\r\n\r\n".as_slice(),
            b"GET /a<script> HTTP/1.1\r\nHost: a.test\r\n\r\n".as_slice(),
            b"GET /a\"b HTTP/1.1\r\nHost: a.test\r\n\r\n".as_slice(),
            b"GET /a{b} HTTP/1.1\r\nHost: a.test\r\n\r\n".as_slice(),
        ] {
            assert!(
                matches!(
                    try_parse_request(bad, &mut spans, false),
                    ParseAttempt::Delegate
                ),
                "expected Delegate for {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Clean GET -> Complete
        let ok = b"GET /sample HTTP/1.1\r\nHost: localhost:8080\r\n\r\n";
        match try_parse_request(ok, &mut spans, false) {
            ParseAttempt::Complete(p) => {
                assert_eq!(p.host_normalized(ok).as_deref(), Some("localhost"));
                assert_eq!(p.content_length, 0);
                assert!(!p.client_close);
            }
            _ => panic!("expected Complete"),
        }

        // HTTP/1.0 in nginx profile -> Complete with client_close = true
        let h10 = b"GET /legacy HTTP/1.0\r\nHost: localhost:8080\r\nConnection: keep-alive\r\n\r\n";
        match try_parse_request(h10, &mut spans, true) {
            ParseAttempt::Complete(p) => {
                assert_eq!(p.host_normalized(h10).as_deref(), Some("localhost"));
                assert!(p.client_close);
            }
            _ => panic!("expected Complete for HTTP/1.0 in nginx profile"),
        }
    }

    #[test]
    fn upstream_response_parser_validates_framing_and_handles_many_headers() {
        let mut spans = Vec::new();

        // Duplicate Transfer-Encoding: chunked -> Invalid
        let dup_te =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            parse_upstream_response(dup_te, &mut spans, false),
            RespParse::Invalid(_)
        ));

        // Control char in header value / reason -> Invalid
        let bad_val = b"HTTP/1.1 200 OK\r\nX-Bad: a\x00b\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            parse_upstream_response(bad_val, &mut spans, false),
            RespParse::Invalid(_)
        ));

        // Duplicate identical Content-Length -> deduplicated; 204 Content-Length -> stripped
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n";
        let RespParse::Complete(parsed) = parse_upstream_response(dup_cl, &mut spans, false) else {
            panic!("expected Complete");
        };
        let mut out = BytesMut::new();
        format_downstream_response_headers(
            &mut out,
            dup_cl,
            &parsed,
            &spans,
            &[],
            &[],
            false,
            false,
            None,
        );
        let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert_eq!(text.matches("content-length:").count(), 1, "{text}");

        let no_content = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
        let RespParse::Complete(parsed_204) =
            parse_upstream_response(no_content, &mut spans, false)
        else {
            panic!("expected Complete");
        };
        format_downstream_response_headers(
            &mut out,
            no_content,
            &parsed_204,
            &spans,
            &[],
            &[],
            false,
            false,
            None,
        );
        let text_204 = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(!text_204.contains("content-length:"), "{text_204}");

        // > 64 headers + > 8 custom Connection hop tokens all handled & stripped
        let mut big = String::from("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n");
        let hop_names: Vec<String> = (0..12).map(|i| format!("x-hop-{i}")).collect();
        big.push_str(&format!("Connection: {}\r\n", hop_names.join(", ")));
        for name in &hop_names {
            big.push_str(&format!("{name}: secret\r\n"));
        }
        for i in 0..70 {
            big.push_str(&format!("X-Extra-{i}: v{i}\r\n"));
        }
        big.push_str("\r\n");
        let RespParse::Complete(parsed_big) =
            parse_upstream_response(big.as_bytes(), &mut spans, false)
        else {
            panic!("expected Complete for >64 headers");
        };
        format_downstream_response_headers(
            &mut out,
            big.as_bytes(),
            &parsed_big,
            &spans,
            &[],
            &[],
            false,
            false,
            None,
        );
        let big_out = String::from_utf8_lossy(&out).to_ascii_lowercase();
        for name in &hop_names {
            assert!(!big_out.contains(name), "leaked hop header {name}");
        }
        assert!(big_out.contains("x-extra-69: v69\r\n"));
    }

    #[tokio::test]
    async fn chunked_relay_rejects_overflow_plus_sign_and_filters_trailers() {
        use tokio::net::TcpListener;

        for bad_chunk in [
            b"fffffffffffffffe\r\n0\r\n\r\n".as_slice(),
            b"ffffffffffffffff\r\n0\r\n\r\n".as_slice(),
            b"+5\r\nhello\r\n0\r\n\r\n".as_slice(),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = s.write_all(bad_chunk).await;
            });
            let mut up = UpstreamStream::Tcp(TcpStream::connect(addr).await.unwrap());
            let (mut down_r, mut down_w) = tokio::io::duplex(1024);
            let mut buf = BytesMut::new();
            let err = relay_chunked_body(
                &mut up,
                &mut down_w,
                &mut buf,
                Some(Duration::from_secs(2)),
                &[],
                &[],
            )
            .await
            .unwrap_err();
            assert!(
                err.to_string().contains("chunk size"),
                "unexpected err: {err}"
            );
            drop(down_w);
            let mut written = Vec::new();
            down_r.read_to_end(&mut written).await.unwrap();
            assert!(
                written.is_empty(),
                "must reject overflow/invalid chunk size BEFORE forwarding bytes"
            );
        }

        // Valid chunked body with trailers: strips forbidden Content-Length trailer, keeps X-Check
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s
                .write_all(b"2\r\nok\r\n0\r\nContent-Length: 99\r\nX-Check: 1\r\n\r\n")
                .await;
        });
        let mut up = UpstreamStream::Tcp(TcpStream::connect(addr).await.unwrap());
        let (mut down_r, mut down_w) = tokio::io::duplex(1024);
        let mut buf = BytesMut::new();
        relay_chunked_body(
            &mut up,
            &mut down_w,
            &mut buf,
            Some(Duration::from_secs(2)),
            &[],
            &[],
        )
        .await
        .unwrap();
        drop(down_w);
        let mut out = Vec::new();
        down_r.read_to_end(&mut out).await.unwrap();
        let out_str = String::from_utf8_lossy(&out);
        assert!(out_str.contains("2\r\nok\r\n0\r\n"));
        assert!(out_str.contains("X-Check: 1\r\n\r\n"));
        assert!(!out_str.contains("Content-Length"));
    }

    #[tokio::test]
    async fn head_error_is_bodyless_and_lowercase_head_is_not_treated_as_head() {
        use tokio::net::TcpListener;

        let _ = rustls::crypto::ring::default_provider().install_default();

        // 1) HEAD hitting dead upstream -> 502 with Content-Length > 0 and 0 body bytes;
        //    keep-alive connection stays synchronized for next request.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://head.test {{
                handle /ok {{
                    respond "alive"
                }}
                handle {{
                    reverse_proxy http://{dead_addr}
                }}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(8192);
        let peer: SocketAddr = "127.0.0.1:43211".parse().unwrap();
        let task = tokio::spawn(serve_connection_with_drain(
            server_io,
            server,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));

        client
            .write_all(b"HEAD /fail HTTP/1.1\r\nHost: head.test\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = client.read(&mut buf).await.unwrap();
        let resp1 = String::from_utf8_lossy(&buf[..n]);
        assert!(resp1.starts_with("HTTP/1.1 502 "), "{resp1}");
        assert!(
            resp1.ends_with("\r\n\r\n"),
            "HEAD 502 must not send a body: {resp1:?}"
        );

        // Next request on SAME keep-alive connection must parse cleanly!
        client
            .write_all(b"GET /ok HTTP/1.1\r\nHost: head.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = Vec::new();
        client.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(resp2_str.starts_with("HTTP/1.1 200 OK\r\n"), "{resp2_str}");
        assert!(resp2_str.ends_with("\r\n\r\nalive"), "{resp2_str}");
        drop(client);
        task.await.unwrap().unwrap();

        // 2) Lowercase `head` method is NOT HEAD -> forwards 405 body instead of desyncing!
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = sock.read(&mut b).await.unwrap();
            sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 7\r\n\r\nunknown")
                .await
                .unwrap();
        });
        let config2 = crate::caddyfile::parse(&format!(
            r#"
            http://case.test {{
                reverse_proxy http://{origin_addr}
            }}
            "#
        ))
        .unwrap();
        let server2 = Arc::new(Server::new(config2).unwrap());
        let (mut client2, server_io2) = tokio::io::duplex(8192);
        let task2 = tokio::spawn(serve_connection_with_drain(
            server_io2,
            server2,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        client2
            .write_all(b"head /x HTTP/1.1\r\nHost: case.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp_lc = Vec::new();
        client2.read_to_end(&mut resp_lc).await.unwrap();
        let resp_lc_str = String::from_utf8_lossy(&resp_lc);
        assert!(resp_lc_str.starts_with("HTTP/1.1 405 "), "{resp_lc_str}");
        assert!(resp_lc_str.ends_with("\r\n\r\nunknown"), "{resp_lc_str}");
        drop(client2);
        task2.await.unwrap().unwrap();
        origin_task.await.unwrap();
    }

    #[tokio::test]
    async fn raw_pool_discards_stale_408_and_1xx_close_does_not_replay() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // 1) RawTcpPool::take_verified discards a socket with an unsolicited 408 sitting in kernel recv buf.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let pool = Arc::new(RawTcpPool::default());
        let conn = UpstreamStream::Tcp(TcpStream::connect(addr).await.unwrap());
        pool.put(conn);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            pool.take_verified().is_none(),
            "take_verified must reject pooled socket with unsolicited 408"
        );
        srv.abort();

        // 2) Upstream sending 100 Continue then closing must NOT trigger replay on a 2nd upstream connection.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let srv2 = tokio::spawn(async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = s.read(&mut b).await.unwrap();
            s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            drop(s);
            // If a second connection is dialed, increment accepts.
            if let Ok((_s2, _)) = timeout(Duration::from_millis(200), listener2.accept())
                .await
                .unwrap_or(Err(io::Error::other("timeout")))
            {
                accepts_bg.fetch_add(1, Ordering::Relaxed);
            }
        });
        let config = crate::caddyfile::parse(&format!(
            r#"
            http://interim.test {{
                reverse_proxy http://{addr2}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(8192);
        let peer: SocketAddr = "127.0.0.1:43212".parse().unwrap();
        let task = tokio::spawn(serve_connection_with_drain(
            server_io,
            server,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));
        client
            .write_all(b"GET /warm HTTP/1.1\r\nHost: interim.test\r\n\r\n")
            .await
            .unwrap();
        let mut r = vec![0u8; 1024];
        let _ = client.read(&mut r).await.unwrap();

        client
            .write_all(
                b"GET /after-100 HTTP/1.1\r\nHost: interim.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut r2 = Vec::new();
        client.read_to_end(&mut r2).await.unwrap();
        let r2_str = String::from_utf8_lossy(&r2);
        assert!(r2_str.starts_with("HTTP/1.1 502 "), "{r2_str}");
        drop(client);
        task.await.unwrap().unwrap();
        srv2.await.unwrap();
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn fast_proxy_handles_keepalive_get_post_chunked_and_hyper_delegation() {
        use tokio::net::TcpListener;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = BytesMut::with_capacity(4096);
            // 1) GET /fast -> fixed Content-Length
            loop {
                sock.read_buf(&mut buf).await.unwrap();
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req1 = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            assert!(req1.starts_with("get /fast?k=1 http/1.1\r\n"));
            assert!(req1.contains("\r\nx-forwarded-proto: http\r\n"));
            assert!(req1.contains("\r\nx-up: added\r\n"));
            assert!(!req1.contains("\r\nx-hop:"));
            buf.clear();
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: x-resp-hop\r\nX-Resp-Hop: secret\r\n\r\nhello",
            )
            .await
            .unwrap();

            // 2) POST /echo -> echo 1024-byte body on same pooled socket
            let hdr_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    && buf.len() >= pos + 4 + 1024
                {
                    break pos + 4;
                }
                sock.read_buf(&mut buf).await.unwrap();
            };
            let body = buf[hdr_end..hdr_end + 1024].to_vec();
            assert_eq!(body, vec![b'a'; 1024]);
            buf.clear();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n")
                .await
                .unwrap();
            sock.write_all(&body).await.unwrap();

            // 3) GET /chunked -> chunked response on same pooled socket
            loop {
                sock.read_buf(&mut buf).await.unwrap();
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            buf.clear();
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://fast.test {{
                handle /respond-hyper {{
                    respond "via-hyper"
                }}
                handle {{
                    reverse_proxy http://{origin_addr} {{
                        header_up X-Up added
                        header_down X-Down added
                    }}
                }}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(16 * 1024);
        let peer: SocketAddr = "127.0.0.1:43210".parse().unwrap();
        let proxy_task = tokio::spawn(serve_connection_with_drain(
            server_io,
            server,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));

        // Request 1: GET /fast?k=1 (fast path)
        client
            .write_all(
                b"GET /fast?k=1 HTTP/1.1\r\nHost: fast.test\r\nConnection: keep-alive, X-Hop\r\nX-Hop: drop\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = vec![0u8; 4096];
        let n = client.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 200 ok\r\n"), "{text}");
        assert!(text.contains("\r\nx-down: added\r\n"), "{text}");
        assert!(!text.contains("x-resp-hop"), "{text}");
        assert!(text.ends_with("\r\n\r\nhello"), "{text}");

        // Request 2: POST /echo with 1024B body (fast path, same keep-alive conn)
        let mut post =
            b"POST /echo HTTP/1.1\r\nHost: fast.test\r\nContent-Length: 1024\r\n\r\n".to_vec();
        post.extend_from_slice(&[b'a'; 1024]);
        client.write_all(&post).await.unwrap();
        let mut collected = Vec::new();
        while collected.len() < 1024 {
            let n = client.read(&mut resp).await.unwrap();
            assert!(n > 0);
            collected.extend_from_slice(&resp[..n]);
            if let Some(pos) = collected.windows(4).position(|w| w == b"\r\n\r\n")
                && collected.len() >= pos + 4 + 1024
            {
                assert_eq!(&collected[pos + 4..pos + 4 + 1024], &[b'a'; 1024]);
                break;
            }
        }

        // Request 3: GET /chunked (fast path chunked response)
        client
            .write_all(b"GET /chunked HTTP/1.1\r\nHost: fast.test\r\n\r\n")
            .await
            .unwrap();
        let mut chunked_resp = Vec::new();
        while !chunked_resp.windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = client.read(&mut resp).await.unwrap();
            assert!(n > 0);
            chunked_resp.extend_from_slice(&resp[..n]);
        }
        let chunked_text = String::from_utf8_lossy(&chunked_resp).to_ascii_lowercase();
        assert!(chunked_text.contains("transfer-encoding: chunked\r\n"));
        assert!(chunked_text.contains("3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"));

        // Request 4: GET /respond-hyper on SAME keep-alive connection -> seamless Hyper delegation!
        client
            .write_all(
                b"GET /respond-hyper HTTP/1.1\r\nHost: fast.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut hyper_resp = Vec::new();
        client.read_to_end(&mut hyper_resp).await.unwrap();
        let hyper_text = String::from_utf8_lossy(&hyper_resp);
        assert!(
            hyper_text.starts_with("HTTP/1.1 200 OK\r\n"),
            "{hyper_text}"
        );
        assert!(hyper_text.ends_with("\r\n\r\nvia-hyper"), "{hyper_text}");

        drop(client);
        proxy_task.await.unwrap().unwrap();
        origin_task.await.unwrap();
    }

    #[tokio::test]
    async fn fast_proxy_flushes_chunked_headers_before_first_chunk() {
        use tokio::net::TcpListener;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let (send_chunk_tx, send_chunk_rx) = tokio::sync::oneshot::channel::<()>();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = sock.read(&mut b).await.unwrap();
            // Send 200 OK chunked headers with NO chunk yet; wait until client confirms headers arrived.
            sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            sock.flush().await.unwrap();
            let _ = send_chunk_rx.await;
            sock.write_all(b"5\r\nhello\r\n0\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
        });

        let config = crate::caddyfile::parse(&format!(
            r#"
            http://stream.test {{
                reverse_proxy http://{origin_addr}
            }}
            "#
        ))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(8192);
        let peer: SocketAddr = "127.0.0.1:43219".parse().unwrap();
        let proxy_task = tokio::spawn(serve_connection_with_drain(
            server_io,
            server,
            peer,
            false,
            crate::runtime::Connections::default(),
        ));

        client
            .write_all(
                b"GET /xhttp/down HTTP/1.1\r\nHost: stream.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = timeout(Duration::from_secs(2), client.read(&mut tmp))
                .await
                .expect("200 OK chunked headers must flush before first chunk")
                .unwrap();
            assert!(n > 0);
            head.extend_from_slice(&tmp[..n]);
        }
        let head_str = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(head_str.starts_with("http/1.1 200 ok\r\n"), "{head_str}");
        assert!(head_str.contains("transfer-encoding: chunked\r\n"));

        // Now release first chunk and verify complete delivery.
        let _ = send_chunk_tx.send(());
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"5\r\nhello\r\n0\r\n\r\n");

        drop(client);
        proxy_task.await.unwrap().unwrap();
        origin_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fast_proxy_unix_socket_trusted_proxies_xff_append_and_ip_routing() {
        use crate::config::{Config, ProxySettings, SiteConfig};
        use crate::routes::{HttpAction, HttpRoute, RequestMatcher};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("raddy-fast-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mobile_sock = dir.join("mobile.sock");
        let default_sock = dir.join("default.sock");

        let mobile_listener = tokio::net::UnixListener::bind(&mobile_sock).unwrap();
        let default_listener = tokio::net::UnixListener::bind(&default_sock).unwrap();

        let mobile_task = tokio::spawn(async move {
            let (mut s, _) = mobile_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(req.contains("host: fast.unix.test\r\n"), "{req}");
            assert!(
                req.contains("x-forwarded-for: 185.10.1.2, 173.245.48.1\r\n"),
                "trusted peer must append direct_ip to XFF: {req}"
            );
            assert!(
                req.contains("cf-connecting-ip: 185.10.1.2\r\n"),
                "CF-Connecting-IP must be preserved: {req}"
            );
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nmobile")
                .await
                .unwrap();
        });

        let default_task = tokio::spawn(async move {
            let (mut s, _) = default_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(req.contains("host: fast.unix.test\r\n"), "{req}");
            assert!(
                req.contains("x-forwarded-for: 198.51.100.5\r\n"),
                "untrusted peer must overwrite XFF with direct_ip: {req}"
            );
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ndefault")
                .await
                .unwrap();
        });

        let mut config = Config {
            trusted_proxies: vec!["cloudflare".to_owned()],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned(), "X-Forwarded-For".to_owned()],
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["fast.unix.test".to_owned()],
            tls: false,
            routes: vec![
                HttpRoute {
                    matcher: RequestMatcher {
                        client_ip: vec!["185.10.0.0/16".to_owned()],
                        ..RequestMatcher::default()
                    },
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("unix//{}", mobile_sock.display())],
                        proxy: ProxySettings::default(),
                    },
                },
                HttpRoute {
                    matcher: RequestMatcher::default(),
                    action: HttpAction::ReverseProxy {
                        upstreams: vec![format!("unix//{}", default_sock.display())],
                        proxy: ProxySettings::default(),
                    },
                },
            ],
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(config).unwrap());

        // 1) Trusted Cloudflare peer with mobile client_ip -> mobile.sock + XFF appended
        let (mut c1, s1) = tokio::io::duplex(8192);
        let t1 = tokio::spawn(serve_connection_with_drain(
            s1,
            server.clone(),
            "173.245.48.1:44001".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        c1.write_all(
            b"GET /check HTTP/1.1\r\nHost: fast.unix.test\r\nCF-Connecting-IP: 185.10.1.2\r\nX-Forwarded-For: 185.10.1.2\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).ends_with("\r\n\r\nmobile"));
        drop(c1);
        t1.await.unwrap().unwrap();
        mobile_task.await.unwrap();

        // 2) Untrusted peer spoofing CF-Connecting-IP -> default.sock + XFF overwritten
        let (mut c2, s2) = tokio::io::duplex(8192);
        let t2 = tokio::spawn(serve_connection_with_drain(
            s2,
            server,
            "198.51.100.5:44002".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        c2.write_all(
            b"GET /check HTTP/1.1\r\nHost: fast.unix.test\r\nCF-Connecting-IP: 185.10.1.2\r\nX-Forwarded-For: 185.10.1.2\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).ends_with("\r\n\r\ndefault"));
        drop(c2);
        t2.await.unwrap().unwrap();
        default_task.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adversarial_request_and_response_parser_corpus_zero_panics_and_framing_safety() {
        let mut spans = Vec::new();

        // 1) Structured smuggling / malformed request cases MUST delegate (never Complete)
        let smuggling_requests: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: +5\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: -1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 99999999999999999999999\r\n\r\n",
            b"GET http://evil.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n",
            b"GET / HTTP/1.0\r\nHost: a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Bad: val\x00ue\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Bad: val\x7fue\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nExpect: 100-continue\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET /a b HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET /a\x00b HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ];
        for raw in smuggling_requests {
            assert!(
                matches!(
                    try_parse_request(raw, &mut spans, false),
                    ParseAttempt::Delegate
                ),
                "smuggling/malformed request must delegate: {:?}",
                String::from_utf8_lossy(raw)
            );
        }

        // 2) Upstream response framing edge cases (1xx, 204, 304, HEAD, bad TE/CL combos)
        let bad_responses: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-Ctl: bad\x01val\r\n\r\n",
        ];
        for raw in bad_responses {
            assert!(
                matches!(
                    parse_upstream_response(raw, &mut spans, false),
                    RespParse::Invalid(_)
                ),
                "malformed upstream response must be rejected: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 99\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Complete(ParsedResponse {
                status: 204,
                body_mode: RespBodyMode::None,
                ..
            })
        ));
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Complete(ParsedResponse {
                status: 304,
                body_mode: RespBodyMode::None,
                ..
            })
        ));
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n",
                &mut spans,
                true
            ),
            RespParse::Complete(ParsedResponse {
                status: 200,
                body_mode: RespBodyMode::None,
                ..
            })
        ));

        // 3) Deterministic xorshift64 fuzz corpus across 512 random/mutated inputs (ZERO panics)
        let mut state: u64 = 0x5EED_CAFE_BEEF_1234;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] = b"GETPOSTHEAD /HTTP/1.1\r\nHost: a.b:80[::1]Content-LengthTransfer-Encodingchunked, ;+-\x00\x7f\xff0123456789abcdefABCDEF";
        let mut buf = Vec::with_capacity(256);
        for _ in 0..512 {
            let len = (next_u64() as usize) % 240;
            buf.clear();
            for _ in 0..len {
                let b = if (next_u64() & 3) == 0 {
                    (next_u64() & 0xff) as u8
                } else {
                    alphabet[(next_u64() as usize) % alphabet.len()]
                };
                buf.push(b);
            }
            let _ = try_parse_request(&buf, &mut spans, false);
            let _ = parse_fast_host_span(&buf);
            let _ = parse_strict_content_length(&buf);
            let _ = parse_upstream_response(&buf, &mut spans, (next_u64() & 1) == 1);
        }
    }

    #[tokio::test]
    async fn adversarial_chunked_1byte_and_random_split_relay_and_1xx_204_304_head() {
        use crate::config::{Config, SiteConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await.unwrap();
            let mut req = [0u8; 4096];

            // Req 1: 100 Continue + 103 Early Hints + chunked response split 1 byte at a time!
            let _ = s.read(&mut req).await.unwrap();
            let wire1 = concat!(
                "HTTP/1.1 100 Continue\r\n\r\n",
                "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                "5;ext=1\r\nhello\r\n",
                "6\r\n world\r\n",
                "0;last=yes\r\n",
                "X-Trailer-Ok: kept\r\n",
                "Host: stripped.evil\r\n",
                "Content-Length: 999\r\n",
                "\r\n"
            );
            for b in wire1.as_bytes() {
                s.write_all(&[*b]).await.unwrap();
                tokio::task::yield_now().await;
            }

            // Req 2: 204 No Content with bogus Content-Length (must be stripped, keep-alive intact)
            let _ = s.read(&mut req).await.unwrap();
            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nX-Case: 204\r\n\r\n")
                .await
                .unwrap();

            // Req 3: 304 Not Modified split randomly with deterministic PRNG
            let _ = s.read(&mut req).await.unwrap();
            let wire3 = b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 42\r\n\r\n";
            let mut pos = 0;
            let mut seed: u64 = 0x1234_5678_9abc_def0;
            while pos < wire3.len() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let step = ((seed as usize) % 7 + 1).min(wire3.len() - pos);
                s.write_all(&wire3[pos..pos + step]).await.unwrap();
                pos += step;
                tokio::task::yield_now().await;
            }

            // Req 4: HEAD with Content-Length: 12345 (bodyless, keep-alive intact)
            let _ = s.read(&mut req).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\nX-Head: yes\r\n\r\n")
                .await
                .unwrap();

            // Req 5: Final GET after HEAD proves connection stayed perfectly framed!
            let _ = s.read(&mut req).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                .await
                .unwrap();
        });

        let mut config = Config::default();
        config.sites.push(SiteConfig {
            hosts: vec!["frame.test".to_owned()],
            tls: false,
            upstreams: vec![format!("http://{up_addr}")],
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(16 * 1024);
        let conn = tokio::spawn(serve_connection_with_drain(
            server_io,
            server,
            "127.0.0.1:44100".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));

        async fn read_until(s: &mut tokio::io::DuplexStream, needle: &[u8]) -> String {
            let mut out = Vec::new();
            let mut tmp = [0u8; 256];
            while !out.windows(needle.len()).any(|w| w == needle) {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF: {:?}", String::from_utf8_lossy(&out));
                out.extend_from_slice(&tmp[..n]);
            }
            String::from_utf8_lossy(&out).into_owned()
        }

        // 1) 1-byte split 1xx + chunked + trailer filtering
        client
            .write_all(b"GET /1 HTTP/1.1\r\nHost: frame.test\r\n\r\n")
            .await
            .unwrap();
        let r1 = read_until(&mut client, b"X-Trailer-Ok: kept\r\n\r\n").await;
        assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r1}");
        assert!(r1.contains("hello") && r1.contains(" world"), "got: {r1}");
        assert!(
            !r1.contains("stripped.evil"),
            "forbidden trailer leaked: {r1}"
        );
        assert!(
            !r1.contains("Content-Length: 999"),
            "forbidden CL trailer leaked: {r1}"
        );

        // 2) 204 No Content
        client
            .write_all(b"GET /2 HTTP/1.1\r\nHost: frame.test\r\n\r\n")
            .await
            .unwrap();
        let r2 = read_until(&mut client, b"\r\n\r\n").await;
        assert!(r2.starts_with("HTTP/1.1 204 "), "got: {r2}");
        assert!(
            !r2.to_ascii_lowercase().contains("content-length:"),
            "204 must strip Content-Length: {r2}"
        );

        // 3) 304 Not Modified
        client
            .write_all(b"GET /3 HTTP/1.1\r\nHost: frame.test\r\n\r\n")
            .await
            .unwrap();
        let r3 = read_until(&mut client, b"\r\n\r\n").await;
        assert!(r3.starts_with("HTTP/1.1 304 "), "got: {r3}");

        // 4) HEAD with Content-Length: 12345 (bodyless)
        client
            .write_all(b"HEAD /4 HTTP/1.1\r\nHost: frame.test\r\n\r\n")
            .await
            .unwrap();
        let r4 = read_until(&mut client, b"\r\n\r\n").await;
        assert!(r4.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r4}");
        assert!(r4.contains("Content-Length: 12345\r\n"), "got: {r4}");

        // 5) Final GET confirms keep-alive stream stayed aligned
        client
            .write_all(b"GET /5 HTTP/1.1\r\nHost: frame.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r5 = Vec::new();
        client.read_to_end(&mut r5).await.unwrap();
        assert!(String::from_utf8_lossy(&r5).ends_with("\r\n\r\ndone"));
        drop(client);
        conn.await.unwrap().unwrap();
        up_task.await.unwrap();
    }

    #[tokio::test]
    async fn fast_proxy_passive_failover_cooldown_skips_dead_upstream_and_recovers() {
        use crate::config::{Config, ProxySettings, SiteConfig};
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Reserve a closed port for dead upstream 0
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let live_task = tokio::spawn(async move {
            let (mut s, _) = live_listener.accept().await.unwrap();
            let mut req = [0u8; 2048];
            for _ in 0..2 {
                let n = s.read(&mut req).await.unwrap();
                assert!(n > 0);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlive")
                    .await
                    .unwrap();
            }
        });

        let mut config = Config::default();
        config.sites.push(SiteConfig {
            hosts: vec!["failover.fast.test".to_owned()],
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
        let server = Arc::new(Server::new(config).unwrap());

        let (mut client, server_io) = tokio::io::duplex(8192);
        let conn = tokio::spawn(serve_connection_with_drain(
            server_io,
            server.clone(),
            "127.0.0.1:44200".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));

        let errs_before = crate::metrics::global()
            .total_upstream_errors
            .load(Ordering::Relaxed);
        client
            .write_all(b"GET /1 HTTP/1.1\r\nHost: failover.fast.test\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = [0u8; 512];
        let n1 = client.read(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1[..n1]).ends_with("\r\n\r\nlive"));
        let errs_after_first = crate::metrics::global()
            .total_upstream_errors
            .load(Ordering::Relaxed);
        assert!(errs_after_first > errs_before);

        // Request 2 must skip dead upstream 0 (in cooldown) with ZERO new upstream errors!
        client
            .write_all(b"GET /2 HTTP/1.1\r\nHost: failover.fast.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        client.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).ends_with("\r\n\r\nlive"));
        let errs_after_second = crate::metrics::global()
            .total_upstream_errors
            .load(Ordering::Relaxed);
        assert_eq!(
            errs_after_second, errs_after_first,
            "second request should skip dead upstream during passive cooldown"
        );
        drop(client);
        conn.await.unwrap().unwrap();
        live_task.await.unwrap();
    }

    #[tokio::test]
    async fn fast_proxy_timeout_marks_hung_upstream_in_passive_cooldown() {
        use crate::config::{Config, ProxySettings, SiteConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hung = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_addr = hung.local_addr().unwrap();
        let hung_task = tokio::spawn(async move {
            let (_s, _) = hung.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
            hosts: vec!["hung.fast.test".to_owned()],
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
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, server_io) = tokio::io::duplex(8192);
        let conn = tokio::spawn(serve_connection_with_drain(
            server_io,
            server,
            "127.0.0.1:44250".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));

        // Request 1 hits hung upstream 0 -> 504 -> marks upstream 0 in passive cooldown
        client
            .write_all(b"GET /1 HTTP/1.1\r\nHost: hung.fast.test\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = [0u8; 512];
        let n1 = client.read(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1[..n1]).starts_with("HTTP/1.1 504 "));

        // Request 2 skips hung upstream 0 and immediately succeeds on live upstream 1
        let t0 = Instant::now();
        client
            .write_all(b"GET /2 HTTP/1.1\r\nHost: hung.fast.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        client.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).ends_with("\r\n\r\nlive"));
        assert!(t0.elapsed() < Duration::from_millis(500));

        drop(client);
        conn.await.unwrap().unwrap();
        hung_task.abort();
        live_task.await.unwrap();
    }

    #[tokio::test]
    async fn fast_proxy_header_up_client_ip_untrusted_cf_strip_proto_preserve_and_idle_stream() {
        use crate::config::{Config, ProxyHeader, ProxySettings, SiteConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            // 1) Trusted Cloudflare peer: CF-Connecting-IP without XFF + X-Forwarded-Proto: https + header_up X-Real-IP {client_ip}
            let (mut s1, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s1.read(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(
                req1.contains("x-real-ip: 203.0.113.44\r\n"),
                "fast path must expand {{client_ip}}: {req1}"
            );
            assert!(
                req1.contains("x-peer-ip: 173.245.48.1\r\n"),
                "fast path must expand {{remote_host}}: {req1}"
            );
            assert!(
                req1.contains("x-forwarded-for: 203.0.113.44, 173.245.48.1\r\n"),
                "fast path must emit client_ip, cf_ip when XFF absent: {req1}"
            );
            assert!(
                req1.contains("x-forwarded-proto: https\r\n"),
                "fast path must preserve trusted X-Forwarded-Proto: {req1}"
            );
            assert!(
                req1.contains("cf-connecting-ip: 203.0.113.44\r\n"),
                "trusted CF-Connecting-IP must be kept: {req1}"
            );
            // Send chunked response pausing 1.3s (> request_timeout 1s) — must NOT time out when stream_idle_timeout is unset!
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(1300)).await;
            s1.write_all(b"4\r\n-end\r\n0\r\n\r\n").await.unwrap();

            // 2) Untrusted peer spoofing CF-Connecting-IP & X-Forwarded-Proto
            let (mut s2, _) = upstream.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]).to_ascii_lowercase();
            assert!(
                !req2.contains("cf-connecting-ip:"),
                "untrusted spoofed CF-Connecting-IP must be stripped: {req2}"
            );
            assert!(
                req2.contains("x-real-ip: 198.51.100.9\r\n"),
                "untrusted X-Real-IP must use direct peer: {req2}"
            );
            assert!(
                req2.contains("x-forwarded-for: 198.51.100.9\r\n"),
                "untrusted XFF must be overwritten: {req2}"
            );
            assert!(
                req2.contains("x-forwarded-proto: http\r\n"),
                "untrusted X-Forwarded-Proto must be overwritten: {req2}"
            );
            s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect",
            )
            .await
            .unwrap();
        });

        let mut config = Config {
            request_timeout_secs: 1,
            trusted_proxies: vec!["cloudflare".to_owned()],
            client_ip_headers: vec!["CF-Connecting-IP".to_owned(), "X-Forwarded-For".to_owned()],
            ..Config::default()
        };
        config.sites.push(SiteConfig {
            hosts: vec!["fast.cf.test".to_owned()],
            tls: false,
            upstreams: vec![format!("http://{up_addr}")],
            proxy: ProxySettings {
                header_up: vec![
                    ProxyHeader {
                        name: "X-Real-IP".to_owned(),
                        value: Some("{client_ip}".to_owned()),
                    },
                    ProxyHeader {
                        name: "X-Peer-IP".to_owned(),
                        value: Some("{remote_host}".to_owned()),
                    },
                ],
                ..ProxySettings::default()
            },
            ..SiteConfig::default()
        });
        let server = Arc::new(Server::new(config).unwrap());
        let ip: std::net::IpAddr = "173.245.48.1".parse().unwrap();
        assert!(
            server
                .resolve_fast_proxy("fast.cf.test", "GET", "/", false, ip, ip)
                .is_some(),
            "header_up with {{client_ip}}/{{remote_host}} must stay eligible for fast path"
        );

        // 1) Trusted Cloudflare request + 1.3s idle streaming response
        let (mut c1, s1) = tokio::io::duplex(8192);
        let t1 = tokio::spawn(serve_connection_with_drain(
            s1,
            server.clone(),
            "173.245.48.1:44301".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        c1.write_all(
            b"GET /stream HTTP/1.1\r\nHost: fast.cf.test\r\nCF-Connecting-IP: 203.0.113.44\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let r1_text = String::from_utf8_lossy(&r1);
        assert!(r1_text.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r1_text}");
        assert!(
            r1_text.contains("ok") && r1_text.contains("-end"),
            "chunked body must survive > request_timeout when stream_idle_timeout unset: {r1_text}"
        );
        drop(c1);
        t1.await.unwrap().unwrap();

        // 2) Untrusted direct request spoofing CF-Connecting-IP & X-Forwarded-Proto
        let (mut c2, s2) = tokio::io::duplex(8192);
        let t2 = tokio::spawn(serve_connection_with_drain(
            s2,
            server,
            "198.51.100.9:44302".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        c2.write_all(
            b"GET /direct HTTP/1.1\r\nHost: fast.cf.test\r\nCF-Connecting-IP: 1.2.3.4\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).ends_with("\r\n\r\ndirect"));
        drop(c2);
        t2.await.unwrap().unwrap();
        up_task.await.unwrap();
    }

    #[tokio::test]
    async fn pass2_fast_proxy_security_and_framing_regressions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let _ = rustls::crypto::ring::default_provider().install_default();

        // 1) Bare LF in request delegates to hyper; bare LF in response is rejected
        let mut spans = Vec::new();
        assert!(matches!(
            try_parse_request(b"GET / HTTP/1.1\nHost: a.test\n\n", &mut spans, false),
            ParseAttempt::Delegate
        ));
        assert!(matches!(
            parse_upstream_response(b"HTTP/1.1 200 OK\nContent-Length: 0\n\n", &mut spans, false),
            RespParse::Invalid(_)
        ));
        // Status < 100, HTTP/1.0 TE, and 204 TE are rejected; 204 with CL > 0 forces upstream_close
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 099 Odd\r\nContent-Length: 0\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Invalid(_)
        ));
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Invalid(_)
        ));
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Invalid(_)
        ));
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Invalid(_)
        ));
        assert!(matches!(
            parse_upstream_response(
                b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
                &mut spans,
                false
            ),
            RespParse::Invalid(_)
        ));
        match parse_upstream_response(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
            &mut spans,
            false,
        ) {
            RespParse::Complete(r) => assert!(r.upstream_close),
            _ => panic!("expected Complete for 204 with CL"),
        }

        // 1b) Fast-path placeholder expansion ({remote_ip}, {http.request.remote.ip}) and
        //     X-Forwarded-For obs-text parity with Server::proxy.
        {
            let mut raw = Vec::new();
            raw.extend_from_slice(
                b"GET /parity HTTP/1.1\r\nHost: parity.test\r\nX-Forwarded-For: ",
            );
            raw.extend_from_slice(b"\xff, 198.51.100.7\r\n\r\n");
            let mut req_spans = Vec::new();
            let parsed = match try_parse_request(&raw, &mut req_spans, false) {
                ParseAttempt::Complete(p) => p,
                _ => panic!("expected Complete request"),
            };
            let header_up = vec![
                HeaderOperation::new(&crate::config::ProxyHeader {
                    name: "X-Remote-Short".to_owned(),
                    value: Some("{remote_ip}".to_owned()),
                })
                .unwrap(),
                HeaderOperation::new(&crate::config::ProxyHeader {
                    name: "X-Remote-Full".to_owned(),
                    value: Some("{http.request.remote.ip}".to_owned()),
                })
                .unwrap(),
                HeaderOperation::new(&crate::config::ProxyHeader {
                    name: "X-Client".to_owned(),
                    value: Some("{client_ip}".to_owned()),
                })
                .unwrap(),
            ];
            let mut out = BytesMut::new();
            format_upstream_request(
                &mut out,
                &raw,
                &parsed,
                &req_spans,
                "10.0.0.1",
                "198.51.100.7",
                true,
                false,
                &[],
                false,
                &header_up,
            );
            assert!(
                out.is_ascii(),
                "non-ASCII XFF must not be forwarded verbatim"
            );
            let text = String::from_utf8(out.to_vec()).unwrap();
            assert!(
                text.contains("x-forwarded-for: 198.51.100.7, 10.0.0.1\r\n"),
                "expected clean rebuilt XFF, got: {text:?}"
            );
            assert!(
                text.contains("x-remote-short: 10.0.0.1\r\n"),
                "expected {{remote_ip}} expanded, got: {text:?}"
            );
            assert!(
                text.contains("x-remote-full: 10.0.0.1\r\n"),
                "expected {{http.request.remote.ip}} expanded, got: {text:?}"
            );
            assert!(
                text.contains("x-client: 198.51.100.7\r\n"),
                "expected {{client_ip}} expanded, got: {text:?}"
            );
        }

        // 2) Chunked relay rejects leading OWS, trailing OWS without ';', and bad extensions,
        //    emits canonical chunk size stripping valid extensions, and filters custom_hop +
        //    header_down deletions + Set-Cookie in trailers.
        for bad in [
            b" 2\r\nok\r\n0\r\n\r\n".as_slice(),
            b"2 \r\nok\r\n0\r\n\r\n".as_slice(),
            b"2;=\r\nok\r\n0\r\n\r\n".as_slice(),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = s.write_all(bad).await;
            });
            let mut up = UpstreamStream::Tcp(TcpStream::connect(addr).await.unwrap());
            let (_down_r, mut down_w) = tokio::io::duplex(512);
            let mut buf = BytesMut::new();
            assert!(
                relay_chunked_body(
                    &mut up,
                    &mut down_w,
                    &mut buf,
                    Some(Duration::from_secs(2)),
                    &[],
                    &[]
                )
                .await
                .is_err(),
                "must reject invalid chunk header {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = s
                    .write_all(
                        b"02;ext=1\r\nok\r\n0\r\nX-Custom-Hop: drop\r\nX-Down-Drop: drop\r\nSet-Cookie: bad=1\r\nX-Keep: yes\r\n\r\n",
                    )
                    .await;
            });
            let mut up = UpstreamStream::Tcp(TcpStream::connect(addr).await.unwrap());
            let (mut down_r, mut down_w) = tokio::io::duplex(1024);
            let mut buf = BytesMut::new();
            let custom_hop = vec![b"x-custom-hop".to_vec()];
            let header_down = vec![
                HeaderOperation::new(&crate::config::ProxyHeader {
                    name: "X-Down-Drop".to_owned(),
                    value: None,
                })
                .unwrap(),
            ];
            relay_chunked_body(
                &mut up,
                &mut down_w,
                &mut buf,
                Some(Duration::from_secs(2)),
                &custom_hop,
                &header_down,
            )
            .await
            .unwrap();
            drop(down_w);
            let mut out = Vec::new();
            down_r.read_to_end(&mut out).await.unwrap();
            let text = String::from_utf8_lossy(&out);
            assert!(text.starts_with("2\r\nok\r\n0\r\n"), "got: {text:?}");
            assert!(text.contains("X-Keep: yes\r\n\r\n"), "got: {text:?}");
            assert!(!text.contains("X-Custom-Hop"));
            assert!(!text.contains("X-Down-Drop"));
            assert!(!text.contains("Set-Cookie"));
        }

        // 3) Sticky held socket with unsolicited stale 408 bytes is NEVER reused even on replayable GET!
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let up_task = tokio::spawn(async move {
            // Conn 1: answers req 1 with 200 "first", then immediately injects an unsolicited 408
            // into the idle keep-alive socket!
            let (mut s1, _) = up_listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = s1
                .write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n")
                .await;

            // Conn 2: must receive req 2 cleanly and reply "second"
            let (mut s2, _) = up_listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = s2.read(&mut buf).await.unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
                .await
                .unwrap();
        });

        let config =
            crate::caddyfile::parse(&format!("http://sticky.test {{ reverse_proxy {up_addr} }}"))
                .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let (mut client, srv_io) = tokio::io::duplex(8192);
        let srv_task = tokio::spawn(serve_connection_with_drain(
            srv_io,
            server,
            "127.0.0.1:52001".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));

        client
            .write_all(b"GET /1 HTTP/1.1\r\nHost: sticky.test\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = vec![0u8; 256];
        let n1 = client.read(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1[..n1]).ends_with("first"));

        // Wait for upstream conn 1 to push unsolicited 408 while sticky socket is held
        tokio::time::sleep(Duration::from_millis(50)).await;

        client
            .write_all(b"GET /2 HTTP/1.1\r\nHost: sticky.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        client.read_to_end(&mut r2).await.unwrap();
        let r2_text = String::from_utf8_lossy(&r2);
        assert!(
            r2_text.starts_with("HTTP/1.1 200 OK\r\n") && r2_text.ends_with("second"),
            "must discard poisoned sticky socket instead of serving stale 408: {r2_text:?}"
        );
        assert_eq!(accepts.load(std::sync::atomic::Ordering::Relaxed), 2);
        drop(client);
        srv_task.await.unwrap().unwrap();
        up_task.await.unwrap();
    }

    #[test]
    fn dedicated_client_ip_header_rebuilds_xff_without_spoofed_prefix() {
        let raw = b"GET /test HTTP/1.1\r\nHost: cf.test\r\nCF-Connecting-IP: 198.51.100.42\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n";
        let mut req_spans = Vec::new();
        let parsed = match try_parse_request(raw, &mut req_spans, false) {
            ParseAttempt::Complete(p) => p,
            _ => panic!("expected Complete request"),
        };
        let mut out = BytesMut::new();
        format_upstream_request(
            &mut out,
            raw,
            &parsed,
            &req_spans,
            "173.245.48.1",
            "198.51.100.42",
            true,
            true,
            &[],
            true,
            &[],
        );
        let text = String::from_utf8(out.to_vec()).unwrap();
        assert!(
            text.contains("x-forwarded-for: 198.51.100.42, 173.245.48.1\r\n"),
            "dedicated client_ip_header must rebuild XFF without spoofed 6.6.6.6: {text:?}"
        );
        assert!(
            !text.contains("6.6.6.6"),
            "spoofed XFF prefix must not leak: {text:?}"
        );
    }

    #[tokio::test]
    async fn nginx_fast_proxy_replaces_server_enforces_8k_uri_preserves_order_and_upgrades_http10()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen_bg = seen_requests.clone();
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else {
                    break;
                };
                let seen = seen_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nServer: UpstreamApache/2.4\r\nContent-Length: 2\r\n\r\nok",
                            )
                            .await;
                    }
                });
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    profile nginx-1.28-openssl-3
}}
http://parity.test {{
    header x-Site-Second two
    header X-site-first one
    reverse_proxy {up_addr} {{
        header_down x-Down-Last tail
    }}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());

        // 1) Request > 8192 bytes returns 414 before proxying (upstream never hit!)
        let (mut c1, s1) = tokio::io::duplex(32 * 1024);
        let t1 = tokio::spawn(serve_connection_with_drain(
            s1,
            server.clone(),
            "127.0.0.1:52101".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        let big_uri = format!(
            "GET /{} HTTP/1.1\r\nHost: parity.test\r\n\r\n",
            "a".repeat(8200)
        );
        c1.write_all(big_uri.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let r1_text = String::from_utf8_lossy(&r1);
        assert!(
            r1_text.starts_with("HTTP/1.1 414 Request-URI Too Large\r\n"),
            "{r1_text}"
        );
        assert!(r1_text.contains("Connection: close\r\n"), "{r1_text}");
        assert_eq!(seen_requests.load(std::sync::atomic::Ordering::Relaxed), 0);
        t1.await.unwrap().unwrap();

        // 2) HTTP/1.0 request -> HTTP/1.1 + Connection: close + Server replaced + case/order kept
        let (mut c2, s2) = tokio::io::duplex(16 * 1024);
        let t2 = tokio::spawn(serve_connection_with_drain(
            s2,
            server.clone(),
            "127.0.0.1:52102".parse().unwrap(),
            false,
            crate::runtime::Connections::default(),
        ));
        c2.write_all(b"GET /ok HTTP/1.0\r\nHost: parity.test\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let r2_text = String::from_utf8_lossy(&r2);
        let lines: Vec<&str> = r2_text.split("\r\n").collect();
        assert_eq!(lines[0], "HTTP/1.1 200 OK", "{r2_text}");
        assert_eq!(lines[1], "Server: nginx", "{r2_text}");
        assert!(!r2_text.contains("UpstreamApache"), "{r2_text}");
        assert!(r2_text.contains("Connection: close\r\n"), "{r2_text}");
        let idx_second = r2_text.find("x-Site-Second: two\r\n").unwrap();
        let idx_first = r2_text.find("X-site-first: one\r\n").unwrap();
        let idx_down = r2_text.find("x-Down-Last: tail\r\n").unwrap();
        assert!(idx_second < idx_first && idx_first < idx_down, "{r2_text}");
        assert!(r2_text.ends_with("\r\n\r\nok"), "{r2_text}");
        t2.await.unwrap().unwrap();

        up_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn relay_response_sets_has_download_before_mid_write_client_rst_error() {
        struct RstAfterLimitWriter {
            written: usize,
            limit: usize,
        }

        impl AsyncWrite for RstAfterLimitWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.written >= self.limit {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "simulated client RST",
                    )));
                }
                let take = (self.limit - self.written).min(buf.len()).max(1);
                self.written += take;
                Poll::Ready(Ok(take))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (up_client, mut up_server) = UnixStream::pair().unwrap();
        let writer_task = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            let _ = up_server.write_all(&chunk).await;
        });

        let mut up_read = BytesMut::from("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n");
        let header_len = up_read.len();
        let mut down_write = BytesMut::new();
        let resp = ParsedResponse {
            header_len,
            status: 200,
            reason: (13, 2),
            body_mode: RespBodyMode::ContentLength(65536),
            upstream_close: false,
            duplicate_content_length: false,
            custom_hop: [(0, 0); MAX_CUSTOM_HOP],
            custom_hop_len: 0,
            extra_custom_hop: Vec::new(),
        };
        let mon = crate::blocking_telemetry::TcpConnMonitor::new_detached(
            "198.51.100.77".parse().unwrap(),
            "127.0.0.1:8080".to_owned(),
        );
        let mut guard = mon.begin_stream();
        let mut downstream = RstAfterLimitWriter {
            written: 0,
            limit: 22 * 1024,
        };
        let pool = Arc::new(RawTcpPool::default());
        let mut held = None;
        let err = relay_response(
            &mut downstream,
            UpstreamStream::Unix(up_client),
            1,
            &pool,
            &mut held,
            &[],
            &[],
            &mut up_read,
            &mut down_write,
            &[],
            resp,
            Some(Duration::from_secs(2)),
            false,
            false,
            None,
            Some(&mut guard),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("simulated client RST") || !err.to_string().is_empty());
        assert!(
            guard.download_bytes() > 0,
            "telemetry_guard must have recorded download state/bytes before mid-write RST error"
        );
        let _ = writer_task.await;
    }

    #[tokio::test]
    async fn fast_proxy_leading_crlf_limit_add_server_header_and_cooldown_timeout_failover() {
        use tokio::net::TcpListener;

        // 1) L-07: `+Server edge` in `header_down` preserves upstream's `Server: UpstreamSrv`.
        let raw_resp = b"HTTP/1.1 200 OK\r\nServer: UpstreamSrv\r\nContent-Length: 2\r\n\r\nok";
        let mut spans = Vec::new();
        let RespParse::Complete(parsed_resp) = parse_upstream_response(raw_resp, &mut spans, false)
        else {
            panic!("expected Complete");
        };
        let add_srv = HeaderOperation::new(&crate::config::ProxyHeader {
            name: "+Server".to_owned(),
            value: Some("edge".to_owned()),
        })
        .unwrap();
        let mut formatted = BytesMut::new();
        format_downstream_response_headers(
            &mut formatted,
            raw_resp,
            &parsed_resp,
            &spans,
            &[],
            &[add_srv],
            false,
            false,
            None,
        );
        let fmt_str = String::from_utf8_lossy(&formatted);
        assert!(
            fmt_str.contains("Server: UpstreamSrv\r\n") && fmt_str.contains("Server: edge\r\n"),
            "expected both upstream Server and appended +Server, got:\n{fmt_str}"
        );

        // 2) M-06 & M-07: slow/timing-out primary fails over to passive-cooldown secondary when
        // `lb_retries = 1`, AND leading `\r\n` before oversized request line still returns 414!
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_task = tokio::spawn(async move {
            loop {
                let Ok((_sock, _)) = slow_listener.accept().await else {
                    break;
                };
                // Hold accepted socket without replying so response_header_timeout fires.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let good_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = good_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngood")
                    .await;
            }
        });

        let cfg = crate::caddyfile::parse(&format!(
            r#"
{{
    auto_https off
    max_request_line_size 64
    client_header_timeout 0
    keepalive_timeout 0
}}
http://fast.test {{
    reverse_proxy {slow_addr} {good_addr} {{
        lb_policy first
        lb_retries 1
        fail_duration 30s
        response_header_timeout 1s
    }}
}}
"#
        ))
        .unwrap();
        let server = Arc::new(Server::new(cfg).unwrap());
        // Pre-mark secondary (`good_addr`) in passive cooldown so Pass 1 skips it!
        let (_, proxy) = server
            .resolve_fast_proxy(
                "fast.test",
                "GET",
                "/ok",
                false,
                "127.0.0.1".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            )
            .unwrap();
        proxy.upstreams()[1].mark_passive_unhealthy(Duration::from_secs(30));

        // Leading `\r\n` + oversized HEAD request line -> 414 without body!
        {
            let (mut c, s) = tokio::io::duplex(16 * 1024);
            let srv = tokio::spawn(serve_connection_with_drain(
                s,
                server.clone(),
                "127.0.0.1:53001".parse().unwrap(),
                false,
                crate::runtime::Connections::default(),
            ));
            let req = format!(
                "\r\n\r\nHEAD /{} HTTP/1.1\r\nHost: fast.test\r\n\r\n",
                "z".repeat(80)
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 414 "), "{text}");
            assert!(
                text.ends_with("\r\n\r\n"),
                "HEAD 414 error must not include body: {text}"
            );
            srv.await.unwrap().unwrap();
        }

        // Timeout on primary (`slow_addr`) must fail over in Pass 2 to cooldown secondary (`good_addr`)!
        {
            let (mut c, s) = tokio::io::duplex(16 * 1024);
            let srv = tokio::spawn(serve_connection_with_drain(
                s,
                server.clone(),
                "127.0.0.1:53002".parse().unwrap(),
                false,
                crate::runtime::Connections::default(),
            ));
            c.write_all(b"GET /ok HTTP/1.1\r\nHost: fast.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
            assert!(text.ends_with("\r\n\r\ngood"), "{text}");
            srv.await.unwrap().unwrap();
        }

        slow_task.abort();
        good_task.abort();
    }
}
