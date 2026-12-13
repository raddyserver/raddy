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
use http::{HeaderMap, StatusCode};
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
    server::{BoxError, HeaderOperation, ProxyHandler, Server, Site, Upstream},
};

const MAX_IDLE: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const CLIENT_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADERS: usize = 64;
const MAX_CUSTOM_HOP: usize = 8;
const INITIAL_BUF_CAP: usize = 8 * 1024;
const SHRINK_BUF_THRESHOLD: usize = 64 * 1024;
const COALESCE_LIMIT: usize = 32 * 1024;
const MAX_INLINE_REQ_BODY: usize = 64 * 1024;

type Span = (u32, u32);
type HeaderSpan = (Span, Span);

#[inline]
fn slice(buf: &[u8], span: Span) -> &[u8] {
    &buf[span.0 as usize..span.1 as usize]
}

/// Pre-parsed dial target for an `http://` upstream (avoids per-connect DNS/URI parsing).
#[derive(Clone, Debug)]
pub(crate) enum UpstreamTarget {
    Addr(SocketAddr),
    Host(String, u16),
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

    async fn connect(&self, connect_timeout: Duration) -> io::Result<TcpStream> {
        let stream = match self {
            Self::Addr(addr) => timeout(connect_timeout, TcpStream::connect(*addr))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out")
                })??,
            Self::Host(host, port) => {
                timeout(connect_timeout, TcpStream::connect((host.as_str(), *port)))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out")
                    })??
            }
        };
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

/// Lightweight raw `TcpStream` keep-alive pool for the single-task HTTP/1.1 fast path.
#[derive(Default)]
pub(crate) struct RawTcpPool {
    idle: Mutex<VecDeque<(Instant, TcpStream)>>,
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
    fn take(&self) -> Option<TcpStream> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while let Some((since, stream)) = idle.pop_back() {
            if now.saturating_duration_since(since) < IDLE_TIMEOUT {
                return Some(stream);
            }
        }
        None
    }

    fn take_verified(&self) -> Option<TcpStream> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while let Some((since, stream)) = idle.pop_back() {
            if now.saturating_duration_since(since) >= IDLE_TIMEOUT {
                continue;
            }
            if is_socket_clean_idle(&stream) {
                return Some(stream);
            }
        }
        None
    }

    fn put(self: &Arc<Self>, stream: TcpStream) {
        {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            while idle
                .front()
                .is_some_and(|(since, _)| now.saturating_duration_since(*since) >= IDLE_TIMEOUT)
            {
                idle.pop_front();
            }
            if idle.len() >= MAX_IDLE {
                idle.pop_front();
            }
            idle.push_back((now, stream));
        }
        self.sweeper.get_or_init(|| {
            let pool = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(pool) = pool.upgrade() else { break };
                    let next = {
                        let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                        let now = Instant::now();
                        while idle.front().is_some_and(|(since, _)| {
                            now.saturating_duration_since(*since) >= IDLE_TIMEOUT
                        }) {
                            idle.pop_front();
                        }
                        idle.front().map_or(now, |(since, _)| *since) + IDLE_TIMEOUT
                    };
                    drop(pool);
                    tokio::time::sleep_until(next).await;
                }
            })
        });
    }
}

fn is_socket_clean_idle(stream: &TcpStream) -> bool {
    let mut probe = [0u8; 1];
    matches!(
        stream.try_read(&mut probe),
        Err(ref err) if err.kind() == io::ErrorKind::WouldBlock
    )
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
    stream: TcpStream,
}

impl HeldUpstream {
    fn release(self) {
        self.pool.put(self.stream);
    }
}

pub(crate) async fn serve_connection_with_drain<S>(
    mut stream: S,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer_ip = peer.ip().to_string();
    let max_header_size = server.max_header_size();
    let mut down_read = BytesMut::with_capacity(INITIAL_BUF_CAP);
    let mut up_write = BytesMut::with_capacity(4 * 1024);
    let mut up_read = BytesMut::with_capacity(INITIAL_BUF_CAP);
    let mut down_write = BytesMut::with_capacity(INITIAL_BUF_CAP);
    let mut header_spans: Vec<HeaderSpan> = Vec::with_capacity(16);
    let mut held: Option<HeldUpstream> = None;

    loop {
        if down_read.is_empty() && down_read.capacity() > SHRINK_BUF_THRESHOLD {
            down_read = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        if up_read.is_empty() && up_read.capacity() > SHRINK_BUF_THRESHOLD {
            up_read = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }

        // Read until complete HTTP/1.1 request headers are buffered.
        let parsed = match read_request_headers(
            &mut stream,
            &mut down_read,
            &mut header_spans,
            &mut held,
            max_header_size,
            &connections.drain,
        )
        .await?
        {
            ReadHead::Closed => {
                if let Some(h) = held.take() {
                    h.release();
                }
                return Ok(());
            }
            ReadHead::Delegate => {
                if let Some(h) = held.take() {
                    h.release();
                }
                return delegate_to_hyper(stream, down_read, server, peer, secure, connections)
                    .await;
            }
            ReadHead::Ready(meta) => meta,
        };

        // Resolve target route/proxy on the parsed host/method/path.
        let target = {
            let host = match parsed.host_normalized(&down_read) {
                Some(host) => host,
                None => {
                    if let Some(h) = held.take() {
                        h.release();
                    }
                    return delegate_to_hyper(stream, down_read, server, peer, secure, connections)
                        .await;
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
                return delegate_to_hyper(stream, down_read, server, peer, secure, connections)
                    .await;
            };
            let path_only = path_str.split_once('?').map_or(path_str, |(p, _)| p);
            server.resolve_fast_proxy(&host, method_str, path_only, secure)
        };

        let Some((site, proxy)) = target else {
            if let Some(h) = held.take() {
                h.release();
            }
            return delegate_to_hyper(stream, down_read, server, peer, secure, connections).await;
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
                return delegate_to_hyper(stream, down_read, server, peer, secure, connections)
                    .await;
            }
            let total_needed = parsed.header_len + body_len;
            if down_read.len() < total_needed {
                let _ = try_read_nonblocking(&mut stream, &mut down_read, total_needed).await;
            }
            if down_read.len() < total_needed {
                if let Some(h) = held.take() {
                    h.release();
                }
                return delegate_to_hyper(stream, down_read, server, peer, secure, connections)
                    .await;
            }
        }

        // Format upstream HTTP/1.1 request (headers + inline body) directly into `up_write`.
        format_upstream_request(
            &mut up_write,
            &down_read,
            &parsed,
            &header_spans,
            &peer_ip,
            secure,
            proxy.header_up(),
        );
        let is_head = slice(&down_read, parsed.method).eq_ignore_ascii_case(b"HEAD");
        let replayable = body_len == 0
            && (slice(&down_read, parsed.method).eq_ignore_ascii_case(b"GET")
                || is_head
                || slice(&down_read, parsed.method).eq_ignore_ascii_case(b"OPTIONS"));
        let client_close = parsed.client_close;

        // Request bytes are now copied into `up_write`; release them from `down_read`.
        down_read.advance(parsed.header_len + body_len);

        // Execute upstream exchange with retries, pooling, and streaming response relay.
        let close_downstream = client_close || connections.drain.is_cancelled();
        let outcome = forward_exchange(
            &mut stream,
            &server,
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
        )
        .await?;

        if outcome == ExchangeOutcome::CloseDownstream || close_downstream {
            if let Some(h) = held.take() {
                h.release();
            }
            return Ok(());
        }
    }
}

async fn delegate_to_hyper<S>(
    stream: S,
    down_read: BytesMut,
    server: Arc<Server>,
    peer: SocketAddr,
    secure: bool,
    connections: crate::runtime::Connections,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let buffered = GenericBufferedStream::new(down_read.freeze(), stream);
    if secure {
        crate::server::serve_http1_with_drain(buffered, server, peer, true, connections).await
    } else {
        crate::server::serve_connection_with_drain(buffered, server, peer, false, connections).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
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
    Ready(ParsedRequest),
}

async fn read_request_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    header_spans: &mut Vec<HeaderSpan>,
    held: &mut Option<HeldUpstream>,
    max_header_size: usize,
    drain: &CancellationToken,
) -> io::Result<ReadHead> {
    let mut header_deadline: Option<Instant> = None;
    loop {
        if !buf.is_empty() {
            match try_parse_request(buf, header_spans) {
                ParseAttempt::Complete(parsed) => return Ok(ReadHead::Ready(parsed)),
                ParseAttempt::Delegate => return Ok(ReadHead::Delegate),
                ParseAttempt::Partial => {
                    if buf.len() >= max_header_size {
                        return Ok(ReadHead::Delegate);
                    }
                    if header_deadline.is_none() {
                        header_deadline = Some(Instant::now() + CLIENT_HEADER_TIMEOUT);
                    }
                }
            }
        }

        if buf.capacity() - buf.len() < 2048 {
            buf.reserve(4096);
        }

        let n = read_downstream_next(stream, buf, held, header_deadline, drain).await?;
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
    drain: &CancellationToken,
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
        Some(deadline) => deadline.saturating_duration_since(Instant::now()),
        None => CLIENT_IDLE_TIMEOUT,
    };
    if wait_dur.is_zero() {
        return Ok(0);
    }

    tokio::select! {
        biased;
        _ = drain.cancelled(), if buf.is_empty() => Ok(0),
        result = timeout(wait_dur, stream.read_buf(buf)) => match result {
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

fn try_parse_request(buf: &[u8], header_spans: &mut Vec<HeaderSpan>) -> ParseAttempt {
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut raw_headers);
    let header_len = match req.parse(buf) {
        Ok(httparse::Status::Partial) => return ParseAttempt::Partial,
        Ok(httparse::Status::Complete(len)) => len,
        Err(_) => return ParseAttempt::Delegate,
    };
    if req.version != Some(1) {
        return ParseAttempt::Delegate;
    }
    let (Some(method), Some(path)) = (req.method, req.path) else {
        return ParseAttempt::Delegate;
    };
    if method.eq_ignore_ascii_case("CONNECT") || !path.starts_with('/') {
        return ParseAttempt::Delegate;
    }

    let base = buf.as_ptr() as usize;
    let span_of = |slice: &[u8]| -> Span {
        let start = (slice.as_ptr() as usize - base) as u32;
        (start, start + slice.len() as u32)
    };

    header_spans.clear();
    let mut host_raw: Option<Span> = None;
    let mut host_slice: Span = (0, 0);
    let mut host_has_upper = false;
    let mut content_length: Option<usize> = None;
    let mut client_close = false;
    let mut custom_hop = [(0u32, 0u32); MAX_CUSTOM_HOP];
    let mut custom_hop_len = 0usize;

    for header in req.headers.iter() {
        let name = header.name.as_bytes();
        let value = header.value;
        // Reject invalid control chars in header values.
        if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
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
        while end > 0 && raw[end - 1] == b'.' {
            end -= 1;
        }
        if end == 0 {
            return None;
        }
        (0, end)
    };
    let has_upper = raw[host_start..host_end].iter().any(u8::is_ascii_uppercase);
    Some((host_start, host_end, has_upper))
}

fn validate_port_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 || !bytes.iter().all(u8::is_ascii_digit) {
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

fn format_upstream_request(
    out: &mut BytesMut,
    buf: &[u8],
    parsed: &ParsedRequest,
    header_spans: &[HeaderSpan],
    peer_ip: &str,
    secure: bool,
    header_up: &[HeaderOperation],
) {
    out.clear();
    out.extend_from_slice(slice(buf, parsed.method));
    out.extend_from_slice(b" ");
    out.extend_from_slice(slice(buf, parsed.path));
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let has_ops = !header_up.is_empty();
    for &(name_span, val_span) in header_spans {
        let name = slice(buf, name_span);
        if is_standard_hop_by_hop(name)
            || name.eq_ignore_ascii_case(b"x-forwarded-for")
            || name.eq_ignore_ascii_case(b"x-forwarded-host")
            || name.eq_ignore_ascii_case(b"x-forwarded-proto")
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
        out.extend_from_slice(if secure {
            b"x-forwarded-proto: https\r\n"
        } else {
            b"x-forwarded-proto: http\r\n"
        });
    }
    if !has_ops || !header_op_suppresses(header_up, b"x-forwarded-for") {
        out.extend_from_slice(b"x-forwarded-for: ");
        out.extend_from_slice(peer_ip.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if has_ops {
        for op in header_up {
            if let Some(value) = op.value() {
                out.extend_from_slice(op.name().as_str().as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(value.as_bytes());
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
) -> Result<ExchangeOutcome, BoxError> {
    let settings = proxy.settings();
    let connect_timeout = Duration::from_secs(settings.connect_timeout_secs.unwrap_or(10));
    let header_timeout = settings
        .response_header_timeout_secs
        .map(Duration::from_secs)
        .unwrap_or_else(|| server.request_timeout());
    let stream_idle_timeout = settings
        .stream_idle_timeout_secs
        .map(Duration::from_secs)
        .unwrap_or_else(|| server.request_timeout());
    let upstreams = proxy.upstreams();
    let start = match settings.lb_policy {
        ProxyPolicy::RoundRobin if upstreams.len() > 1 => proxy.next_upstream_index(),
        _ => 0,
    };
    let mut retries = if replayable { settings.lb_retries } else { 0 };
    let mut any_healthy = false;
    let mut last_error: Option<(&Upstream, io::Error)> = None;

    for upstream in upstreams[start..].iter().chain(&upstreams[..start]) {
        if !upstream.is_healthy() {
            continue;
        }
        any_healthy = true;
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
            replayable,
            is_head,
        )
        .await
        {
            Ok((up_stream, resp)) => {
                return relay_response(
                    downstream,
                    up_stream,
                    upstream_id,
                    pool,
                    held,
                    site.proxy_response_headers(),
                    proxy.header_down(),
                    up_read,
                    down_write,
                    header_spans,
                    resp,
                    stream_idle_timeout,
                    close_downstream,
                )
                .await;
            }
            Err(SendError::Timeout) => {
                write_error_response(
                    downstream,
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream request timed out\n",
                    close_downstream,
                )
                .await?;
                return Ok(if close_downstream {
                    ExchangeOutcome::CloseDownstream
                } else {
                    ExchangeOutcome::KeepAlive
                });
            }
            Err(SendError::Io(err)) => {
                last_error = Some((upstream, err));
                if retries == 0 {
                    break;
                }
                retries -= 1;
            }
        }
    }

    if let Some((upstream, err)) = last_error {
        warn!(upstream = %upstream.authority_str(), error = %err, "upstream request failed");
        write_error_response(
            downstream,
            StatusCode::BAD_GATEWAY,
            "upstream request failed\n",
            close_downstream,
        )
        .await?;
    } else if !any_healthy {
        write_error_response(
            downstream,
            StatusCode::SERVICE_UNAVAILABLE,
            "no healthy upstream available\n",
            close_downstream,
        )
        .await?;
    }
    Ok(if close_downstream {
        ExchangeOutcome::CloseDownstream
    } else {
        ExchangeOutcome::KeepAlive
    })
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
    custom_hop: [Span; MAX_CUSTOM_HOP],
    custom_hop_len: usize,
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
    header_timeout: Duration,
    replayable: bool,
    is_head: bool,
) -> Result<(TcpStream, ParsedResponse), SendError> {
    let mut deadline: Option<Instant> = None;

    // Acquire a reused socket (sticky first, then shared pool) or dial fresh.
    let mut reused = false;
    let mut up_stream = if let Some(h) = held.take() {
        if h.upstream_id == upstream_id {
            if replayable || is_socket_clean_idle(&h.stream) {
                reused = true;
                Some(h.stream)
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
        up_stream = if replayable {
            pool.take()
        } else {
            pool.take_verified()
        };
        if up_stream.is_some() {
            reused = true;
        }
    }

    loop {
        let mut stream = match up_stream.take() {
            Some(s) => s,
            None => {
                reused = false;
                let dl = *deadline.get_or_insert_with(|| Instant::now() + header_timeout);
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(SendError::Timeout);
                }
                let dial_timeout = connect_timeout.min(remaining);
                upstream
                    .fast_target()
                    .connect(dial_timeout)
                    .await
                    .map_err(|err| {
                        if err.kind() == io::ErrorKind::TimedOut && remaining <= connect_timeout {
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
                let dl = *deadline.get_or_insert_with(|| Instant::now() + header_timeout);
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(SendError::Timeout);
                }
                match timeout(remaining, stream.write_all(&req_bytes[n..])).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) if reused && replayable => {
                        let _ = err;
                        continue;
                    }
                    Ok(Err(err)) => return Err(SendError::Io(err)),
                    Err(_) => return Err(SendError::Timeout),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let dl = *deadline.get_or_insert_with(|| Instant::now() + header_timeout);
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(SendError::Timeout);
                }
                match timeout(remaining, stream.write_all(req_bytes)).await {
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
        let read_budget = match deadline {
            Some(dl) => dl.saturating_duration_since(Instant::now()),
            None => header_timeout,
        };
        if read_budget.is_zero() {
            return Err(SendError::Timeout);
        }
        match timeout(
            read_budget,
            read_upstream_response_headers(&mut stream, up_read, header_spans, is_head),
        )
        .await
        {
            Ok(Ok(resp)) => return Ok((stream, resp)),
            Ok(Err(ReadRespError::EarlyClosed(err))) if reused && replayable => {
                let _ = err;
                continue;
            }
            Ok(Err(ReadRespError::EarlyClosed(err))) | Ok(Err(ReadRespError::Io(err))) => {
                return Err(SendError::Io(err));
            }
            Err(_) => return Err(SendError::Timeout),
        }
    }
}

enum ReadRespError {
    EarlyClosed(io::Error),
    Io(io::Error),
}

async fn read_upstream_response_headers(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    header_spans: &mut Vec<HeaderSpan>,
    is_head: bool,
) -> Result<ParsedResponse, ReadRespError> {
    loop {
        if !buf.is_empty() {
            match parse_upstream_response(buf, header_spans, is_head) {
                RespParse::Complete(resp) => {
                    if (100..200).contains(&resp.status) {
                        if resp.status == 101 {
                            return Err(ReadRespError::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected upstream protocol switch",
                            )));
                        }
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
                if buf.is_empty()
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
            if buf.is_empty() {
                return Err(ReadRespError::EarlyClosed(err));
            }
            return Err(ReadRespError::Io(err));
        }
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
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut raw_headers);
    let header_len = match resp.parse(buf) {
        Ok(httparse::Status::Partial) => return RespParse::Partial,
        Ok(httparse::Status::Complete(len)) => len,
        Err(_) => return RespParse::Invalid("invalid upstream HTTP response"),
    };
    let (Some(version), Some(status)) = (resp.version, resp.code) else {
        return RespParse::Invalid("incomplete upstream HTTP status line");
    };
    let base = buf.as_ptr() as usize;
    let span_of = |slice: &[u8]| -> Span {
        let start = (slice.as_ptr() as usize - base) as u32;
        (start, start + slice.len() as u32)
    };
    let reason = resp.reason.map(|r| span_of(r.as_bytes())).unwrap_or((0, 0));

    header_spans.clear();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut custom_hop = [(0u32, 0u32); MAX_CUSTOM_HOP];
    let mut custom_hop_len = 0usize;

    for header in resp.headers.iter() {
        let name = header.name.as_bytes();
        let value = header.value;
        if name.eq_ignore_ascii_case(b"content-length") {
            let Some(cl) = parse_strict_content_length(value) else {
                return RespParse::Invalid("invalid upstream Content-Length");
            };
            if let Some(prev) = content_length
                && prev != cl
            {
                return RespParse::Invalid("conflicting upstream Content-Length");
            }
            content_length = Some(cl);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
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
        || matches!(body_mode, RespBodyMode::CloseDelimited);

    RespParse::Complete(ParsedResponse {
        header_len,
        status,
        reason,
        body_mode,
        upstream_close,
        custom_hop,
        custom_hop_len,
    })
}

fn format_downstream_response_headers(
    out: &mut BytesMut,
    buf: &[u8],
    resp: &ParsedResponse,
    header_spans: &[HeaderSpan],
    site_headers: &HeaderMap,
    header_down: &[HeaderOperation],
    close_downstream: bool,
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
    for &(name_span, val_span) in header_spans {
        let name = slice(buf, name_span);
        if is_standard_hop_by_hop(name) {
            continue;
        }
        if resp.custom_hop_len > 0
            && resp.custom_hop[..resp.custom_hop_len]
                .iter()
                .any(|&span| slice(buf, span).eq_ignore_ascii_case(name))
        {
            continue;
        }
        if has_site
            && let Ok(hdr_name) = http::HeaderName::from_bytes(name)
            && site_headers.contains_key(&hdr_name)
        {
            continue;
        }
        if has_down && header_op_suppresses(header_down, name) {
            continue;
        }
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(slice(buf, val_span));
        out.extend_from_slice(b"\r\n");
    }

    if has_site {
        for (name, value) in site_headers {
            if has_down && header_op_suppresses(header_down, name.as_str().as_bytes()) {
                continue;
            }
            out.extend_from_slice(name.as_str().as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    if has_down {
        for op in header_down {
            if let Some(value) = op.value() {
                out.extend_from_slice(op.name().as_str().as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
    }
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
    mut upstream: TcpStream,
    upstream_id: usize,
    pool: &Arc<RawTcpPool>,
    held: &mut Option<HeldUpstream>,
    site_headers: &HeaderMap,
    header_down: &[HeaderOperation],
    up_read: &mut BytesMut,
    down_write: &mut BytesMut,
    header_spans: &[HeaderSpan],
    resp: ParsedResponse,
    stream_idle_timeout: Duration,
    mut close_downstream: bool,
) -> Result<ExchangeOutcome, BoxError> {
    if matches!(resp.body_mode, RespBodyMode::CloseDelimited) {
        close_downstream = true;
    }
    format_downstream_response_headers(
        down_write,
        up_read,
        &resp,
        header_spans,
        site_headers,
        header_down,
        close_downstream,
    );
    up_read.advance(resp.header_len);

    match resp.body_mode {
        RespBodyMode::None => {
            write_all_flush(downstream, down_write).await?;
            if !resp.upstream_close && up_read.is_empty() {
                *held = Some(HeldUpstream {
                    upstream_id,
                    pool: pool.clone(),
                    stream: upstream,
                });
            }
        }
        RespBodyMode::ContentLength(total) => {
            let mut remaining = total;
            let avail = up_read.len().min(remaining);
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
                let n = timeout(stream_idle_timeout, upstream.read_buf(up_read))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream response body timed out")
                    })??;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upstream truncated response body",
                    )
                    .into());
                }
                let take = up_read.len().min(remaining);
                write_all_flush(downstream, &up_read[..take]).await?;
                up_read.advance(take);
                remaining -= take;
            }
            if !resp.upstream_close && up_read.is_empty() {
                *held = Some(HeldUpstream {
                    upstream_id,
                    pool: pool.clone(),
                    stream: upstream,
                });
            }
        }
        RespBodyMode::Chunked => {
            write_all_timed(downstream, down_write).await?;
            relay_chunked_body(&mut upstream, downstream, up_read, stream_idle_timeout).await?;
            if !resp.upstream_close && up_read.is_empty() {
                *held = Some(HeldUpstream {
                    upstream_id,
                    pool: pool.clone(),
                    stream: upstream,
                });
            }
        }
        RespBodyMode::CloseDelimited => {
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
                let n = timeout(stream_idle_timeout, upstream.read_buf(up_read))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream response body timed out")
                    })??;
                if n == 0 {
                    break;
                }
                write_all_flush(downstream, up_read).await?;
                up_read.clear();
            }
        }
    }

    Ok(if close_downstream {
        ExchangeOutcome::CloseDownstream
    } else {
        ExchangeOutcome::KeepAlive
    })
}

async fn relay_chunked_body<S: AsyncWrite + Unpin>(
    upstream: &mut TcpStream,
    downstream: &mut S,
    buf: &mut BytesMut,
    idle_timeout: Duration,
) -> Result<(), BoxError> {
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
        let hex_part = size_line.split(|&b| b == b';').next().unwrap_or(size_line);
        let hex_str = std::str::from_utf8(trim_ows(hex_part))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let chunk_size = usize::from_str_radix(hex_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;

        // Forward the chunk-size line verbatim.
        write_all_timed(downstream, &buf[..line_end + 2]).await?;
        buf.advance(line_end + 2);

        if chunk_size == 0 {
            // Forward optional trailers until terminating empty line (\r\n).
            loop {
                let trailer_end = loop {
                    if let Some(pos) = find_crlf(buf) {
                        break pos;
                    }
                    if buf.len() >= 64 * 1024 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk trailers too large",
                        )
                        .into());
                    }
                    read_chunk_bytes(upstream, buf, idle_timeout).await?;
                };
                write_all_timed(downstream, &buf[..trailer_end + 2]).await?;
                buf.advance(trailer_end + 2);
                if trailer_end == 0 {
                    flush_timed(downstream).await?;
                    return Ok(());
                }
            }
        }

        // Stream chunk payload + trailing \r\n.
        let mut remaining = chunk_size + 2;
        while remaining > 0 {
            if buf.is_empty() {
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
            write_all_flush(downstream, &buf[..take]).await?;
            buf.advance(take);
            remaining -= take;
        }
    }
}

async fn read_chunk_bytes(
    upstream: &mut TcpStream,
    buf: &mut BytesMut,
    idle_timeout: Duration,
) -> Result<(), BoxError> {
    let n = timeout(idle_timeout, upstream.read_buf(buf))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "upstream chunked body timed out")
        })??;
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
    close: bool,
) -> io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("");
    let conn = if close { "connection: close\r\n" } else { "" };
    let msg = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\n{}\r\n{}",
        status.as_u16(),
        reason,
        body.len(),
        conn,
        body
    );
    write_all_flush(downstream, msg.as_bytes()).await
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
        assert_eq!(parse_fast_host_span(b"example.com:99999"), None);
        assert_eq!(parse_fast_host_span(b"example.com:"), None);
    }

    #[test]
    fn strict_request_parser_delegates_smuggling_upgrades_and_multiple_hosts() {
        let mut spans = Vec::new();
        // Duplicate Host -> delegate
        let dup = b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n";
        assert!(matches!(
            try_parse_request(dup, &mut spans),
            ParseAttempt::Delegate
        ));

        // TE + CL -> delegate
        let te_cl = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            try_parse_request(te_cl, &mut spans),
            ParseAttempt::Delegate
        ));

        // Upgrade -> delegate
        let ws = b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert!(matches!(
            try_parse_request(ws, &mut spans),
            ParseAttempt::Delegate
        ));

        // Absolute-form URI -> delegate
        let abs = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert!(matches!(
            try_parse_request(abs, &mut spans),
            ParseAttempt::Delegate
        ));

        // Clean GET -> Complete
        let ok = b"GET /sample HTTP/1.1\r\nHost: localhost:8080\r\n\r\n";
        match try_parse_request(ok, &mut spans) {
            ParseAttempt::Complete(p) => {
                assert_eq!(p.host_normalized(ok).as_deref(), Some("localhost"));
                assert_eq!(p.content_length, 0);
                assert!(!p.client_close);
            }
            _ => panic!("expected Complete"),
        }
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
}
