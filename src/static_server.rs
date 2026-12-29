use std::{
    cell::{Cell, RefCell},
    fs::File,
    io,
    net::{Ipv6Addr, SocketAddr},
    ops::Range,
    os::fd::AsRawFd,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, BytesMut};
use http::{HeaderMap, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};

use crate::{
    server::{BoxError, Server},
    static_files::{CachedFile, FileReply, REQUEST_CONDITIONS, StaticError, StaticFiles},
    stream::BufferedStream,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
const DRAIN_LIMIT: usize = 64 * 1024;
const INITIAL_BUFFER_CAPACITY: usize = 4 * 1024;
const SHRINK_BUFFER_THRESHOLD: usize = 16 * 1024;
const SENDFILE_CHUNK: libc::off_t = 2 * 1024 * 1024;
const MIN_TRANSFER_RATE_BPS: u64 = 4096;
const INLINE_SCRATCH_LIMIT: usize = 18 * 1024;
const MAX_LEADING_EMPTY_LINES: usize = 8;

// RFC 3986 origin-form URI characters allowed on the fast path:
// unreserved / pct-encoded / sub-delims / ":" / "@" / "/" / "?"
const VALID_TARGET_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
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
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
            );
        i += 1;
    }
    table
};

// RFC 3986 reg-name host characters allowed in Host header on the fast path.
const VALID_HOST_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        i += 1;
    }
    table
};

#[cfg(test)]
async fn serve_connection(
    stream: TcpStream,
    server: Arc<Server>,
    peer: SocketAddr,
) -> Result<(), BoxError> {
    serve_connection_with_drain(stream, server, peer, crate::runtime::Connections::default()).await
}

pub async fn serve_connection_with_drain(
    stream: TcpStream,
    server: Arc<Server>,
    peer: SocketAddr,
    connections: crate::runtime::Connections,
) -> Result<(), BoxError> {
    let mut stream = stream;
    let mut buffer = BytesMut::with_capacity(INITIAL_BUFFER_CAPACITY);
    let mut sync_iters: u32 = 0;
    let mut first_turn = true;
    let mut requests_served: u64 = 0;
    let max_header_size = server.max_header_size();
    let max_request_line_size = server.max_request_line_size();
    let client_header_timeout = server.client_header_timeout();
    let keepalive_timeout = server.keepalive_timeout();
    let mut last_hit: Option<(String, String, Arc<StaticFiles>, Arc<CachedFile>)> = None;
    loop {
        if buffer.is_empty() {
            if buffer.capacity() > SHRINK_BUFFER_THRESHOLD {
                buffer = BytesMut::with_capacity(INITIAL_BUFFER_CAPACITY);
            }
            if connections.drain.is_cancelled() || connections.h2_drain.is_cancelled() {
                return Ok(());
            }
        }
        let wait_timeout = if requests_served == 0 {
            client_header_timeout
        } else {
            keepalive_timeout
        };
        let read = if !buffer.is_empty() {
            sync_iters += 1;
            read_request_buffered(
                &mut stream,
                &mut buffer,
                max_header_size,
                max_request_line_size,
                client_header_timeout,
                None,
            )
            .await?
        } else if first_turn {
            first_turn = false;
            match stream.try_read_buf(&mut buffer) {
                Ok(0) => ReadRequest::Closed,
                Ok(_) => {
                    sync_iters += 1;
                    read_request_buffered(
                        &mut stream,
                        &mut buffer,
                        max_header_size,
                        max_request_line_size,
                        client_header_timeout,
                        None,
                    )
                    .await?
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    sync_iters = 0;
                    tokio::select! {
                        biased;
                        _ = connections.drain.cancelled() => return Ok(()),
                        _ = connections.h2_drain.cancelled() => return Ok(()),
                        result = read_request(
                            &mut stream,
                            &mut buffer,
                            max_header_size,
                            max_request_line_size,
                            wait_timeout,
                            client_header_timeout,
                            requests_served == 0,
                        ) => result?,
                    }
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            sync_iters = 0;
            tokio::select! {
                biased;
                _ = connections.drain.cancelled() => return Ok(()),
                _ = connections.h2_drain.cancelled() => return Ok(()),
                result = read_request(
                    &mut stream,
                    &mut buffer,
                    max_header_size,
                    max_request_line_size,
                    wait_timeout,
                    client_header_timeout,
                    requests_served == 0,
                ) => result?,
            }
        };
        let request = match read {
            ReadRequest::Closed => return Ok(()),
            ReadRequest::Delegate => None,
            ReadRequest::Parsed(request) => Some(request),
        };
        let conn_hit = request.as_ref().and_then(|req| {
            let host = req.host(&buffer);
            let path = req.path(&buffer);
            let (ch, cp, cf, cfile) = last_hit.as_ref()?;
            if ch == host && cp == path && cf.is_fresh_cached(cfile) {
                Some(())
            } else {
                None
            }
        });
        let static_target = if conn_hit.is_some() {
            last_hit.as_ref().map(|(_, _, cf, _)| cf)
        } else {
            request.as_ref().and_then(|req| {
                let host = req.host(&buffer);
                let path = req.path(&buffer);
                server.static_site(host, path)
            })
        };
        let (Some(request), Some(files)) = (request, static_target) else {
            let stream = BufferedStream::new(buffer.freeze(), stream);
            return super::server::serve_connection_with_drain(
                stream,
                server,
                peer,
                false,
                connections,
            )
            .await;
        };

        let req_started = Instant::now();
        let req_bytes_in = request.consumed as u64;
        let close = request.close
            || request.has_body
            || connections.drain.is_cancelled()
            || connections.h2_drain.is_cancelled();
        if request.method == StaticMethod::Other {
            let site_metrics = files.site_metrics.as_deref();
            let _site_active = site_metrics.map(crate::metrics::SiteMetrics::track_active);
            buffer.advance(request.consumed);
            let bytes_out = write_error(
                &mut stream,
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed\n",
                false,
                close,
                Some("Allow: GET, HEAD\r\n"),
            )
            .await?;
            record_static_exchange(
                site_metrics,
                req_bytes_in,
                bytes_out,
                StatusCode::METHOD_NOT_ALLOWED.as_u16(),
                req_started.elapsed(),
            );
            drop(_site_active);
            if close {
                if request.has_body {
                    graceful_close_after_body(&mut stream, &mut buffer).await;
                }
                return Ok(());
            }
            requests_served = requests_served.saturating_add(1);
            continue;
        }
        if request.has_body {
            let site_metrics = files.site_metrics.as_deref();
            let _site_active = site_metrics.map(crate::metrics::SiteMetrics::track_active);
            buffer.advance(request.consumed);
            let bytes_out = write_error(
                &mut stream,
                StatusCode::BAD_REQUEST,
                "request body is not supported for static files\n",
                request.method == StaticMethod::Head,
                true,
                None,
            )
            .await?;
            record_static_exchange(
                site_metrics,
                req_bytes_in,
                bytes_out,
                StatusCode::BAD_REQUEST.as_u16(),
                req_started.elapsed(),
            );
            drop(_site_active);
            graceful_close_after_body(&mut stream, &mut buffer).await;
            return Ok(());
        }

        let head = request.method == StaticMethod::Head;
        if conn_hit.is_some() {
            crate::metrics::global()
                .total_static_hits
                .fetch_add(1, Ordering::Relaxed);
            let (_, _, cf, cfile) = last_hit.as_ref().expect("conn_hit checked");
            let site_metrics = cf.site_metrics.as_deref();
            let _site_active = site_metrics.map(crate::metrics::SiteMetrics::track_active);
            let query = if cfile.redirect_location().is_some() {
                request.query(&buffer).map(str::to_owned)
            } else {
                None
            };
            buffer.advance(request.consumed);
            let mut force_close = close;
            let (status_u16, bytes_out) = if let Some(location) = cfile.redirect_location() {
                let written = send_redirect(
                    &mut stream,
                    location,
                    query.as_deref(),
                    &cf.response_headers,
                    close,
                )
                .await?;
                (StatusCode::MOVED_PERMANENTLY.as_u16(), written)
            } else {
                let (fc, status, written) = send_file(
                    &mut stream,
                    cf,
                    cfile,
                    request.conditions.as_ref(),
                    head,
                    close,
                )
                .await?;
                if fc {
                    force_close = true;
                }
                (status, written)
            };
            record_static_exchange(
                site_metrics,
                req_bytes_in,
                bytes_out,
                status_u16,
                req_started.elapsed(),
            );
            drop(_site_active);
            if force_close {
                return Ok(());
            }
            requests_served = requests_served.saturating_add(1);
            if sync_iters >= 32 {
                sync_iters = 0;
                tokio::task::consume_budget().await;
            }
            continue;
        }

        let files = Arc::clone(files);
        let site_metrics = files.site_metrics.as_deref();
        let _site_active = site_metrics.map(crate::metrics::SiteMetrics::track_active);
        let host_for_cache = request.host(&buffer);
        let path = request.path(&buffer);
        let resolved = if let Some(cached) = files.resolve_cached(path) {
            Ok(cached)
        } else {
            sync_iters = 0;
            files.resolve(path).await
        };
        if let Ok(ref file) = resolved
            && !path.contains('%')
            && files.is_fresh_cached(file)
        {
            last_hit = Some((
                host_for_cache.to_owned(),
                path.to_owned(),
                Arc::clone(&files),
                Arc::clone(file),
            ));
        }
        let query = if let Ok(ref file) = resolved
            && file.redirect_location().is_some()
        {
            request.query(&buffer).map(str::to_owned)
        } else {
            None
        };
        buffer.advance(request.consumed);

        let mut force_close = close;
        match resolved {
            Ok(file) => {
                let (status_u16, bytes_out) = if let Some(location) = file.redirect_location() {
                    let written = send_redirect(
                        &mut stream,
                        location,
                        query.as_deref(),
                        &files.response_headers,
                        close,
                    )
                    .await?;
                    (StatusCode::MOVED_PERMANENTLY.as_u16(), written)
                } else {
                    let (fc, status, written) = send_file(
                        &mut stream,
                        &files,
                        &file,
                        request.conditions.as_ref(),
                        head,
                        close,
                    )
                    .await?;
                    if fc {
                        force_close = true;
                    }
                    (status, written)
                };
                record_static_exchange(
                    site_metrics,
                    req_bytes_in,
                    bytes_out,
                    status_u16,
                    req_started.elapsed(),
                );
            }
            Err(error) => {
                let keep_open =
                    !close && matches!(error, StaticError::NotFound | StaticError::Forbidden);
                let err_status = error.status();
                let bytes_out = write_error(
                    &mut stream,
                    err_status,
                    error.message(),
                    head,
                    !keep_open,
                    None,
                )
                .await?;
                record_static_exchange(
                    site_metrics,
                    req_bytes_in,
                    bytes_out,
                    err_status.as_u16(),
                    req_started.elapsed(),
                );
                if !keep_open {
                    return Ok(());
                }
            }
        }
        drop(_site_active);
        if force_close {
            return Ok(());
        }
        requests_served = requests_served.saturating_add(1);
        if sync_iters >= 32 {
            sync_iters = 0;
            tokio::task::consume_budget().await;
        }
    }
}

async fn graceful_close_after_body(stream: &mut TcpStream, buffer: &mut BytesMut) {
    let _ = timeout(DRAIN_TIMEOUT, stream.shutdown()).await;
    let mut drained = buffer.len();
    buffer.clear();
    let mut scratch = [0_u8; 4096];
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    while drained < DRAIN_LIMIT {
        match timeout_at(deadline, stream.read(&mut scratch)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(count)) => drained += count,
        }
    }
}

#[derive(PartialEq, Eq)]
enum StaticMethod {
    Get,
    Head,
    Other,
}

enum ParsedHost {
    Slice(Range<usize>),
    Owned(String),
}

struct RequestHead {
    method: StaticMethod,
    path_range: Range<usize>,
    query_range: Option<Range<usize>>,
    host: Option<ParsedHost>,
    close: bool,
    has_body: bool,
    conditions: Option<HeaderMap>,
    consumed: usize,
}

impl RequestHead {
    fn path<'a>(&self, buffer: &'a [u8]) -> &'a str {
        std::str::from_utf8(&buffer[self.path_range.clone()]).unwrap_or("/")
    }

    fn query<'a>(&self, buffer: &'a [u8]) -> Option<&'a str> {
        self.query_range
            .as_ref()
            .and_then(|range| std::str::from_utf8(&buffer[range.clone()]).ok())
    }

    fn host<'a>(&'a self, buffer: &'a [u8]) -> &'a str {
        match self.host.as_ref() {
            Some(ParsedHost::Slice(range)) => {
                std::str::from_utf8(&buffer[range.clone()]).unwrap_or_default()
            }
            Some(ParsedHost::Owned(value)) => value.as_str(),
            None => "",
        }
    }
}

enum ReadRequest {
    Closed,
    Delegate,
    Parsed(RequestHead),
}

#[inline]
fn has_bare_lf(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
}

#[inline]
fn is_static_http_token_byte(b: u8) -> bool {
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
}

#[inline]
fn has_invalid_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn check_static_first_line(buf: &[u8], limit: Option<usize>) -> Option<(StatusCode, bool)> {
    let lf_pos = buf.iter().position(|&b| b == b'\n');
    let is_head = buf.starts_with(b"HEAD ");
    if let Some(pos) = lf_pos {
        if pos == 0 || buf[pos - 1] != b'\r' {
            return Some((StatusCode::BAD_REQUEST, is_head));
        }
        if let Some(limit) = limit
            && pos + 1 > limit
        {
            let line = &buf[..pos - 1];
            if has_invalid_ctl(line) {
                return Some((StatusCode::BAD_REQUEST, is_head));
            }
            let mut parts = line.split(|&b| b == b' ');
            let (Some(method), Some(target), Some(version), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Some((StatusCode::BAD_REQUEST, is_head));
            };
            if method.is_empty()
                || !method.iter().all(|&b| is_static_http_token_byte(b))
                || target.is_empty()
                || !(version == b"HTTP/1.1" || version == b"HTTP/1.0")
            {
                return Some((StatusCode::BAD_REQUEST, is_head));
            }
            return Some((StatusCode::URI_TOO_LONG, is_head));
        }
        None
    } else if let Some(limit) = limit
        && buf.len() > limit
    {
        if has_invalid_ctl(buf) {
            return Some((StatusCode::BAD_REQUEST, is_head));
        }
        if let Some(sp) = buf.iter().position(|&b| b == b' ') {
            let method = &buf[..sp];
            if !method.is_empty() && method.iter().all(|&b| is_static_http_token_byte(b)) {
                return Some((StatusCode::URI_TOO_LONG, is_head));
            }
        }
        Some((StatusCode::BAD_REQUEST, is_head))
    } else {
        None
    }
}

async fn reject_static_request(
    stream: &mut TcpStream,
    buffer: &mut BytesMut,
    status: StatusCode,
    message: &str,
    head: bool,
) -> Result<ReadRequest, BoxError> {
    let in_bytes = buffer.len() as u64;
    let out_bytes = write_error(stream, status, message, head, true, None).await?;
    let g = crate::metrics::global();
    g.total_http_bytes_in.fetch_add(in_bytes, Ordering::Relaxed);
    g.total_http_bytes_out
        .fetch_add(out_bytes, Ordering::Relaxed);
    graceful_close_after_body(stream, buffer).await;
    Ok(ReadRequest::Closed)
}

async fn read_request(
    stream: &mut TcpStream,
    buffer: &mut BytesMut,
    max_size: usize,
    max_request_line_size: Option<usize>,
    wait_timeout: Option<Duration>,
    header_timeout: Option<Duration>,
    is_first_request: bool,
) -> Result<ReadRequest, BoxError> {
    let mut initial_deadline = None;
    if buffer.is_empty() {
        match wait_timeout {
            Some(dur) => {
                let dl = Instant::now() + dur;
                if is_first_request {
                    initial_deadline = Some(dl);
                }
                match timeout_at(dl, stream.read_buf(buffer)).await {
                    Ok(Ok(0)) | Err(_) => return Ok(ReadRequest::Closed),
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => return Err(error.into()),
                }
            }
            None => match stream.read_buf(buffer).await {
                Ok(0) => return Ok(ReadRequest::Closed),
                Ok(_) => {}
                Err(error) => return Err(error.into()),
            },
        }
    }
    read_request_buffered(
        stream,
        buffer,
        max_size,
        max_request_line_size,
        header_timeout,
        initial_deadline,
    )
    .await
}

async fn read_request_buffered(
    stream: &mut TcpStream,
    buffer: &mut BytesMut,
    max_size: usize,
    max_request_line_size: Option<usize>,
    header_timeout: Option<Duration>,
    initial_deadline: Option<Instant>,
) -> Result<ReadRequest, BoxError> {
    let mut deadline = initial_deadline;
    let mut skipped_empty_lines = 0usize;
    loop {
        while skipped_empty_lines < MAX_LEADING_EMPTY_LINES && buffer.starts_with(b"\r\n") {
            buffer.advance(2);
            skipped_empty_lines += 1;
        }
        if skipped_empty_lines >= MAX_LEADING_EMPTY_LINES && buffer.starts_with(b"\r\n") {
            return reject_static_request(
                stream,
                buffer,
                StatusCode::BAD_REQUEST,
                "bad request\n",
                false,
            )
            .await;
        }
        if !buffer.is_empty() {
            if let Some((status, is_head)) = check_static_first_line(buffer, max_request_line_size)
            {
                let msg = if status == StatusCode::URI_TOO_LONG {
                    "request URI too large\n"
                } else {
                    "bad request\n"
                };
                return reject_static_request(stream, buffer, status, msg, is_head).await;
            }
            match parse_request(buffer) {
                Ok(Some(request)) => {
                    if has_bare_lf(&buffer[..request.consumed]) {
                        return reject_static_request(
                            stream,
                            buffer,
                            StatusCode::BAD_REQUEST,
                            "bad request\n",
                            request.method == StaticMethod::Head,
                        )
                        .await;
                    }
                    if request.consumed <= max_size {
                        return Ok(ReadRequest::Parsed(request));
                    }
                    return reject_static_request(
                        stream,
                        buffer,
                        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        "request headers too large\n",
                        request.method == StaticMethod::Head,
                    )
                    .await;
                }
                Ok(None) => {
                    if has_bare_lf(buffer) {
                        return reject_static_request(
                            stream,
                            buffer,
                            StatusCode::BAD_REQUEST,
                            "bad request\n",
                            buffer.starts_with(b"HEAD "),
                        )
                        .await;
                    }
                    if buffer.len() >= max_size {
                        return reject_static_request(
                            stream,
                            buffer,
                            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                            "request headers too large\n",
                            buffer.starts_with(b"HEAD "),
                        )
                        .await;
                    }
                }
                Err(_) => {
                    let head_scan_end = buffer
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map_or(buffer.len(), |pos| pos + 4);
                    if has_bare_lf(&buffer[..head_scan_end]) {
                        return reject_static_request(
                            stream,
                            buffer,
                            StatusCode::BAD_REQUEST,
                            "bad request\n",
                            buffer.starts_with(b"HEAD "),
                        )
                        .await;
                    }
                    return Ok(ReadRequest::Delegate);
                }
            }
        }
        match header_timeout {
            Some(hdr_dur) => {
                let step_deadline = *deadline.get_or_insert_with(|| Instant::now() + hdr_dur);
                match timeout_at(step_deadline, stream.read_buf(buffer)).await {
                    Ok(Ok(0)) => return Ok(ReadRequest::Closed),
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => return Err(error.into()),
                    Err(_) => {
                        if buffer.is_empty() {
                            return Ok(ReadRequest::Closed);
                        }
                        let in_bytes = buffer.len() as u64;
                        if let Ok(out_bytes) = write_error(
                            stream,
                            StatusCode::REQUEST_TIMEOUT,
                            "request timeout\n",
                            buffer.starts_with(b"HEAD "),
                            true,
                            None,
                        )
                        .await
                        {
                            let g = crate::metrics::global();
                            g.total_http_bytes_in.fetch_add(in_bytes, Ordering::Relaxed);
                            g.total_http_bytes_out
                                .fetch_add(out_bytes, Ordering::Relaxed);
                        }
                        return Ok(ReadRequest::Closed);
                    }
                }
            }
            None => match stream.read_buf(buffer).await {
                Ok(0) => return Ok(ReadRequest::Closed),
                Ok(_) => {}
                Err(error) => return Err(error.into()),
            },
        }
    }
}

fn parse_request(buffer: &[u8]) -> Result<Option<RequestHead>, BoxError> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(buffer)? {
        httparse::Status::Partial => Ok(None),
        httparse::Status::Complete(consumed) => {
            let method = request
                .method
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?;
            let raw_target = request
                .path
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP URI"))?;
            // Fast path only handles origin-form request targets starting with '/' (not '//').
            // Absolute-form, authority-form, and asterisk-form delegate to Hyper for strict RFC handling.
            let (path_str, query_str) = parse_origin_target(raw_target)?;
            let base = buffer.as_ptr() as usize;
            let target_start = (raw_target.as_ptr() as usize)
                .checked_sub(base)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid target slice")
                })?;
            let path_range = target_start..(target_start + path_str.len());
            let query_range = query_str.map(|_| {
                let q_start = target_start + path_str.len() + 1;
                let q_end = target_start + raw_target.len();
                q_start..q_end
            });

            let minor = request.version.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing HTTP version")
            })?;
            let mut host: Option<ParsedHost> = None;
            let mut connection_close = false;
            let mut keep_alive = minor != 0;
            let mut has_body = false;
            let mut seen_content_length = false;
            let mut conditions: Option<HeaderMap> = None;
            for header in request.headers {
                if header.name.eq_ignore_ascii_case("host") {
                    if host.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "multiple Host headers",
                        )
                        .into());
                    }
                    let raw = std::str::from_utf8(header.value)?;
                    host = Some(parse_host_header(buffer, header.value, raw)?);
                } else if header.name.eq_ignore_ascii_case("connection") {
                    for token in std::str::from_utf8(header.value)?.split(',').map(str::trim) {
                        if token.eq_ignore_ascii_case("close") {
                            connection_close = true;
                        }
                        if token.eq_ignore_ascii_case("keep-alive") {
                            keep_alive = true;
                        }
                    }
                } else if header.name.eq_ignore_ascii_case("content-length") {
                    if seen_content_length {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "duplicate Content-Length header",
                        )
                        .into());
                    }
                    seen_content_length = true;
                    if header.value.is_empty() || !header.value.iter().all(u8::is_ascii_digit) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Content-Length header",
                        )
                        .into());
                    }
                    let length = std::str::from_utf8(header.value)?.parse::<u64>()?;
                    has_body |= length != 0;
                } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
                    has_body = true;
                } else if header.name.eq_ignore_ascii_case("expect") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Expect header delegates to Hyper",
                    )
                    .into());
                } else if matches!(
                    header.name.as_bytes().first(),
                    Some(b'i' | b'I' | b'r' | b'R')
                ) && let Some(name) = REQUEST_CONDITIONS
                    .iter()
                    .find(|name| name.as_str().eq_ignore_ascii_case(header.name))
                    && let Ok(value) = http::HeaderValue::from_bytes(header.value)
                {
                    conditions
                        .get_or_insert_with(HeaderMap::new)
                        .append(name, value);
                }
            }
            if minor == 1 && host.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 request without Host",
                )
                .into());
            }
            let result = RequestHead {
                method: match method {
                    "GET" => StaticMethod::Get,
                    "HEAD" => StaticMethod::Head,
                    _ => StaticMethod::Other,
                },
                path_range,
                query_range,
                host,
                close: connection_close || !keep_alive,
                has_body,
                conditions,
                consumed,
            };
            Ok(Some(result))
        }
    }
}

fn parse_origin_target(raw: &str) -> io::Result<(&str, Option<&str>)> {
    let bytes = raw.as_bytes();
    if bytes.first() != Some(&b'/') || bytes.get(1) == Some(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-origin-form request target",
        ));
    }
    let mut query_pos = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if !VALID_TARGET_BYTE[b as usize] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid URI character",
            ));
        }
        if b == b'?' && query_pos.is_none() {
            query_pos = Some(idx);
        }
    }
    match query_pos {
        Some(q) => Ok((&raw[..q], Some(&raw[q + 1..]))),
        None => Ok((raw, None)),
    }
}

fn parse_host_header(buffer: &[u8], raw_bytes: &[u8], raw: &str) -> io::Result<ParsedHost> {
    let host = validate_host_authority(raw)?;
    if !host.bytes().any(|b| b.is_ascii_uppercase()) {
        let base = buffer.as_ptr() as usize;
        if let Some(start) = (raw_bytes.as_ptr() as usize).checked_sub(base)
            && start + host.len() <= buffer.len()
        {
            return Ok(ParsedHost::Slice(start..start + host.len()));
        }
    }
    Ok(ParsedHost::Owned(host.to_ascii_lowercase()))
}

fn validate_port(port: &str) -> io::Result<()> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Host port",
        ));
    }
    Ok(())
}

fn validate_host_authority(raw: &str) -> io::Result<&str> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Host header",
        ));
    }
    if bytes[0] == b'[' {
        let end = bytes
            .iter()
            .position(|&b| b == b']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid IPv6 Host"))?;
        if end <= 1 || raw[1..end].parse::<Ipv6Addr>().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IPv6 Host",
            ));
        }
        let rest = &raw[end + 1..];
        if !rest.is_empty() {
            let Some(port) = rest.strip_prefix(':') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid characters after IPv6 Host",
                ));
            };
            validate_port(port)?;
        }
        return Ok(&raw[..=end]);
    }
    let mut colon = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            if colon.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Host header",
                ));
            }
            colon = Some(idx);
            break;
        }
        if !VALID_HOST_BYTE[b as usize] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Host header",
            ));
        }
    }
    let host_part = if let Some(idx) = colon {
        validate_port(&raw[idx + 1..])?;
        &raw[..idx]
    } else {
        raw
    };
    let host = host_part.trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty Host"));
    }
    Ok(host)
}

fn current_http_date() -> [u8; 37] {
    thread_local! {
        static DATE_CACHE: Cell<(u64, [u8; 37])> = const { Cell::new((0, *b"Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n")) };
    }
    let now = SystemTime::now();
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    DATE_CACHE.with(|cache| {
        let (cached_secs, cached_buf) = cache.get();
        if cached_secs == secs && secs != 0 {
            return cached_buf;
        }
        let mut buf = *b"Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n";
        let formatted = httpdate::fmt_http_date(now);
        if formatted.len() == 29 {
            buf[6..35].copy_from_slice(formatted.as_bytes());
        }
        cache.set((secs, buf));
        buf
    })
}

const MAX_TRANSFER_TIMEOUT_SECS: u64 = 7 * 86_400;

fn transfer_timeout(len: u64) -> Duration {
    Duration::from_secs(
        (len / MIN_TRANSFER_RATE_BPS)
            .saturating_add(WRITE_TIMEOUT.as_secs())
            .min(MAX_TRANSFER_TIMEOUT_SECS),
    )
}

async fn write_all_timeout(
    stream: &mut TcpStream,
    mut data: &[u8],
    transfer_budget: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + transfer_budget;
    while !data.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response write timed out",
            ));
        }
        let step_deadline = (now + WRITE_TIMEOUT).min(deadline);
        let written = timeout_at(step_deadline, stream.write(data))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response write timed out"))??;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write response",
            ));
        }
        data = &data[written..];
    }
    Ok(())
}

async fn write_inline_buffered(
    stream: &mut TcpStream,
    parts: &[&[u8]],
    transfer_budget: Duration,
) -> io::Result<()> {
    thread_local! {
        static INLINE_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4 * 1024));
    }
    let total: usize = parts.iter().map(|part| part.len()).sum();
    if total == 0 {
        return Ok(());
    }
    if total > INLINE_SCRATCH_LIMIT {
        for chunk in parts.chunks(4) {
            let mut slices = [b"".as_slice(); 4];
            slices[..chunk.len()].copy_from_slice(chunk);
            write_all_vectored(stream, &mut slices[..chunk.len()], transfer_budget).await?;
        }
        return Ok(());
    }
    // Single-syscall write(2) fast path using thread-local L1-hot scratch buffer.
    let remainder = INLINE_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.reserve(total);
        for part in parts {
            buf.extend_from_slice(part);
        }
        match stream.try_write(&buf) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write response",
            )),
            Ok(n) if n == total => Ok(None),
            Ok(n) => Ok(Some(buf[n..].to_vec())),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(Some(buf.clone()))
            }
            Err(error) => Err(error),
        }
    })?;
    if let Some(remaining) = remainder {
        write_all_timeout(stream, &remaining, transfer_budget).await?;
    }
    Ok(())
}

async fn write_all_vectored(
    stream: &mut TcpStream,
    slices: &mut [&[u8]],
    transfer_budget: Duration,
) -> io::Result<()> {
    let mut start_idx = 0;
    while start_idx < slices.len() && slices[start_idx].is_empty() {
        start_idx += 1;
    }
    if start_idx >= slices.len() {
        return Ok(());
    }
    // Fast path: attempt a single non-blocking writev before touching Instant::now() or timers.
    let mut iov = [io::IoSlice::new(&[]); 4];
    let count = (slices.len() - start_idx).min(iov.len());
    for i in 0..count {
        iov[i] = io::IoSlice::new(slices[start_idx + i]);
    }
    match stream.try_write_vectored(&iov[..count]) {
        Ok(0) => {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write response",
            ));
        }
        Ok(mut remaining) => {
            while remaining > 0 && start_idx < slices.len() {
                let len = slices[start_idx].len();
                if remaining >= len {
                    remaining -= len;
                    start_idx += 1;
                } else {
                    slices[start_idx] = &slices[start_idx][remaining..];
                    remaining = 0;
                }
            }
            while start_idx < slices.len() && slices[start_idx].is_empty() {
                start_idx += 1;
            }
            if start_idx >= slices.len() {
                return Ok(());
            }
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) => {}
        Err(error) => return Err(error),
    }

    let deadline = Instant::now() + transfer_budget;
    while start_idx < slices.len() {
        while start_idx < slices.len() && slices[start_idx].is_empty() {
            start_idx += 1;
        }
        if start_idx >= slices.len() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response write timed out",
            ));
        }
        let step_deadline = (now + WRITE_TIMEOUT).min(deadline);
        let count = (slices.len() - start_idx).min(iov.len());
        for i in 0..count {
            iov[i] = io::IoSlice::new(slices[start_idx + i]);
        }
        let written = timeout_at(step_deadline, stream.write_vectored(&iov[..count]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response write timed out"))??;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write response",
            ));
        }
        let mut remaining = written;
        while remaining > 0 && start_idx < slices.len() {
            let len = slices[start_idx].len();
            if remaining >= len {
                remaining -= len;
                start_idx += 1;
            } else {
                slices[start_idx] = &slices[start_idx][remaining..];
                remaining = 0;
            }
        }
    }
    Ok(())
}

#[inline]
fn record_static_exchange(
    site_metrics: Option<&crate::metrics::SiteMetrics>,
    bytes_in: u64,
    bytes_out: u64,
    status: u16,
    elapsed: Duration,
) {
    if let Some(sm) = site_metrics {
        sm.record_bytes_in(bytes_in);
        sm.record_bytes_out(bytes_out);
        sm.record_request_complete(status, elapsed);
    } else {
        let g = crate::metrics::global();
        if bytes_in > 0 {
            g.total_http_bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        }
        if bytes_out > 0 {
            g.total_http_bytes_out
                .fetch_add(bytes_out, Ordering::Relaxed);
        }
    }
}

async fn write_error(
    stream: &mut TcpStream,
    status: StatusCode,
    message: &str,
    head: bool,
    close: bool,
    extra_line: Option<&str>,
) -> Result<u64, BoxError> {
    let date = current_http_date();
    let header = response_header(
        status,
        message.len() as u64,
        Some("text/plain; charset=utf-8"),
        None,
        close,
        &date,
        extra_line,
    );
    let written = if head || message.is_empty() {
        write_inline_buffered(stream, &[header.as_bytes()], WRITE_TIMEOUT).await?;
        header.len() as u64
    } else {
        write_inline_buffered(
            stream,
            &[header.as_bytes(), message.as_bytes()],
            WRITE_TIMEOUT,
        )
        .await?;
        (header.len() + message.len()) as u64
    };
    crate::metrics::global().record_http_status(status.as_u16());
    Ok(written)
}

async fn send_redirect(
    stream: &mut TcpStream,
    location: &str,
    query: Option<&str>,
    extra: &HeaderMap,
    close: bool,
) -> Result<u64, BoxError> {
    use std::fmt::Write;
    let date = current_http_date();
    let mut header = String::with_capacity(256);
    header.push_str("HTTP/1.1 301 Moved Permanently\r\n");
    write!(header, "Location: {location}").expect("write to string");
    if let Some(q) = query
        && !q.is_empty()
        && !q.bytes().any(|b| matches!(b, b'\r' | b'\n'))
    {
        write!(header, "?{q}").expect("write to string");
    }
    header.push_str("\r\nContent-Length: 0\r\n");
    header.push_str(std::str::from_utf8(&date).unwrap_or_default());
    for (name, value) in extra {
        if !matches!(
            name.as_str(),
            "content-length"
                | "connection"
                | "transfer-encoding"
                | "content-type"
                | "location"
                | "etag"
                | "last-modified"
                | "accept-ranges"
                | "content-range"
                | "date"
        ) && let Ok(value) = value.to_str()
        {
            write!(header, "{}: {value}\r\n", name.as_str()).expect("write to string");
        }
    }
    if close {
        header.push_str("Connection: close\r\n");
    }
    header.push_str("\r\n");
    write_inline_buffered(stream, &[header.as_bytes()], WRITE_TIMEOUT).await?;
    crate::metrics::global()
        .total_http_requests_3xx
        .fetch_add(1, Ordering::Relaxed);
    Ok(header.len() as u64)
}

async fn send_file(
    stream: &mut TcpStream,
    files: &Arc<StaticFiles>,
    file: &Arc<CachedFile>,
    conditions: Option<&HeaderMap>,
    head: bool,
    close: bool,
) -> Result<(bool, u16, u64), BoxError> {
    // Ultra-fast unconditional inline path for in-memory cached bodies:
    // zero Arc::clone, single contiguous write(2) syscall.
    if conditions.is_none()
        && let Some(body) = &file.body
    {
        let date = current_http_date();
        let suffix: &[u8] = if close {
            b"Connection: close\r\n\r\n"
        } else {
            b"\r\n"
        };
        let hdr_len = (file.response_header_prefix.len() + date.len() + suffix.len()) as u64;
        if head || body.is_empty() {
            write_inline_buffered(
                stream,
                &[&file.response_header_prefix[..], &date[..], suffix],
                WRITE_TIMEOUT,
            )
            .await?;
            crate::metrics::global()
                .total_http_requests_2xx
                .fetch_add(1, Ordering::Relaxed);
            return Ok((false, StatusCode::OK.as_u16(), hdr_len));
        }
        write_inline_buffered(
            stream,
            &[
                &file.response_header_prefix[..],
                &date[..],
                suffix,
                &body[..],
            ],
            transfer_timeout(body.len() as u64),
        )
        .await?;
        crate::metrics::global()
            .total_http_requests_2xx
            .fetch_add(1, Ordering::Relaxed);
        return Ok((false, StatusCode::OK.as_u16(), hdr_len + body.len() as u64));
    }

    let mut active_file = file.clone();
    let mut reply = conditions.map_or(FileReply::Full, |headers| {
        active_file.evaluate(headers, head)
    });
    let mut active_fd: Option<Arc<File>> = None;

    // For uncached-body files (including conditional GET 304/412/416 and HEAD), verify
    // FileIdentity before writing headers so in-place edits/deletes/symlinks refresh the cache
    // and re-evaluate conditions accurately.
    let needs_fd = active_file.body.is_none();
    if needs_fd {
        let valid_cached = active_file.file.as_ref().and_then(|f| {
            let meta = f.metadata().ok()?;
            active_file.matches_metadata(&meta).then(|| f.clone())
        });
        if let Some(f) = valid_cached {
            active_fd = Some(f);
        } else {
            match files.open_for_streaming_static(&active_file).await {
                Ok((fresh_fd, fresh_cached)) => {
                    if !Arc::ptr_eq(&fresh_cached, &active_file) {
                        active_file = fresh_cached;
                        reply = conditions.map_or(FileReply::Full, |headers| {
                            active_file.evaluate(headers, head)
                        });
                    }
                    active_fd = Some(Arc::new(fresh_fd));
                }
                Err(error) => {
                    let keep_open =
                        !close && matches!(error, StaticError::NotFound | StaticError::Forbidden);
                    let err_status = error.status();
                    let written =
                        write_error(stream, err_status, error.message(), head, !keep_open, None)
                            .await?;
                    return Ok((!keep_open, err_status.as_u16(), written));
                }
            }
        }
    }

    let date = current_http_date();
    let suffix: &[u8] = if close {
        b"Connection: close\r\n\r\n"
    } else {
        b"\r\n"
    };

    if matches!(reply, FileReply::Full) {
        let hdr_len = (active_file.response_header_prefix.len() + date.len() + suffix.len()) as u64;
        if head || active_file.length == 0 {
            write_inline_buffered(
                stream,
                &[&active_file.response_header_prefix[..], &date[..], suffix],
                WRITE_TIMEOUT,
            )
            .await?;
            crate::metrics::global()
                .total_http_requests_2xx
                .fetch_add(1, Ordering::Relaxed);
            return Ok((false, StatusCode::OK.as_u16(), hdr_len));
        }
        if let Some(body) = &active_file.body {
            write_inline_buffered(
                stream,
                &[
                    &active_file.response_header_prefix[..],
                    &date[..],
                    suffix,
                    &body[..],
                ],
                transfer_timeout(body.len() as u64),
            )
            .await?;
            crate::metrics::global()
                .total_http_requests_2xx
                .fetch_add(1, Ordering::Relaxed);
            return Ok((false, StatusCode::OK.as_u16(), hdr_len + body.len() as u64));
        }
        let fd = active_fd.ok_or_else(|| io::Error::other("missing file descriptor"))?;
        sendfile(
            stream,
            &fd,
            [&active_file.response_header_prefix[..], &date[..], suffix],
            0,
            active_file.length,
        )
        .await?;
        crate::metrics::global()
            .total_http_requests_2xx
            .fetch_add(1, Ordering::Relaxed);
        return Ok((false, StatusCode::OK.as_u16(), hdr_len + active_file.length));
    }

    let headers = active_file.response_headers(&files.response_headers, &reply);
    let status = reply.status();
    let mut header = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Unknown")
    );
    header.push_str(std::str::from_utf8(&date).unwrap_or_default());
    use std::fmt::Write;
    for (name, value) in &headers {
        if name.as_str() != "date"
            && let Ok(value) = value.to_str()
        {
            write!(header, "{}: {value}\r\n", name.as_str()).expect("write to string");
        }
    }
    if close {
        header.push_str("Connection: close\r\n");
    }
    header.push_str("\r\n");
    let hdr_len = header.len() as u64;

    match reply {
        FileReply::Partial(range) => {
            let len = range.end - range.start;
            if let Some(body) = &active_file.body {
                let slice = &body[range.start as usize..range.end as usize];
                write_inline_buffered(stream, &[header.as_bytes(), slice], transfer_timeout(len))
                    .await?;
                crate::metrics::global()
                    .total_http_requests_2xx
                    .fetch_add(1, Ordering::Relaxed);
                return Ok((false, status.as_u16(), hdr_len + len));
            }
            let fd = active_fd.ok_or_else(|| io::Error::other("missing file descriptor"))?;
            sendfile(stream, &fd, [header.as_bytes(), &[], &[]], range.start, len).await?;
            crate::metrics::global()
                .total_http_requests_2xx
                .fetch_add(1, Ordering::Relaxed);
            Ok((false, status.as_u16(), hdr_len + len))
        }
        FileReply::Status(_) => {
            write_inline_buffered(stream, &[header.as_bytes()], WRITE_TIMEOUT).await?;
            crate::metrics::global().record_http_status(status.as_u16());
            Ok((false, status.as_u16(), hdr_len))
        }
        FileReply::Full => unreachable!(),
    }
}

fn response_header(
    status: StatusCode,
    length: u64,
    content_type: Option<&str>,
    extra: Option<&HeaderMap>,
    close: bool,
    date: &[u8; 37],
    extra_line: Option<&str>,
) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(256);
    write!(
        output,
        "HTTP/1.1 {} {}\r\nContent-Length: {length}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Unknown")
    )
    .expect("write to string");
    output.push_str(std::str::from_utf8(date).unwrap_or_default());
    if let Some(content_type) = content_type {
        write!(output, "Content-Type: {content_type}\r\n").expect("write to string");
    }
    if let Some(line) = extra_line {
        output.push_str(line);
    }
    if let Some(extra) = extra {
        for (name, value) in extra {
            if !matches!(
                name.as_str(),
                "content-length" | "connection" | "transfer-encoding" | "date"
            ) && let Ok(value) = value.to_str()
            {
                write!(output, "{}: {value}\r\n", name.as_str()).expect("write to string");
            }
        }
    }
    if close {
        output.push_str("Connection: close\r\n");
    }
    output.push_str("\r\n");
    output
}

#[cfg(target_os = "macos")]
fn macos_sendfile_made_progress(error_kind: io::ErrorKind, sent: usize) -> bool {
    error_kind == io::ErrorKind::WouldBlock && sent > 0
}

#[cfg(target_os = "macos")]
async fn sendfile(
    stream: &mut TcpStream,
    file: &File,
    header_slices: [&[u8]; 3],
    start: u64,
    len: u64,
) -> Result<(), BoxError> {
    let header_total: usize = header_slices.iter().map(|s| s.len()).sum();
    let mut header_sent: usize = 0;
    let mut offset = libc::off_t::try_from(start)?;
    let end = offset
        .checked_add(libc::off_t::try_from(len)?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file range overflow"))?;
    let transfer_deadline = Instant::now() + transfer_timeout(len);

    while header_sent < header_total || offset < end {
        if Instant::now() >= transfer_deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "sendfile timed out").into());
        }
        let step_deadline = (Instant::now() + WRITE_TIMEOUT).min(transfer_deadline);
        timeout_at(
            step_deadline,
            stream.async_io(Interest::WRITABLE, || {
                loop {
                    if header_sent < header_total {
                        let mut iovecs = [libc::iovec {
                            iov_base: std::ptr::null_mut(),
                            iov_len: 0,
                        }; 3];
                        let mut hdr_cnt = 0usize;
                        let mut skip = header_sent;
                        let mut remaining_header = 0usize;
                        for slice in &header_slices {
                            if skip >= slice.len() {
                                skip -= slice.len();
                                continue;
                            }
                            let part = &slice[skip..];
                            skip = 0;
                            if !part.is_empty() {
                                iovecs[hdr_cnt] = libc::iovec {
                                    iov_base: part.as_ptr().cast_mut().cast(),
                                    iov_len: part.len(),
                                };
                                hdr_cnt += 1;
                                remaining_header += part.len();
                            }
                        }
                        let file_chunk = (end - offset).min(SENDFILE_CHUNK);
                        let mut nbytes = libc::off_t::try_from(remaining_header)
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidInput, "header too large")
                            })?
                            .checked_add(file_chunk)
                            .ok_or_else(|| {
                                io::Error::new(io::ErrorKind::InvalidInput, "sendfile overflow")
                            })?;
                        let mut hdtr = libc::sf_hdtr {
                            headers: iovecs.as_mut_ptr(),
                            hdr_cnt: hdr_cnt as libc::c_int,
                            trailers: std::ptr::null_mut(),
                            trl_cnt: 0,
                        };
                        let result = unsafe {
                            libc::sendfile(
                                file.as_raw_fd(),
                                stream.as_raw_fd(),
                                offset,
                                &mut nbytes,
                                &mut hdtr,
                                0,
                            )
                        };
                        let sent = usize::try_from(nbytes).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "negative sendfile byte count",
                            )
                        })?;
                        let h_adv = sent.min(remaining_header);
                        header_sent += h_adv;
                        let f_adv = sent - h_adv;
                        offset = offset
                            .checked_add(
                                libc::off_t::try_from(f_adv)
                                    .map_err(|_| io::Error::other("sendfile offset overflow"))?,
                            )
                            .ok_or_else(|| io::Error::other("sendfile offset overflow"))?;
                        if result == 0 {
                            if sent == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "file truncated during sendfile",
                                ));
                            }
                            return Ok(());
                        }
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            if header_sent >= header_total && offset >= end {
                                return Ok(());
                            }
                            continue;
                        }
                        if macos_sendfile_made_progress(error.kind(), sent) {
                            return Ok(());
                        }
                        return Err(error);
                    } else {
                        if offset >= end {
                            return Ok(());
                        }
                        let mut nbytes = (end - offset).min(SENDFILE_CHUNK);
                        let result = unsafe {
                            libc::sendfile(
                                file.as_raw_fd(),
                                stream.as_raw_fd(),
                                offset,
                                &mut nbytes,
                                std::ptr::null_mut(),
                                0,
                            )
                        };
                        if nbytes < 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "negative sendfile byte count",
                            ));
                        }
                        offset = offset
                            .checked_add(nbytes)
                            .ok_or_else(|| io::Error::other("sendfile offset overflow"))?;
                        if result == 0 {
                            if nbytes == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "file truncated during sendfile",
                                ));
                            }
                            return Ok(());
                        }
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            if offset >= end {
                                return Ok(());
                            }
                            continue;
                        }
                        if macos_sendfile_made_progress(error.kind(), nbytes as usize) {
                            return Ok(());
                        }
                        return Err(error);
                    }
                }
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sendfile timed out"))??;

        if header_sent < header_total || offset < end {
            tokio::task::consume_budget().await;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct CorkGuard {
    fd: std::os::fd::RawFd,
    active: bool,
}

#[cfg(target_os = "linux")]
impl CorkGuard {
    fn new(stream: &TcpStream) -> Self {
        let fd = stream.as_raw_fd();
        let active = set_cork_fd(fd, true);
        Self { fd, active }
    }
}

#[cfg(target_os = "linux")]
impl Drop for CorkGuard {
    fn drop(&mut self) {
        if self.active {
            set_cork_fd(self.fd, false);
        }
    }
}

#[cfg(target_os = "linux")]
async fn sendfile(
    stream: &mut TcpStream,
    file: &File,
    mut header_slices: [&[u8]; 3],
    start: u64,
    len: u64,
) -> Result<(), BoxError> {
    let mut offset = libc::off_t::try_from(start)?;
    let total = offset
        .checked_add(libc::off_t::try_from(len)?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file range overflow"))?;
    let budget = transfer_timeout(len);
    let transfer_deadline = Instant::now() + budget;
    let _cork = CorkGuard::new(stream);
    write_all_vectored(stream, &mut header_slices, budget).await?;
    while offset < total {
        if Instant::now() >= transfer_deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "sendfile timed out").into());
        }
        let step_deadline = (Instant::now() + WRITE_TIMEOUT).min(transfer_deadline);
        let count = (total - offset).min(SENDFILE_CHUNK) as usize;
        timeout_at(
            step_deadline,
            stream.async_io(Interest::WRITABLE, || {
                loop {
                    let sent = unsafe {
                        libc::sendfile(stream.as_raw_fd(), file.as_raw_fd(), &mut offset, count)
                    };
                    if sent > 0 {
                        return Ok(());
                    }
                    if sent == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "file truncated during sendfile",
                        ));
                    }
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sendfile timed out"))??;
        if offset < total {
            tokio::task::consume_budget().await;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_cork_fd(fd: std::os::fd::RawFd, enabled: bool) -> bool {
    let value = libc::c_int::from(enabled);
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CORK,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_proxy_request_reaches_upstream_with_host_and_body() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let config =
            crate::caddyfile::parse(&format!("http://proxy.test {{ reverse_proxy {address} }}"))
                .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frontend = listener.local_addr().unwrap();

        timeout(Duration::from_secs(5), async {
            let relay = async {
                let (stream, peer) = listener.accept().await.unwrap();
                stream.set_nodelay(true).unwrap();
                let socket: std::net::TcpStream = stream.into_std().unwrap();
                let probe = socket.try_clone().unwrap();
                serve_connection(TcpStream::from_std(socket).unwrap(), server, peer)
                    .await
                    .unwrap();
                assert!(probe.nodelay().unwrap());
            };
            let backend = async {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.ends_with(b"\r\n\r\nhello") {
                    let count = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&chunk[..count]);
                }
                let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
                assert!(request.starts_with("post /path?q=1 http/1.1\r\n"));
                assert!(request.contains("\r\nhost: proxy.test:8080\r\n"));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await
                    .unwrap();
            };
            let client = async {
                let mut stream = TcpStream::connect(frontend).await.unwrap();
                stream.write_all(b"POST /path?q=1 HTTP/1.1\r\nHost: proxy.test:8080\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello").await.unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await.unwrap();
                assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
                assert!(response.ends_with(b"\r\n\r\nok"));
            };
            tokio::join!(relay, backend, client);
        })
        .await
        .expect("proxy request timed out");
    }

    #[tokio::test]
    async fn static_fast_path_serves_small_large_redirect_404_keepalive_and_405() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-static-srv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("small.txt"), "hello").unwrap();
        let large_data = vec![b'A'; 128 * 1024 + 37];
        std::fs::write(root.join("large.bin"), &large_data).unwrap();
        std::fs::write(root.join("dir/index.html"), "dir-ok").unwrap();

        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "static_cache_ttl_secs": 30,
            "sites": [{"hosts": ["static.local"], "tls": false, "root": root}]
        }))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        timeout(Duration::from_secs(5), async {
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_connection(stream, server, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();

            // 1. Small cached-body file + Date header + keep-alive
            client
                .write_all(b"GET /small.txt HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let mut buf = vec![0u8; 4096];
            let n = client.read(&mut buf).await.unwrap();
            let resp1 = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(resp1.contains("\r\nDate: "));
            assert!(resp1.ends_with("\r\n\r\nhello"));

            // 2. 404 on SAME keep-alive connection must NOT close it!
            client
                .write_all(b"GET /missing.txt HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let n = client.read(&mut buf).await.unwrap();
            let resp2 = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(resp2.starts_with("HTTP/1.1 404 Not Found\r\n"));
            assert!(!resp2.contains("Connection: close"));

            // 3. Directory redirect preserves query string on same keep-alive connection
            client
                .write_all(b"GET /dir?foo=1 HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let n = client.read(&mut buf).await.unwrap();
            let resp3 = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(resp3.starts_with("HTTP/1.1 301 Moved Permanently\r\n"));
            assert!(resp3.contains("\r\nLocation: /dir/?foo=1\r\n"));

            // 4. Large file via sendfile on same keep-alive connection
            client
                .write_all(b"GET /large.bin HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let mut large_resp = Vec::new();
            let mut chunk = [0u8; 8192];
            while !large_resp
                .windows(4)
                .any(|w| w == b"\r\n\r\n")
            {
                let c = client.read(&mut chunk).await.unwrap();
                assert_ne!(c, 0);
                large_resp.extend_from_slice(&chunk[..c]);
            }
            let header_end = large_resp
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap()
                + 4;
            let header_str = std::str::from_utf8(&large_resp[..header_end]).unwrap();
            assert!(header_str.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(header_str.contains("\r\nDate: "));
            while large_resp.len() - header_end < large_data.len() {
                let c = client.read(&mut chunk).await.unwrap();
                assert_ne!(c, 0);
                large_resp.extend_from_slice(&chunk[..c]);
            }
            assert_eq!(&large_resp[header_end..], large_data.as_slice());

            // 5. POST with body returns 405 Method Not Allowed with Allow: GET, HEAD
            client
                .write_all(b"POST /small.txt HTTP/1.1\r\nHost: static.local\r\nContent-Length: 4\r\n\r\nbody")
                .await
                .unwrap();
            let mut resp5 = Vec::new();
            client.read_to_end(&mut resp5).await.unwrap();
            let resp5_str = std::str::from_utf8(&resp5).unwrap();
            assert!(resp5_str.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
            assert!(resp5_str.contains("\r\nAllow: GET, HEAD\r\n"));

            srv.await.unwrap();
        })
        .await
        .expect("static fast-path test timed out");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn large_file_in_place_edit_refreshes_headers_before_sendfile() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-static-edit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let initial = vec![b'X'; 160 * 1024];
        std::fs::write(root.join("big.bin"), &initial).unwrap();

        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "static_cache_ttl_secs": 30,
            "sites": [{"hosts": ["static.local"], "tls": false, "root": root}]
        }))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        timeout(Duration::from_secs(5), async {
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_connection(stream, server, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();

            // Prime cache with initial 32 KiB file
            client
                .write_all(b"GET /big.bin HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let mut resp1 = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let c = client.read(&mut chunk).await.unwrap();
                resp1.extend_from_slice(&chunk[..c]);
                if let Some(pos) = resp1.windows(4).position(|w| w == b"\r\n\r\n")
                    && resp1.len() >= pos + 4 + initial.len()
                {
                    break;
                }
            }

            // Truncate / overwrite file in-place to 140 KiB (still > MAX_CACHED_BODY) while inside TTL!
            let updated = vec![b'Y'; 140 * 1024];
            std::fs::write(root.join("big.bin"), &updated).unwrap();

            client
                .write_all(
                    b"GET /big.bin HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp2 = Vec::new();
            client.read_to_end(&mut resp2).await.unwrap();
            let pos = resp2.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let header = std::str::from_utf8(&resp2[..pos]).unwrap();
            assert!(header.contains("Content-Length: 143360\r\n"));
            assert_eq!(&resp2[pos + 4..], updated.as_slice());

            srv.await.unwrap();
        })
        .await
        .expect("in-place edit test timed out");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn parses_keepalive_and_queries() {
        let buffer = b"GET /file.txt?q=test HTTP/1.1\r\nHost: Static.local:8080\r\n\r\n";
        let request = parse_request(buffer).unwrap().unwrap();
        assert_eq!(request.path(buffer), "/file.txt");
        assert_eq!(request.query(buffer), Some("q=test"));
        assert_eq!(request.host(buffer), "static.local");
        assert!(!request.close);
        assert!(!request.has_body);
        assert_eq!(request.consumed, buffer.len());
    }

    #[test]
    fn strict_http1_validation_rejects_malformed_requests_for_delegation() {
        // Valid body request
        let buffer = b"POST / HTTP/1.1\r\nHost: static.local\r\nContent-Length: 1\r\n\r\nx";
        let request = parse_request(buffer).unwrap().unwrap();
        assert!(request.has_body);
        assert_eq!(&buffer[request.consumed..], b"x");

        // Multiple Host headers
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: one\r\nHost: two\r\n\r\n").is_err());
        // Missing Host with absolute-form URI
        assert!(parse_request(b"GET http://static.local/ HTTP/1.1\r\n\r\n").is_err());
        // Authority-form URI on GET
        assert!(parse_request(b"GET static.local HTTP/1.1\r\n\r\n").is_err());
        // Asterisk-form URI on GET
        assert!(parse_request(b"GET * HTTP/1.1\r\nHost: static.local\r\n\r\n").is_err());
        // Empty Host header
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost:\r\n\r\n").is_err());
        // Trailing junk after IPv6 bracket
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: [::1]junk\r\n\r\n").is_err());
        // Empty port
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: static.local:\r\n\r\n").is_err());
        // Plus sign in Content-Length
        assert!(
            parse_request(b"GET / HTTP/1.1\r\nHost: static.local\r\nContent-Length: +0\r\n\r\n")
                .is_err()
        );
        // Duplicate Content-Length
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: static.local\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n").is_err());
        // Valid IPv6 Host with port — zero-alloc slice!
        let ipv6 = b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n";
        let parsed = parse_request(ipv6).unwrap().unwrap();
        assert_eq!(parsed.host(ipv6), "[::1]");
        assert!(matches!(parsed.host, Some(ParsedHost::Slice(_))));

        // Lowercase host with port — zero-alloc slice!
        let lower_port = b"GET /sample HTTP/1.1\r\nHost: localhost:38912\r\n\r\n";
        let parsed_lp = parse_request(lower_port).unwrap().unwrap();
        assert_eq!(parsed_lp.host(lower_port), "localhost");
        assert!(matches!(parsed_lp.host, Some(ParsedHost::Slice(_))));

        // Userinfo, port overflow, non-numeric port, double-slash target, and fragment delegate
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: user@static.local\r\n\r\n").is_err());
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: static.local:99999\r\n\r\n").is_err());
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: static.local:abc\r\n\r\n").is_err());
        assert!(
            parse_request(b"GET //evil.com/path HTTP/1.1\r\nHost: static.local\r\n\r\n").is_err()
        );
        assert!(parse_request(b"GET /file#frag HTTP/1.1\r\nHost: static.local\r\n\r\n").is_err());
    }

    #[test]
    fn builds_head_and_error_headers() {
        let date = current_http_date();
        let header = response_header(
            StatusCode::OK,
            13,
            Some("text/plain"),
            None,
            false,
            &date,
            None,
        );
        assert!(header.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 13\r\nDate: "));
        assert!(header.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn backpressured_sendfile_and_head_431_without_body() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-static-bp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let payload: Vec<u8> = (0..(4 * 1024 * 1024 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(root.join("huge.bin"), &payload).unwrap();

        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "max_header_size": 8192,
            "static_cache_ttl_secs": 30,
            "sites": [{"hosts": ["static.local"], "tls": false, "root": root}]
        }))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();

        timeout(Duration::from_secs(10), async {
            // 1. 4 MiB+ transfer with throttled reader to trigger EAGAIN / backpressure
            let srv_server = server.clone();
            let l1 = listener.clone();
            let srv1 = tokio::spawn(async move {
                let (stream, peer) = l1.accept().await.unwrap();
                serve_connection(stream, srv_server, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    b"GET /huge.bin HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            // Sleep briefly so kernel send buffer fills and sendfile hits EAGAIN.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut resp = Vec::with_capacity(payload.len() + 512);
            client.read_to_end(&mut resp).await.unwrap();
            let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            assert_eq!(&resp[pos + 4..], payload.as_slice());
            srv1.await.unwrap();

            // 2. Oversized HEAD request -> 431 with NO body
            let srv2 = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_connection(stream, server, peer).await.unwrap();
            });
            let mut client2 = TcpStream::connect(addr).await.unwrap();
            let big_hdr = "a".repeat(9000);
            let req = format!(
                "HEAD /huge.bin HTTP/1.1\r\nHost: static.local\r\nX-Big: {big_hdr}\r\n\r\n"
            );
            client2.write_all(req.as_bytes()).await.unwrap();
            let mut resp2 = Vec::new();
            client2.read_to_end(&mut resp2).await.unwrap();
            let pos2 = resp2.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdr2 = std::str::from_utf8(&resp2[..pos2]).unwrap();
            assert!(hdr2.starts_with("HTTP/1.1 431 "));
            assert!(
                resp2[pos2 + 4..].is_empty(),
                "HEAD 431 must have empty body"
            );
            srv2.await.unwrap();
        })
        .await
        .expect("backpressure / HEAD 431 test timed out");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn expect_header_delegates_and_macos_sendfile_progress_resets_deadline() {
        assert!(
            parse_request(
                b"GET /small.txt HTTP/1.1\r\nHost: static.local\r\nExpect: unknown\r\n\r\n"
            )
            .is_err()
        );
        #[cfg(target_os = "macos")]
        {
            assert!(macos_sendfile_made_progress(io::ErrorKind::WouldBlock, 1));
            assert!(macos_sendfile_made_progress(
                io::ErrorKind::WouldBlock,
                65536
            ));
            assert!(!macos_sendfile_made_progress(io::ErrorKind::WouldBlock, 0));
            assert!(!macos_sendfile_made_progress(
                io::ErrorKind::BrokenPipe,
                100
            ));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn head_large_file_detects_in_place_edit_and_symlink_403() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-static-h403-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("big.bin"), vec![b'A'; 160 * 1024]).unwrap();
        std::fs::write(root.join("secret.bin"), vec![b'S'; 160 * 1024]).unwrap();

        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "static_cache_ttl_secs": 30,
            "sites": [{"hosts": ["static.local"], "tls": false, "root": root}]
        }))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        timeout(Duration::from_secs(5), async {
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_connection(stream, server, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            let mut buf = vec![0u8; 4096];

            // Prime cache with HEAD /big.bin (163840 bytes)
            client
                .write_all(b"HEAD /big.bin HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let n = client.read(&mut buf).await.unwrap();
            let r1 = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(r1.contains("Content-Length: 163840\r\n"), "{r1}");

            // Edit in-place to 147456 bytes (> MAX_CACHED_BODY) -> HEAD must see updated Content-Length!
            std::fs::write(root.join("big.bin"), vec![b'B'; 144 * 1024]).unwrap();
            client
                .write_all(b"HEAD /big.bin HTTP/1.1\r\nHost: static.local\r\n\r\n")
                .await
                .unwrap();
            let n = client.read(&mut buf).await.unwrap();
            let r2 = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(r2.contains("Content-Length: 147456\r\n"), "{r2}");

            // Replace with symlink -> HEAD must return 403 Forbidden (not 404)!
            std::fs::remove_file(root.join("big.bin")).unwrap();
            std::os::unix::fs::symlink("secret.bin", root.join("big.bin")).unwrap();
            client
                .write_all(
                    b"HEAD /big.bin HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp3 = Vec::new();
            client.read_to_end(&mut resp3).await.unwrap();
            let r3 = std::str::from_utf8(&resp3).unwrap();
            assert!(r3.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r3}");

            srv.await.unwrap();
        })
        .await
        .expect("HEAD edit/403 test timed out");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn adversarial_http1_parser_corpus_no_panics_and_strict_smuggling_guards() {
        // Must delegate (Err) on ambiguous, malformed, or smuggling-prone inputs.
        let must_delegate: &[&[u8]] = &[
            // Missing Host on HTTP/1.1
            b"GET / HTTP/1.1\r\n\r\n",
            // Duplicate Host
            b"GET / HTTP/1.1\r\nHost: a.local\r\nHost: b.local\r\n\r\n",
            // Empty / invalid Host variants
            b"GET / HTTP/1.1\r\nHost: \r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: ...\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local:99999\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local:abc\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local:80:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1]:notaport\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [not-ipv6]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local/evil\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: user@a.local\r\n\r\n",
            // Duplicate / signed / malformed Content-Length
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: +5\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: -1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: 5 5\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: 5, 5\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: 0x5\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: 99999999999999999999999\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: \r\n\r\n",
            // Expect header must delegate
            b"GET / HTTP/1.1\r\nHost: a.local\r\nExpect: 100-continue\r\n\r\n",
            // Non-origin targets & bad URI chars
            b"GET //evil.com/a HTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"GET http://a.local/a HTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"GET /a#frag HTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"GET /a\\b HTTP/1.1\r\nHost: a.local\r\n\r\n",
            // NUL bytes & non-UTF8 in headers/target
            b"GET /\x00a HTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.\x00local\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\nConnection: \xff\r\n\r\n",
            // Weird whitespace / obs-fold
            b"GET  / HTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"GET\t/\tHTTP/1.1\r\nHost: a.local\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.local\r\n X-Folded: 1\r\n\r\n",
        ];
        for raw in must_delegate {
            assert!(
                parse_request(raw).is_err(),
                "expected Err (delegate) for {:?}",
                String::from_utf8_lossy(raw)
            );
        }

        // Transfer-Encoding + Content-Length: 0 must flag has_body = true.
        let te_cl = parse_request(
            b"GET / HTTP/1.1\r\nHost: a.local\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap()
        .unwrap();
        assert!(te_cl.has_body);

        // Truncation sweep across every prefix of representative requests: never panic.
        let sample = b"GET /path/to/file.txt?a=1&b=2 HTTP/1.1\r\nHost: Example.LOCAL:8080\r\nConnection: keep-alive\r\nIf-None-Match: \"abc\"\r\nRange: bytes=0-10\r\n\r\n";
        for cut in 0..sample.len() {
            let res = parse_request(&sample[..cut]);
            assert!(
                matches!(res, Ok(None) | Err(_)),
                "truncated prefix len={cut} unexpectedly completed"
            );
        }
        let parsed = parse_request(sample).unwrap().unwrap();
        assert_eq!(parsed.host(sample), "example.local");
        assert_eq!(parsed.path(sample), "/path/to/file.txt");
        assert_eq!(parsed.query(sample), Some("a=1&b=2"));

        // Deterministic PRNG corpus of 400 mutated/random HTTP/1.1 buffers: zero panics.
        let mut seed: u64 = 0xDEAD_BEEF_1234_5678;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet: &[&[u8]] = &[
            b"GET ",
            b"HEAD ",
            b"POST ",
            b"/",
            b"//",
            b"/a?b=c",
            b" HTTP/1.1\r\n",
            b" HTTP/1.0\r\n",
            b"\n",
            b"\r\n",
            b"\r\n\r\n",
            b"Host: a.local\r\n",
            b"Host: [::1]:80\r\n",
            b"Content-Length: 0\r\n",
            b"Content-Length: 10\r\n",
            b"Content-Length: -5\r\n",
            b"Transfer-Encoding: chunked\r\n",
            b"Connection: close, keep-alive\r\n",
            b"Expect: 100-continue\r\n",
            b"Range: bytes=0-5\r\n",
            b"If-Match: \"x\"\r\n",
            b"\x00",
            b"\xff\xfe",
            b" \t ",
        ];
        for i in 0..400 {
            let mut buf = Vec::with_capacity(256);
            if i % 3 == 0 {
                // Pure random bytes
                let len = (next_u64() % 180) as usize;
                for _ in 0..len {
                    buf.push((next_u64() & 0xff) as u8);
                }
            } else if i % 3 == 1 {
                // Spliced HTTP tokens
                let parts = (next_u64() % 12) as usize + 1;
                for _ in 0..parts {
                    let tok = alphabet[(next_u64() as usize) % alphabet.len()];
                    buf.extend_from_slice(tok);
                }
            } else {
                // Bit-flipped valid request
                buf.extend_from_slice(sample);
                let flips = (next_u64() % 4) as usize + 1;
                for _ in 0..flips {
                    let idx = (next_u64() as usize) % buf.len();
                    buf[idx] ^= (1u8) << ((next_u64() % 8) as u8);
                }
            }
            if let Ok(Some(req)) = parse_request(&buf) {
                assert!(req.consumed <= buf.len());
                let _ = req.path(&buf);
                let _ = req.query(&buf);
                let _ = req.host(&buf);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adversarial_pipelined_and_body_smuggling_edge_cases() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-static-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("ok.txt"), "hello-world").unwrap();

        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "static_cache_ttl_secs": 30,
            "sites": [{"hosts": ["static.local"], "tls": false, "root": root}]
        }))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        timeout(Duration::from_secs(5), async {
            // 1. Pipelined GET + HEAD + 404 + GET(close) in a single TCP write.
            let listener = Arc::new(listener);
            let srv1 = {
                let server = server.clone();
                let listener = listener.clone();
                tokio::spawn(async move {
                    let (conn, peer) = listener.accept().await.unwrap();
                    serve_connection(conn, server, peer).await.unwrap();
                })
            };
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    concat!(
                        "GET /ok.txt HTTP/1.1\r\nHost: static.local\r\n\r\n",
                        "HEAD /ok.txt HTTP/1.1\r\nHost: static.local\r\n\r\n",
                        "GET /missing.txt HTTP/1.1\r\nHost: static.local\r\n\r\n",
                        "GET /ok.txt HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let text = std::str::from_utf8(&resp).unwrap();
            assert_eq!(text.matches("HTTP/1.1 200 OK\r\n").count(), 3, "{text}");
            assert_eq!(
                text.matches("HTTP/1.1 404 Not Found\r\n").count(),
                1,
                "{text}"
            );
            assert_eq!(text.matches("hello-world").count(), 2, "{text}");
            srv1.await.unwrap();

            // 2. GET with body + smuggled second request must return 400 and close (second request NOT served).
            let srv2 = {
                let server = server.clone();
                let listener = listener.clone();
                tokio::spawn(async move {
                    let (conn, peer) = listener.accept().await.unwrap();
                    serve_connection(conn, server, peer).await.unwrap();
                })
            };
            let mut client2 = TcpStream::connect(addr).await.unwrap();
            client2
                .write_all(
                    concat!(
                        "GET /ok.txt HTTP/1.1\r\nHost: static.local\r\nContent-Length: 5\r\n\r\n12345",
                        "GET /ok.txt HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut resp2 = Vec::new();
            client2.read_to_end(&mut resp2).await.unwrap();
            let text2 = std::str::from_utf8(&resp2).unwrap();
            assert!(text2.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text2}");
            assert!(
                !text2.contains("hello-world"),
                "smuggled second request must not run: {text2}"
            );
            srv2.await.unwrap();

            // 3. POST with body -> 405 with Allow: GET, HEAD and connection closed.
            let srv3 = {
                let listener = listener.clone();
                tokio::spawn(async move {
                    let (conn, peer) = listener.accept().await.unwrap();
                    serve_connection(conn, server, peer).await.unwrap();
                })
            };
            let mut client3 = TcpStream::connect(addr).await.unwrap();
            client3
                .write_all(
                    b"POST /ok.txt HTTP/1.1\r\nHost: static.local\r\nContent-Length: 4\r\n\r\nabcd",
                )
                .await
                .unwrap();
            let mut resp3 = Vec::new();
            client3.read_to_end(&mut resp3).await.unwrap();
            let text3 = std::str::from_utf8(&resp3).unwrap();
            assert!(
                text3.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "{text3}"
            );
            assert!(text3.contains("Allow: GET, HEAD\r\n"), "{text3}");
            srv3.await.unwrap();
        })
        .await
        .expect("pipelined/smuggling test timed out");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_server_records_2xx_3xx_4xx_metrics() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = std::env::temp_dir().join(format!("raddy-static-smet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("ok.txt"), "ok").unwrap();
        std::fs::write(root.join("dir/index.html"), "idx").unwrap();

        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "static_cache_ttl_secs": 30,
            "sites": [{"hosts": ["static.local"], "tls": false, "root": root}]
        }))
        .unwrap();
        let server = Arc::new(Server::new(config).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let metrics = crate::metrics::global();
        let c2_before = metrics.total_http_requests_2xx.load(Ordering::Relaxed);
        let c3_before = metrics.total_http_requests_3xx.load(Ordering::Relaxed);
        let c4_before = metrics.total_http_requests_4xx.load(Ordering::Relaxed);

        timeout(Duration::from_secs(5), async {
            let srv = tokio::spawn(async move {
                let (conn, peer) = listener.accept().await.unwrap();
                serve_connection(conn, server, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    concat!(
                        "GET /ok.txt HTTP/1.1\r\nHost: static.local\r\n\r\n",
                        "GET /dir HTTP/1.1\r\nHost: static.local\r\n\r\n",
                        "GET /missing HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap();
        })
        .await
        .expect("static_server metrics test timed out");

        assert!(
            metrics.total_http_requests_2xx.load(Ordering::Relaxed) > c2_before,
            "200 must increment total_http_requests_2xx"
        );
        assert!(
            metrics.total_http_requests_3xx.load(Ordering::Relaxed) > c3_before,
            "301 must increment total_http_requests_3xx"
        );
        assert!(
            metrics.total_http_requests_4xx.load(Ordering::Relaxed) > c4_before,
            "404 must increment total_http_requests_4xx"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn transfer_timeout_is_clamped_for_giant_sparse_files() {
        let clamped = transfer_timeout(u64::MAX);
        assert_eq!(clamped, Duration::from_secs(MAX_TRANSFER_TIMEOUT_SECS));
        // Must never panic when added to Instant::now().
        let _ = Instant::now() + clamped;
    }

    #[tokio::test]
    async fn conditional_get_revalidates_modified_cached_large_file() {
        let root =
            std::env::temp_dir().join(format!("raddy-static-cond-reval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file_path = root.join("large.bin");
        // >128 KiB so body is not cached in RAM (body.is_none()).
        let initial = vec![b'A'; 160 * 1024];
        std::fs::write(&file_path, &initial).unwrap();

        let cfg = crate::config::Config {
            static_cache_ttl_secs: 60,
            sites: vec![crate::config::SiteConfig {
                hosts: vec!["cond.local".to_owned()],
                tls: false,
                root: Some(root.clone()),
                ..crate::config::SiteConfig::default()
            }],
            ..crate::config::Config::default()
        };
        let server = Arc::new(Server::new(cfg).unwrap());
        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();

        // 1. Prime cache and capture initial ETag.
        let etag = timeout(Duration::from_secs(5), async {
            let s = server.clone();
            let l = listener.clone();
            let srv = tokio::spawn(async move {
                let (conn, peer) = l.accept().await.unwrap();
                serve_connection(conn, s, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    b"HEAD /large.bin HTTP/1.1\r\nHost: cond.local\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap();
            let text = String::from_utf8_lossy(&resp).into_owned();
            text.lines()
                .find_map(|line| line.strip_prefix("ETag: "))
                .expect("ETag header present")
                .trim()
                .to_owned()
        })
        .await
        .unwrap();

        // 2. Grow file in-place within TTL (changes length & ETag).
        let grown = vec![b'B'; 176 * 1024];
        std::fs::write(&file_path, &grown).unwrap();

        // 3. Conditional GET with stale ETag MUST revalidate and return 200 (not stale 304!),
        //    and a Range past the old 160 KiB length MUST return 206 (not stale 416!).
        let resp_text = timeout(Duration::from_secs(5), async {
            let s = server.clone();
            let l = listener.clone();
            let srv = tokio::spawn(async move {
                let (conn, peer) = l.accept().await.unwrap();
                serve_connection(conn, s, peer).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /large.bin HTTP/1.1\r\nHost: cond.local\r\nIf-None-Match: {etag}\r\nRange: bytes=165000-165009\r\nConnection: close\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap();
            String::from_utf8_lossy(&resp).into_owned()
        })
        .await
        .unwrap();
        assert!(
            resp_text.starts_with("HTTP/1.1 206 "),
            "expected refreshed 206 Partial Content after in-place growth, got: {resp_text}"
        );
        assert!(resp_text.ends_with("BBBBBBBBBB"));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serves_64k_cached_body_inline_without_holding_fd() {
        let root = std::env::temp_dir().join(format!("raddy-static-64k-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let payload = vec![b'Z'; 64 * 1024];
        std::fs::write(root.join("asset64k.bin"), &payload).unwrap();

        let cfg = crate::config::Config {
            static_cache_ttl_secs: 60,
            sites: vec![crate::config::SiteConfig {
                hosts: vec!["fast64k.local".to_owned()],
                tls: false,
                root: Some(root.clone()),
                ..crate::config::SiteConfig::default()
            }],
            ..crate::config::Config::default()
        };
        let server = Arc::new(Server::new(cfg).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_bg = server.clone();
        let srv = tokio::spawn(async move {
            let (conn, peer) = listener.accept().await.unwrap();
            serve_connection(conn, server_bg, peer).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"GET /asset64k.bin HTTP/1.1\r\nHost: fast64k.local\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let header = std::str::from_utf8(&resp[..pos]).unwrap();
        assert!(header.starts_with("HTTP/1.1 200 OK\r\n"), "{header}");
        assert!(header.contains("Content-Length: 65536\r\n"), "{header}");
        assert_eq!(&resp[pos + 4..], payload.as_slice());

        let cached = server
            .static_site("fast64k.local", "/asset64k.bin")
            .unwrap()
            .resolve_cached("/asset64k.bin")
            .unwrap();
        assert_eq!(cached.body.as_ref().map(bytes::Bytes::len), Some(64 * 1024));
        assert!(cached.file.is_none());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn enforces_max_request_line_size_rejects_bare_lf_and_drains_on_h2_drain() {
        let root =
            std::env::temp_dir().join(format!("raddy-static-h08-m04-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.html"), "hello").unwrap();

        let cfg = crate::config::Config {
            max_request_line_size: Some(64),
            client_header_timeout_secs: Some(2),
            keepalive_timeout_secs: Some(0), // off -> no idle timeout until h2_drain cancels!
            sites: vec![crate::config::SiteConfig {
                hosts: vec!["h08.local".to_owned()],
                tls: false,
                root: Some(root.clone()),
                ..crate::config::SiteConfig::default()
            }],
            ..crate::config::Config::default()
        };
        let server = Arc::new(Server::new(cfg).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1) Bare LF in request line or headers is rejected with 400 Bad Request (RFC 9112 §2.2).
        for payload in [
            b"GET /index.html HTTP/1.1\nHost: h08.local\r\n\r\n".as_slice(),
            b"GET /index.html HTTP/1.1\r\nHost: h08.local\n\r\n".as_slice(),
        ] {
            let s = server.clone();
            let (srv_conn, peer) = {
                let c_fut = TcpStream::connect(addr);
                let a_fut = listener.accept();
                let (c, a) = tokio::join!(c_fut, a_fut);
                let mut client = c.unwrap();
                let (srv_conn, peer) = a.unwrap();
                let srv = tokio::spawn(async move {
                    serve_connection(srv_conn, s, peer).await.unwrap();
                });
                client.write_all(payload).await.unwrap();
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                srv.await.unwrap();
                let text = String::from_utf8_lossy(&resp);
                assert!(
                    text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                    "expected 400 for bare LF, got: {text}"
                );
                (client, peer)
            };
            drop((srv_conn, peer));
        }

        // 2) Request line exceeding max_request_line_size (even after leading CRLF) returns 414.
        {
            let s = server.clone();
            let c_fut = TcpStream::connect(addr);
            let a_fut = listener.accept();
            let (c, a) = tokio::join!(c_fut, a_fut);
            let mut client = c.unwrap();
            let (srv_conn, peer) = a.unwrap();
            let srv = tokio::spawn(async move {
                serve_connection(srv_conn, s, peer).await.unwrap();
            });
            let huge_req = format!(
                "\r\nGET /{} HTTP/1.1\r\nHost: h08.local\r\n\r\n",
                "a".repeat(80)
            );
            client.write_all(huge_req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            srv.await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 414 "),
                "expected 414 URI Too Long, got: {text}"
            );
        }

        // 3) M-04: idle keep-alive connection closes immediately when `connections.h2_drain` cancels.
        {
            let conns = crate::runtime::Connections::default();
            let h2_drain = conns.h2_drain.clone();
            let s = server.clone();
            let c_fut = TcpStream::connect(addr);
            let a_fut = listener.accept();
            let (c, a) = tokio::join!(c_fut, a_fut);
            let mut client = c.unwrap();
            let (srv_conn, peer) = a.unwrap();
            let srv = tokio::spawn(async move {
                serve_connection_with_drain(srv_conn, s, peer, conns)
                    .await
                    .unwrap();
            });
            client
                .write_all(b"GET /index.html HTTP/1.1\r\nHost: h08.local\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 512];
            let n = client.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK\r\n"));

            // Now connection is idle on keep-alive (`keepalive_timeout = off`); cancelling `h2_drain`
            // must close it promptly instead of hanging!
            h2_drain.cancel();
            let eof = timeout(Duration::from_secs(1), client.read(&mut buf))
                .await
                .expect("h2_drain must close idle static keep-alive immediately")
                .unwrap();
            assert_eq!(eof, 0);
            srv.await.unwrap();
        }

        std::fs::remove_dir_all(&root).unwrap();
    }
}
