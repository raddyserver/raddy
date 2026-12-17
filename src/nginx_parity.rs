use std::{
    borrow::Cow,
    collections::VecDeque,
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::SystemTime,
};

use bytes::{Buf, BytesMut};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::server::Body;

/// Returns `(http_status_code, status_reason, html_body)` matching nginx 1.28
/// (`src/http/ngx_http_special_response.c` with `server_tokens off`).
pub(crate) fn nginx_error_page(
    code: u16,
    server_label: &str,
) -> (StatusCode, &'static str, String) {
    let label = if server_label.is_empty() {
        "nginx"
    } else {
        server_label
    };
    let (status, reason, title) = match code {
        400 => (StatusCode::BAD_REQUEST, "Bad Request", "400 Bad Request"),
        404 => (StatusCode::NOT_FOUND, "Not Found", "404 Not Found"),
        408 => (
            StatusCode::REQUEST_TIMEOUT,
            "Request Time-out",
            "408 Request Time-out",
        ),
        413 => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request Entity Too Large",
            "413 Request Entity Too Large",
        ),
        414 => (
            StatusCode::URI_TOO_LONG,
            "Request-URI Too Large",
            "414 Request-URI Too Large",
        ),
        494 | 431 => {
            let body = format!(
                "<html>\r\n<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>Request Header Or Cookie Too Large</center>\r\n<hr><center>{label}</center>\r\n</body>\r\n</html>\r\n"
            );
            return (StatusCode::BAD_REQUEST, "Bad Request", body);
        }
        497 => {
            let body = format!(
                "<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>The plain HTTP request was sent to HTTPS port</center>\r\n<hr><center>{label}</center>\r\n</body>\r\n</html>\r\n"
            );
            return (StatusCode::BAD_REQUEST, "Bad Request", body);
        }
        other => {
            let status = StatusCode::from_u16(other).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let reason = status.canonical_reason().unwrap_or("Error");
            let body = format!(
                "<html>\r\n<head><title>{other} {reason}</title></head>\r\n<body>\r\n<center><h1>{other} {reason}</h1></center>\r\n<hr><center>{label}</center>\r\n</body>\r\n</html>\r\n"
            );
            return (status, reason, body);
        }
    };
    let body = format!(
        "<html>\r\n<head><title>{title}</title></head>\r\n<body>\r\n<center><h1>{title}</h1></center>\r\n<hr><center>{label}</center>\r\n</body>\r\n</html>\r\n"
    );
    (status, reason, body)
}

/// Formats a complete HTTP/1.1 nginx error response byte-for-byte in nginx header order:
/// `Server`, `Date`, `Content-Type`, `Content-Length`, `Connection: close`.
pub(crate) fn format_nginx_error_http1(
    code: u16,
    server_label: &str,
    is_head: bool,
    close: bool,
) -> Vec<u8> {
    let (status, reason, body) = nginx_error_page(code, server_label);
    let server = if server_label.is_empty() {
        "nginx"
    } else {
        server_label
    };
    let date = httpdate::fmt_http_date(SystemTime::now());
    let conn = if close { "close" } else { "keep-alive" };
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {} {}\r\nServer: {}\r\nDate: {}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            status.as_u16(),
            reason,
            server,
            date,
            body.len(),
            conn,
        )
        .as_bytes(),
    );
    if !is_head {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// Builds an `http::Response<Body>` with nginx's HTML error page, `Server`, `Date`,
/// `Content-Type: text/html`, and optional `Connection: close`.
pub(crate) fn nginx_error_http_response(
    code: u16,
    server_label: &str,
    close: bool,
) -> Response<Body> {
    let (status, _reason, body) = nginx_error_page(code, server_label);
    let mut response = Response::new(Body::from_bytes(bytes::Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if !server_label.is_empty()
        && let Ok(val) = HeaderValue::from_str(server_label)
    {
        headers.insert(header::SERVER, val);
    }
    if let Ok(date) = HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now())) {
        headers.insert(header::DATE, date);
    }
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    if close {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// Ensures `Server` header is present when configured (e.g. `Server: nginx`),
/// without overriding an explicit upstream/route `Server` header.
pub(crate) fn apply_server_header(headers: &mut HeaderMap, server_header: Option<&str>) {
    let Some(value) = server_header else {
        return;
    };
    if value.is_empty() || headers.contains_key(header::SERVER) {
        return;
    }
    if let Ok(hv) = HeaderValue::from_str(value) {
        headers.insert(header::SERVER, hv);
    }
}

/// Returns true if the leading bytes on a TLS port look like a plain HTTP/1.x request
/// (triggering nginx's 497 response rather than a bare TLS record_overflow/decode_error).
pub(crate) fn looks_like_plain_http(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    // TLS record types are 20..=23 (0x14..=0x17); SSLv2 ClientHello has high bit set (0x80).
    if matches!(prefix[0], 0x14..=0x17 | 0x80) {
        return false;
    }
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
        b"PRI ",
    ];
    METHODS.iter().any(|m| {
        if prefix.len() >= m.len() {
            prefix.starts_with(m)
        } else {
            m.starts_with(prefix)
        }
    })
}

/// Converts an ASCII HTTP header name into canonical nginx Title-Case.
pub(crate) fn canonical_http1_header_name(name: &[u8]) -> Cow<'_, [u8]> {
    if name.eq_ignore_ascii_case(b"etag") {
        return Cow::Borrowed(b"ETag");
    }
    if name.eq_ignore_ascii_case(b"www-authenticate") {
        return Cow::Borrowed(b"WWW-Authenticate");
    }
    if name.eq_ignore_ascii_case(b"te") {
        return Cow::Borrowed(b"TE");
    }
    if name.eq_ignore_ascii_case(b"content-md5") {
        return Cow::Borrowed(b"Content-MD5");
    }
    let mut needs_change = false;
    let mut upper_next = true;
    for &b in name {
        let expected = if upper_next {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        };
        if b != expected {
            needs_change = true;
            break;
        }
        upper_next = b == b'-';
    }
    if !needs_change {
        return Cow::Borrowed(name);
    }
    let mut out = Vec::with_capacity(name.len());
    let mut upper_next = true;
    for &b in name {
        if upper_next {
            out.push(b.to_ascii_uppercase());
        } else {
            out.push(b.to_ascii_lowercase());
        }
        upper_next = b == b'-';
    }
    Cow::Owned(out)
}

/// nginx HTTP/1.1 response header sort rank (`ngx_http_header_filter_module.c`):
/// `Server`, `Date`, `Content-Type`, `Content-Length`, `Last-Modified`, `Connection`,
/// `ETag`, `Transfer-Encoding`, then all remaining headers in original order.
pub(crate) fn nginx_header_rank(name: &[u8]) -> u8 {
    if name.eq_ignore_ascii_case(b"server") {
        0
    } else if name.eq_ignore_ascii_case(b"date") {
        1
    } else if name.eq_ignore_ascii_case(b"content-type") {
        2
    } else if name.eq_ignore_ascii_case(b"content-length") {
        3
    } else if name.eq_ignore_ascii_case(b"last-modified") {
        4
    } else if name.eq_ignore_ascii_case(b"connection") {
        5
    } else if name.eq_ignore_ascii_case(b"etag") {
        6
    } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
        7
    } else {
        100
    }
}

/// Shared queue telling `NginxHttp1Stream` whether each in-flight request is a `HEAD` request.
pub(crate) type PendingHeadQueue = Arc<Mutex<VecDeque<bool>>>;

const MAX_HEAD_BUFFER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Http1WriteState {
    ResponseHead,
    FixedBody(usize),
    ChunkSizeLine,
    ChunkData(usize),
    ChunkDataCrLf(usize),
    ChunkTrailers { crlf_progress: u8 },
    CloseBody,
    Passthrough,
}

/// Wraps an HTTP/1.1 connection when `http1_profile nginx` is active:
/// - Reorders every HTTP/1.1 response header block into exact nginx order with Title-Case names;
/// - Ensures `Server`, `Date`, and `Connection` headers match nginx;
/// - Replaces hyper's empty-body synthetic `400`/`408`/`414`/`431` responses with byte-identical
///   nginx HTML error pages (`400`, `408`, `414`, `494`) and `Connection: close`.
pub(crate) struct NginxHttp1Stream<I> {
    inner: I,
    server_header: String,
    pending_heads: PendingHeadQueue,
    state: Http1WriteState,
    head_buf: BytesMut,
    out_buf: BytesMut,
    chunk_line_buf: Vec<u8>,
    saw_response: bool,
}

impl<I> NginxHttp1Stream<I> {
    pub(crate) fn new(inner: I, server_header: String, pending_heads: PendingHeadQueue) -> Self {
        Self {
            inner,
            server_header,
            pending_heads,
            state: Http1WriteState::ResponseHead,
            head_buf: BytesMut::with_capacity(512),
            out_buf: BytesMut::with_capacity(512),
            chunk_line_buf: Vec::new(),
            saw_response: false,
        }
    }

    pub(crate) fn into_inner(self) -> I {
        self.inner
    }

    pub(crate) fn saw_response(&self) -> bool {
        self.saw_response
    }

    fn take_is_head(&self) -> bool {
        self.pending_heads
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(false)
    }

    fn process_input(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            match self.state {
                Http1WriteState::Passthrough | Http1WriteState::CloseBody => {
                    self.out_buf.extend_from_slice(input);
                    return;
                }
                Http1WriteState::ResponseHead => {
                    let prev_len = self.head_buf.len();
                    self.head_buf.extend_from_slice(input);
                    let search_start = prev_len.saturating_sub(3);
                    if let Some(rel) = find_header_end(&self.head_buf[search_start..]) {
                        let header_end = search_start + rel + 4;
                        let consumed_from_input = header_end.saturating_sub(prev_len);
                        let raw_head = self.head_buf.split_to(header_end);
                        self.head_buf.clear();
                        self.emit_rewritten_head(&raw_head);
                        input = &input[consumed_from_input.min(input.len())..];
                    } else if self.head_buf.len() > MAX_HEAD_BUFFER {
                        self.out_buf.extend_from_slice(&self.head_buf);
                        self.head_buf.clear();
                        self.state = Http1WriteState::Passthrough;
                        return;
                    } else {
                        return;
                    }
                }
                Http1WriteState::FixedBody(mut remaining) => {
                    let take = remaining.min(input.len());
                    self.out_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    remaining -= take;
                    self.state = if remaining == 0 {
                        Http1WriteState::ResponseHead
                    } else {
                        Http1WriteState::FixedBody(remaining)
                    };
                }
                Http1WriteState::ChunkSizeLine => {
                    if let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
                        let slice = &input[..pos + 2];
                        self.out_buf.extend_from_slice(slice);
                        self.chunk_line_buf.extend_from_slice(&input[..pos]);
                        input = &input[pos + 2..];
                        let size_str = std::str::from_utf8(&self.chunk_line_buf)
                            .ok()
                            .and_then(|s| s.split(';').next())
                            .map(str::trim);
                        let chunk_len = size_str.and_then(|s| usize::from_str_radix(s, 16).ok());
                        self.chunk_line_buf.clear();
                        match chunk_len {
                            Some(0) => {
                                self.state = Http1WriteState::ChunkTrailers { crlf_progress: 0 };
                            }
                            Some(n) => {
                                self.state = Http1WriteState::ChunkData(n);
                            }
                            None => {
                                self.state = Http1WriteState::Passthrough;
                            }
                        }
                    } else {
                        // Guard against split `\r` / `\n` across writes
                        if self.chunk_line_buf.last() == Some(&b'\r') && input[0] == b'\n' {
                            self.out_buf.extend_from_slice(&input[..1]);
                            self.chunk_line_buf.pop();
                            input = &input[1..];
                            let size_str = std::str::from_utf8(&self.chunk_line_buf)
                                .ok()
                                .and_then(|s| s.split(';').next())
                                .map(str::trim);
                            let chunk_len =
                                size_str.and_then(|s| usize::from_str_radix(s, 16).ok());
                            self.chunk_line_buf.clear();
                            match chunk_len {
                                Some(0) => {
                                    self.state =
                                        Http1WriteState::ChunkTrailers { crlf_progress: 0 };
                                }
                                Some(n) => {
                                    self.state = Http1WriteState::ChunkData(n);
                                }
                                None => {
                                    self.state = Http1WriteState::Passthrough;
                                }
                            }
                        } else {
                            self.out_buf.extend_from_slice(input);
                            if self.chunk_line_buf.len() + input.len() > 256 {
                                self.state = Http1WriteState::Passthrough;
                            } else {
                                self.chunk_line_buf.extend_from_slice(input);
                            }
                            return;
                        }
                    }
                }
                Http1WriteState::ChunkData(mut remaining) => {
                    let take = remaining.min(input.len());
                    self.out_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    remaining -= take;
                    self.state = if remaining == 0 {
                        Http1WriteState::ChunkDataCrLf(2)
                    } else {
                        Http1WriteState::ChunkData(remaining)
                    };
                }
                Http1WriteState::ChunkDataCrLf(mut remaining) => {
                    let take = remaining.min(input.len());
                    self.out_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    remaining -= take;
                    self.state = if remaining == 0 {
                        Http1WriteState::ChunkSizeLine
                    } else {
                        Http1WriteState::ChunkDataCrLf(remaining)
                    };
                }
                Http1WriteState::ChunkTrailers { mut crlf_progress } => {
                    // Wait for empty trailer line: either immediate `\r\n` (if no trailers)
                    // or `\r\n\r\n` after trailer headers.
                    let mut consumed = 0usize;
                    let mut done = false;
                    for (idx, &b) in input.iter().enumerate() {
                        consumed = idx + 1;
                        match (crlf_progress, b) {
                            (0, b'\r') => crlf_progress = 1,
                            (1, b'\n') => {
                                // Empty trailer line right after `0\r\n`
                                done = true;
                                break;
                            }
                            (2, b'\r') => crlf_progress = 3,
                            (3, b'\n') => {
                                // First CRLF of trailer line; check if next is CRLF
                                crlf_progress = 4;
                            }
                            (4, b'\r') => crlf_progress = 5,
                            (5, b'\n') => {
                                done = true;
                                break;
                            }
                            (_, b'\r') => crlf_progress = 3,
                            _ => crlf_progress = 2,
                        }
                    }
                    self.out_buf.extend_from_slice(&input[..consumed]);
                    input = &input[consumed..];
                    if done {
                        self.state = Http1WriteState::ResponseHead;
                    } else {
                        self.state = Http1WriteState::ChunkTrailers { crlf_progress };
                    }
                }
            }
        }
    }

    fn emit_rewritten_head(&mut self, raw_head: &[u8]) {
        self.saw_response = true;
        let Some(first_line_end) = raw_head.windows(2).position(|w| w == b"\r\n") else {
            self.out_buf.extend_from_slice(raw_head);
            self.state = Http1WriteState::Passthrough;
            return;
        };
        let status_line = &raw_head[..first_line_end];
        let status_code = parse_status_code(status_line);
        let Some(status_code) = status_code else {
            self.out_buf.extend_from_slice(raw_head);
            self.state = Http1WriteState::Passthrough;
            return;
        };

        let is_interim = (100..200).contains(&status_code) && status_code != 101;
        if is_interim {
            self.out_buf.extend_from_slice(raw_head);
            self.state = Http1WriteState::ResponseHead;
            return;
        }
        if status_code == 101 {
            let _ = self.take_is_head();
            self.out_buf.extend_from_slice(raw_head);
            self.state = Http1WriteState::Passthrough;
            return;
        }

        // Parse header lines
        let header_block = &raw_head[first_line_end + 2..raw_head.len().saturating_sub(4)];
        let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(12);
        let mut has_server = false;
        let mut has_date = false;
        let mut has_content_type = false;
        let mut has_connection = false;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut connection_close = false;

        for line in header_block.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                continue;
            };
            let name_raw = line[..colon].trim_ascii();
            let val_raw = line[colon + 1..].trim_ascii();
            if name_raw.eq_ignore_ascii_case(b"server") {
                has_server = true;
            } else if name_raw.eq_ignore_ascii_case(b"date") {
                has_date = true;
            } else if name_raw.eq_ignore_ascii_case(b"content-type") {
                has_content_type = true;
            } else if name_raw.eq_ignore_ascii_case(b"content-length") {
                content_length = std::str::from_utf8(val_raw)
                    .ok()
                    .and_then(|s| s.trim().parse::<usize>().ok());
            } else if name_raw.eq_ignore_ascii_case(b"transfer-encoding") {
                if val_raw
                    .windows(7)
                    .any(|w| w.eq_ignore_ascii_case(b"chunked"))
                {
                    is_chunked = true;
                }
            } else if name_raw.eq_ignore_ascii_case(b"connection") {
                has_connection = true;
                if val_raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"close")) {
                    connection_close = true;
                }
            }
            let canonical = canonical_http1_header_name(name_raw).into_owned();
            headers.push((canonical, val_raw.to_vec()));
        }

        // Hyper's built-in parser/timeout error responses (400, 408, 414, 431) have empty body
        // (`Content-Length: 0`) and no `Content-Type`. Replace with byte-identical nginx HTML pages!
        let is_hyper_synthetic_error = matches!(status_code, 400 | 408 | 414 | 431)
            && !has_content_type
            && content_length.unwrap_or(0) == 0
            && !is_chunked;
        if is_hyper_synthetic_error {
            let nginx_code = if status_code == 431 { 494 } else { status_code };
            let page = format_nginx_error_http1(nginx_code, &self.server_header, false, true);
            self.out_buf.extend_from_slice(&page);
            self.state = Http1WriteState::CloseBody;
            return;
        }

        let is_head = self.take_is_head();

        if !has_server && !self.server_header.is_empty() {
            headers.push((b"Server".to_vec(), self.server_header.as_bytes().to_vec()));
        }
        if !has_date {
            let date = httpdate::fmt_http_date(SystemTime::now());
            headers.push((b"Date".to_vec(), date.into_bytes()));
        }
        if matches!(status_code, 400 | 408 | 413 | 414) {
            connection_close = true;
            if has_connection {
                for (k, v) in &mut headers {
                    if k.eq_ignore_ascii_case(b"connection") {
                        *v = b"close".to_vec();
                    }
                }
            } else {
                headers.push((b"Connection".to_vec(), b"close".to_vec()));
            }
        } else if !has_connection {
            headers.push((b"Connection".to_vec(), b"keep-alive".to_vec()));
        }

        // Stable sort into exact nginx order while preserving relative order of custom headers.
        headers.sort_by_key(|(name, _)| nginx_header_rank(name));

        // Rewrite nginx status reason for 408/413/414 if needed
        let rewritten_status_line = match status_code {
            408 => Some(b"HTTP/1.1 408 Request Time-out".as_slice()),
            413 => Some(b"HTTP/1.1 413 Request Entity Too Large".as_slice()),
            414 => Some(b"HTTP/1.1 414 Request-URI Too Large".as_slice()),
            _ => None,
        };
        self.out_buf
            .extend_from_slice(rewritten_status_line.unwrap_or(status_line));
        self.out_buf.extend_from_slice(b"\r\n");
        for (name, val) in &headers {
            self.out_buf.extend_from_slice(name);
            self.out_buf.extend_from_slice(b": ");
            self.out_buf.extend_from_slice(val);
            self.out_buf.extend_from_slice(b"\r\n");
        }
        self.out_buf.extend_from_slice(b"\r\n");

        self.state = if is_head || matches!(status_code, 204 | 304) {
            Http1WriteState::ResponseHead
        } else if is_chunked {
            Http1WriteState::ChunkSizeLine
        } else if let Some(len) = content_length {
            if len == 0 {
                if connection_close {
                    Http1WriteState::CloseBody
                } else {
                    Http1WriteState::ResponseHead
                }
            } else {
                Http1WriteState::FixedBody(len)
            }
        } else {
            Http1WriteState::CloseBody
        };
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        I: AsyncWrite + Unpin,
    {
        while !self.out_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing nginx HTTP/1 buffer",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for NginxHttp1Stream<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for NginxHttp1Stream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state == Http1WriteState::Passthrough && self.out_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.process_input(buf);
        let _ = self.poll_flush_out(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.state == Http1WriteState::Passthrough && self.out_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let mut total = 0usize;
        for slice in bufs {
            if !slice.is_empty() {
                self.process_input(slice);
                total += slice.len();
            }
        }
        let _ = self.poll_flush_out(cx)?;
        Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        self.state == Http1WriteState::Passthrough
            && self.out_buf.is_empty()
            && self.inner.is_write_vectored()
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_code(status_line: &[u8]) -> Option<u16> {
    // e.g. "HTTP/1.1 200 OK"
    if status_line.len() < 12 || !status_line.starts_with(b"HTTP/1.") {
        return None;
    }
    let space = status_line.iter().position(|&b| b == b' ')?;
    let rest = status_line.get(space + 1..space + 4)?;
    std::str::from_utf8(rest).ok()?.parse::<u16>().ok()
}

// ---------------------------------------------------------------------------
// HTTP/2 nginx wire-preface parity stream (A4 / B1)
// ---------------------------------------------------------------------------

const H2_FRAME_SETTINGS: u8 = 0x04;
const H2_FRAME_WINDOW_UPDATE: u8 = 0x08;
const H2_FLAG_ACK: u8 = 0x01;
const H2_SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x0006;
const H2_DEFAULT_CONN_WINDOW: u32 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H2PrefaceState {
    InterceptInitialSettings,
    SuppressDuplicateWindowUpdate { forwarded_frames: u8 },
    Passthrough,
}

/// Wraps an HTTP/2 server stream when `h2_profile nginx` is active so that the server
/// connection preface matches nginx 1.28 byte-for-byte:
/// 1. Strips hyper's extra `SETTINGS_MAX_HEADER_LIST_SIZE` (ID 6) from the initial `SETTINGS` frame;
/// 2. Emits `SETTINGS -> WINDOW_UPDATE(stream=0, inc) -> SETTINGS ACK` in exact nginx order;
/// 3. Suppresses the duplicate `WINDOW_UPDATE` emitted later by `h2`, then switches to zero-copy
///    passthrough for the rest of the connection.
pub(crate) struct NginxH2PrefaceStream<I> {
    inner: I,
    expected_conn_window_inc: u32,
    state: H2PrefaceState,
    scan_buf: BytesMut,
    out_buf: BytesMut,
}

impl<I> NginxH2PrefaceStream<I> {
    pub(crate) fn new(inner: I, target_conn_window: u32) -> Self {
        let expected_conn_window_inc = target_conn_window.saturating_sub(H2_DEFAULT_CONN_WINDOW);
        Self {
            inner,
            expected_conn_window_inc,
            state: H2PrefaceState::InterceptInitialSettings,
            scan_buf: BytesMut::with_capacity(64),
            out_buf: BytesMut::with_capacity(64),
        }
    }

    fn process_outbound(&mut self, data: &[u8]) {
        if self.state == H2PrefaceState::Passthrough {
            self.out_buf.extend_from_slice(data);
            return;
        }
        self.scan_buf.extend_from_slice(data);
        loop {
            match self.state {
                H2PrefaceState::Passthrough => {
                    if !self.scan_buf.is_empty() {
                        self.out_buf.extend_from_slice(&self.scan_buf);
                        self.scan_buf.clear();
                    }
                    break;
                }
                H2PrefaceState::InterceptInitialSettings => {
                    if self.scan_buf.len() < 9 {
                        break;
                    }
                    let frame_len = ((self.scan_buf[0] as usize) << 16)
                        | ((self.scan_buf[1] as usize) << 8)
                        | (self.scan_buf[2] as usize);
                    let frame_type = self.scan_buf[3];
                    let flags = self.scan_buf[4];
                    let stream_id = u32::from_be_bytes([
                        self.scan_buf[5] & 0x7f,
                        self.scan_buf[6],
                        self.scan_buf[7],
                        self.scan_buf[8],
                    ]);
                    if frame_type != H2_FRAME_SETTINGS
                        || (flags & H2_FLAG_ACK) != 0
                        || stream_id != 0
                        || !frame_len.is_multiple_of(6)
                        || frame_len > 256
                    {
                        // Unexpected initial frame — pass through untouched.
                        self.out_buf.extend_from_slice(&self.scan_buf);
                        self.scan_buf.clear();
                        self.state = H2PrefaceState::Passthrough;
                        break;
                    }
                    if self.scan_buf.len() < 9 + frame_len {
                        break;
                    }
                    let frame = self.scan_buf.split_to(9 + frame_len);
                    let mut filtered_payload = Vec::with_capacity(frame_len);
                    for entry in frame[9..].chunks_exact(6) {
                        let id = u16::from_be_bytes([entry[0], entry[1]]);
                        if id == H2_SETTING_MAX_HEADER_LIST_SIZE {
                            continue;
                        }
                        filtered_payload.extend_from_slice(entry);
                    }
                    let new_len = filtered_payload.len();
                    self.out_buf.extend_from_slice(&[
                        ((new_len >> 16) & 0xff) as u8,
                        ((new_len >> 8) & 0xff) as u8,
                        (new_len & 0xff) as u8,
                        H2_FRAME_SETTINGS,
                        0x00,
                        0x00,
                        0x00,
                        0x00,
                        0x00,
                    ]);
                    self.out_buf.extend_from_slice(&filtered_payload);

                    if self.expected_conn_window_inc > 0 {
                        let inc = self.expected_conn_window_inc.to_be_bytes();
                        self.out_buf.extend_from_slice(&[
                            0x00,
                            0x00,
                            0x04,
                            H2_FRAME_WINDOW_UPDATE,
                            0x00,
                            0x00,
                            0x00,
                            0x00,
                            0x00,
                            inc[0] & 0x7f,
                            inc[1],
                            inc[2],
                            inc[3],
                        ]);
                        self.state = H2PrefaceState::SuppressDuplicateWindowUpdate {
                            forwarded_frames: 0,
                        };
                    } else {
                        self.state = H2PrefaceState::Passthrough;
                    }
                }
                H2PrefaceState::SuppressDuplicateWindowUpdate { forwarded_frames } => {
                    if self.scan_buf.len() < 9 {
                        break;
                    }
                    let frame_len = ((self.scan_buf[0] as usize) << 16)
                        | ((self.scan_buf[1] as usize) << 8)
                        | (self.scan_buf[2] as usize);
                    let frame_type = self.scan_buf[3];
                    let flags = self.scan_buf[4];
                    let stream_id = u32::from_be_bytes([
                        self.scan_buf[5] & 0x7f,
                        self.scan_buf[6],
                        self.scan_buf[7],
                        self.scan_buf[8],
                    ]);
                    // Never buffer stream data or large frames; bail to passthrough immediately.
                    if stream_id != 0 || frame_len > 64 || forwarded_frames >= 4 {
                        self.out_buf.extend_from_slice(&self.scan_buf);
                        self.scan_buf.clear();
                        self.state = H2PrefaceState::Passthrough;
                        break;
                    }
                    if self.scan_buf.len() < 9 + frame_len {
                        break;
                    }
                    let frame = self.scan_buf.split_to(9 + frame_len);
                    if frame_type == H2_FRAME_WINDOW_UPDATE && flags == 0 && frame_len == 4 {
                        let inc =
                            u32::from_be_bytes([frame[9] & 0x7f, frame[10], frame[11], frame[12]]);
                        if inc == self.expected_conn_window_inc {
                            // Suppress the duplicate WINDOW_UPDATE we already sent right after SETTINGS.
                            self.state = H2PrefaceState::Passthrough;
                            continue;
                        }
                    }
                    self.out_buf.extend_from_slice(&frame);
                    self.state = H2PrefaceState::SuppressDuplicateWindowUpdate {
                        forwarded_frames: forwarded_frames + 1,
                    };
                }
            }
        }
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        I: AsyncWrite + Unpin,
    {
        while !self.out_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing nginx H2 preface buffer",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for NginxH2PrefaceStream<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for NginxH2PrefaceStream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state == H2PrefaceState::Passthrough && self.out_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.process_outbound(buf);
        let _ = self.poll_flush_out(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.state == H2PrefaceState::Passthrough && self.out_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let mut total = 0usize;
        for slice in bufs {
            if !slice.is_empty() {
                self.process_outbound(slice);
                total += slice.len();
            }
        }
        let _ = self.poll_flush_out(cx)?;
        Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        self.state == H2PrefaceState::Passthrough
            && self.out_buf.is_empty()
            && self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn nginx_error_pages_match_nginx_1_28_verbatim() {
        let (st, reason, body) = nginx_error_page(400, "nginx");
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(reason, "Bad Request");
        assert_eq!(
            body,
            "<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
        );
        assert_eq!(body.len(), 150);

        let (st404, _, body404) = nginx_error_page(404, "nginx");
        assert_eq!(st404, StatusCode::NOT_FOUND);
        assert_eq!(body404.len(), 146);

        let (st497, reason497, body497) = nginx_error_page(497, "nginx");
        assert_eq!(st497, StatusCode::BAD_REQUEST);
        assert_eq!(reason497, "Bad Request");
        assert!(body497.contains("400 The plain HTTP request was sent to HTTPS port"));

        let (st494, _, body494) = nginx_error_page(494, "nginx");
        assert_eq!(st494, StatusCode::BAD_REQUEST);
        assert!(body494.contains("400 Request Header Or Cookie Too Large"));
    }

    #[tokio::test]
    async fn h2_preface_stream_strips_setting_6_and_reorders_window_update_before_ack() {
        let mut raw_h2 = Vec::new();
        // Initial SETTINGS with IDs 3=128, 4=65536, 5=16777215, 6=65536 (24 bytes payload)
        raw_h2.extend_from_slice(&[0, 0, 24, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        raw_h2.extend_from_slice(&3u16.to_be_bytes());
        raw_h2.extend_from_slice(&128u32.to_be_bytes());
        raw_h2.extend_from_slice(&4u16.to_be_bytes());
        raw_h2.extend_from_slice(&65_536u32.to_be_bytes());
        raw_h2.extend_from_slice(&5u16.to_be_bytes());
        raw_h2.extend_from_slice(&16_777_215u32.to_be_bytes());
        raw_h2.extend_from_slice(&6u16.to_be_bytes());
        raw_h2.extend_from_slice(&65_536u32.to_be_bytes());
        // SETTINGS ACK (hyper sends ACK before WINDOW_UPDATE)
        raw_h2.extend_from_slice(&[0, 0, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, 0, 0, 0]);
        // Connection WINDOW_UPDATE (2_147_483_647 - 65_535 = 2_147_418_112)
        let inc: u32 = 2_147_418_112;
        raw_h2.extend_from_slice(&[0, 0, 4, H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0]);
        raw_h2.extend_from_slice(&inc.to_be_bytes());
        // Trailing stream frame
        raw_h2.extend_from_slice(&[0, 0, 2, 0x00, 0x01, 0, 0, 0, 1, b'o', b'k']);

        let sink = Vec::<u8>::new();
        let mut wrapper = NginxH2PrefaceStream::new(sink, 2_147_483_647);
        // Feed in tiny 5-byte chunks to verify arbitrary split safety
        for chunk in raw_h2.chunks(5) {
            wrapper.write_all(chunk).await.unwrap();
        }
        wrapper.flush().await.unwrap();
        let out = wrapper.inner;

        // Parse frames from output
        let mut frames = Vec::new();
        let mut pos = 0;
        while pos < out.len() {
            let len = ((out[pos] as usize) << 16)
                | ((out[pos + 1] as usize) << 8)
                | (out[pos + 2] as usize);
            let ftype = out[pos + 3];
            let flags = out[pos + 4];
            let sid = u32::from_be_bytes([
                out[pos + 5] & 0x7f,
                out[pos + 6],
                out[pos + 7],
                out[pos + 8],
            ]);
            let payload = out[pos + 9..pos + 9 + len].to_vec();
            frames.push((ftype, flags, sid, payload));
            pos += 9 + len;
        }
        assert_eq!(frames.len(), 4);
        // 1) SETTINGS with exactly 3=128, 4=65536, 5=16777215 (no 6)
        assert_eq!(frames[0].0, H2_FRAME_SETTINGS);
        assert_eq!(frames[0].1, 0);
        let settings: Vec<(u16, u32)> = frames[0]
            .3
            .chunks_exact(6)
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                )
            })
            .collect();
        assert_eq!(settings, vec![(3, 128), (4, 65_536), (5, 16_777_215)]);
        // 2) WINDOW_UPDATE(stream=0, inc=2147418112)
        assert_eq!(frames[1].0, H2_FRAME_WINDOW_UPDATE);
        assert_eq!(frames[1].2, 0);
        assert_eq!(
            u32::from_be_bytes(frames[1].3.as_slice().try_into().unwrap()),
            2_147_418_112
        );
        // 3) SETTINGS ACK
        assert_eq!(frames[2].0, H2_FRAME_SETTINGS);
        assert_eq!(frames[2].1, H2_FLAG_ACK);
        // 4) Trailing stream DATA frame intact
        assert_eq!(frames[3].0, 0x00);
        assert_eq!(frames[3].2, 1);
        assert_eq!(frames[3].3, b"ok");
    }

    #[tokio::test]
    async fn http1_stream_reorders_headers_and_replaces_synthetic_400() {
        let queue = Arc::new(Mutex::new(VecDeque::from([false])));
        let mut wrapper = NginxHttp1Stream::new(Vec::<u8>::new(), "nginx".to_owned(), queue);
        wrapper
            .write_all(
                b"HTTP/1.1 200 OK\r\nx-custom: 1\r\ncontent-length: 2\r\ncontent-type: text/plain\r\ndate: Thu, 17 Dec 2026 00:00:00 GMT\r\n\r\nok",
            )
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        let text = String::from_utf8(wrapper.into_inner()).unwrap();
        let lines: Vec<&str> = text.split("\r\n").collect();
        assert_eq!(lines[0], "HTTP/1.1 200 OK");
        assert_eq!(lines[1], "Server: nginx");
        assert!(lines[2].starts_with("Date: "));
        assert_eq!(lines[3], "Content-Type: text/plain");
        assert_eq!(lines[4], "Content-Length: 2");
        assert_eq!(lines[5], "Connection: keep-alive");
        assert_eq!(lines[6], "X-Custom: 1");
        assert_eq!(lines[7], "");
        assert_eq!(lines[8], "ok");

        // Synthetic empty-body 400 from hyper becomes nginx HTML 400 + Connection: close
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut wrapper = NginxHttp1Stream::new(Vec::<u8>::new(), "nginx".to_owned(), queue);
        wrapper
            .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        let text = String::from_utf8(wrapper.into_inner()).unwrap();
        assert!(text.contains("Server: nginx\r\n"));
        assert!(text.contains("Content-Type: text/html\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("<title>400 Bad Request</title>"));
    }
}
