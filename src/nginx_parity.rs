use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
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
    let date = httpdate::fmt_http_date(SystemTime::now());
    let conn = if close { "close" } else { "keep-alive" };
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason).as_bytes());
    if !server_label.is_empty() {
        out.extend_from_slice(format!("Server: {server_label}\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Date: {date}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
            body.len(),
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

/// Replaces `Server` header when configured (e.g. `Server: nginx`), strips it when
/// `server_header` is explicitly `off` (`Some("")`), or leaves headers untouched when `None`.
pub(crate) fn apply_server_header(headers: &mut HeaderMap, server_header: Option<&str>) {
    let Some(value) = server_header else {
        return;
    };
    if value.is_empty() {
        headers.remove(header::SERVER);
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
/// Shared queue carrying per-response custom `(raw_name, value)` headers in exact configured case & order.
pub(crate) type PendingResponseHeadersQueue = Arc<Mutex<VecDeque<Vec<(String, String)>>>>;
/// Shared queue telling `NginxHttp1Stream` whether each in-flight request used `HTTP/1.0`.
pub(crate) type PendingHttp10Queue = Arc<Mutex<VecDeque<bool>>>;
/// Shared queue telling `NginxHttp1Stream` whether a route explicitly deleted `Server`.
pub(crate) type PendingServerSuppressQueue = Arc<Mutex<VecDeque<bool>>>;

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
/// - Reorders every HTTP/1.1 response header block into exact nginx order with Title-Case names
///   while preserving configured case & order for custom `respond` / `header` / `header_down` directives;
/// - Ensures `Server`, `Date`, and `Connection` headers match nginx;
/// - Upgrades `HTTP/1.0` responses to `HTTP/1.1` + `Connection: close`;
/// - Replaces hyper's empty-body synthetic `400`/`408`/`414`/`431` responses with byte-identical
///   nginx HTML error pages (`400`, `408`, `414`, `494`) and `Connection: close`.
pub(crate) struct NginxHttp1Stream<I> {
    inner: I,
    server_header: String,
    pending_heads: PendingHeadQueue,
    pending_response_headers: PendingResponseHeadersQueue,
    pending_http10: PendingHttp10Queue,
    pending_server_suppress: PendingServerSuppressQueue,
    max_request_line_size: Option<usize>,
    first_line_bytes: usize,
    first_line_checked: bool,
    first_line_too_long: bool,
    state: Http1WriteState,
    head_buf: BytesMut,
    out_buf: BytesMut,
    chunk_line_buf: Vec<u8>,
    saw_response: bool,
}

impl<I> NginxHttp1Stream<I> {
    #[cfg(test)]
    pub(crate) fn new(inner: I, server_header: String, pending_heads: PendingHeadQueue) -> Self {
        Self::with_queues(
            inner,
            server_header,
            pending_heads,
            Default::default(),
            Default::default(),
            Default::default(),
            None,
        )
    }

    pub(crate) fn with_queues(
        inner: I,
        server_header: String,
        pending_heads: PendingHeadQueue,
        pending_response_headers: PendingResponseHeadersQueue,
        pending_http10: PendingHttp10Queue,
        pending_server_suppress: PendingServerSuppressQueue,
        max_request_line_size: Option<usize>,
    ) -> Self {
        Self {
            inner,
            server_header,
            pending_heads,
            pending_response_headers,
            pending_http10,
            pending_server_suppress,
            max_request_line_size,
            first_line_bytes: 0,
            first_line_checked: false,
            first_line_too_long: false,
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

    pub(crate) fn first_line_too_long(&self) -> bool {
        self.first_line_too_long
    }

    fn take_is_head(&self) -> bool {
        self.pending_heads
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(false)
    }

    fn take_response_headers(&self) -> Vec<(String, String)> {
        self.pending_response_headers
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or_default()
    }

    fn take_is_http10(&self) -> bool {
        self.pending_http10
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(false)
    }

    fn take_suppress_server(&self) -> bool {
        self.pending_server_suppress
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(false)
    }

    fn enter_passthrough(&mut self) {
        if !self.head_buf.is_empty() {
            self.out_buf.extend_from_slice(&self.head_buf);
            self.head_buf.clear();
        }
        self.chunk_line_buf.clear();
        if let Ok(mut q) = self.pending_heads.lock() {
            q.clear();
        }
        if let Ok(mut q) = self.pending_response_headers.lock() {
            q.clear();
        }
        if let Ok(mut q) = self.pending_http10.lock() {
            q.clear();
        }
        if let Ok(mut q) = self.pending_server_suppress.lock() {
            q.clear();
        }
        self.state = Http1WriteState::Passthrough;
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
                        self.enter_passthrough();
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
                    // Stitch split `\r` + `\n` across writes BEFORE scanning `input` for `\r\n`!
                    if self.chunk_line_buf.last() == Some(&b'\r') {
                        if input[0] == b'\n' {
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
                                    self.enter_passthrough();
                                }
                            }
                            continue;
                        } else {
                            self.enter_passthrough();
                            continue;
                        }
                    }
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
                                self.enter_passthrough();
                            }
                        }
                    } else {
                        self.out_buf.extend_from_slice(input);
                        if self.chunk_line_buf.len() + input.len() > 256 {
                            self.enter_passthrough();
                        } else {
                            self.chunk_line_buf.extend_from_slice(input);
                        }
                        return;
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
            self.enter_passthrough();
            return;
        };
        let status_line = &raw_head[..first_line_end];
        let status_code = parse_status_code(status_line);
        let Some(status_code) = status_code else {
            self.out_buf.extend_from_slice(raw_head);
            self.enter_passthrough();
            return;
        };

        let is_interim = (100..200).contains(&status_code) && status_code != 101;
        if is_interim {
            self.out_buf.extend_from_slice(raw_head);
            self.state = Http1WriteState::ResponseHead;
            return;
        }
        let was_first_line_too_long = self.first_line_too_long;
        self.first_line_bytes = 0;
        self.first_line_checked = false;
        self.first_line_too_long = false;
        if status_code == 101 {
            self.out_buf.extend_from_slice(raw_head);
            self.enter_passthrough();
            return;
        }

        // Parse header lines (safely guarding headerless 204/304 where hdr_start > hdr_end)
        let hdr_start = first_line_end + 2;
        let hdr_end = raw_head.len().saturating_sub(4);
        let header_block = if hdr_start <= hdr_end {
            &raw_head[hdr_start..hdr_end]
        } else {
            &[]
        };
        let mut parsed_headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(12);
        let mut has_date = false;
        let mut has_content_type = false;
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
            if name_raw.eq_ignore_ascii_case(b"date") {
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
            } else if name_raw.eq_ignore_ascii_case(b"connection")
                && val_raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"close"))
            {
                connection_close = true;
            }
            parsed_headers.push((name_raw.to_vec(), val_raw.to_vec()));
        }

        // Hyper's built-in parser/timeout error responses (400, 408, 414, 431) never invoke
        // `service_fn` (so `pending_heads` is empty), have an empty body (`Content-Length: 0`),
        // and lack `Content-Type`. Replace only those with byte-identical nginx HTML pages.
        let has_pending_service_response = self
            .pending_heads
            .lock()
            .ok()
            .is_some_and(|q| !q.is_empty());
        let is_hyper_synthetic_error = !has_pending_service_response
            && matches!(status_code, 400 | 408 | 414 | 431)
            && !has_content_type
            && content_length.unwrap_or(0) == 0
            && !is_chunked;
        if is_hyper_synthetic_error {
            let nginx_code = if status_code == 431 {
                if was_first_line_too_long { 414 } else { 494 }
            } else {
                status_code
            };
            let page = format_nginx_error_http1(nginx_code, &self.server_header, false, true);
            self.out_buf.extend_from_slice(&page);
            self.state = Http1WriteState::CloseBody;
            return;
        }

        let is_head = self.take_is_head();
        let ordered_custom = self.take_response_headers();
        let is_http10 = self.take_is_http10() || status_line.starts_with(b"HTTP/1.0 ");
        let suppress_server = self.take_suppress_server();

        let explicit_server_in_ordered = ordered_custom
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("server"));

        let mut ranked_headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(8);
        let mut custom_other: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut custom_candidates: Vec<Option<(Vec<u8>, Vec<u8>)>> = Vec::new();

        for (name_raw, val_raw) in parsed_headers {
            if name_raw.eq_ignore_ascii_case(b"server") && !explicit_server_in_ordered {
                continue;
            }
            if name_raw.eq_ignore_ascii_case(b"connection") {
                continue;
            }
            if nginx_header_rank(&name_raw) < 100 {
                let name = if let Some((raw_custom, _)) = ordered_custom
                    .iter()
                    .rev()
                    .find(|(k, _)| k.as_bytes().eq_ignore_ascii_case(&name_raw))
                {
                    if name_raw.eq_ignore_ascii_case(b"server")
                        || name_raw.eq_ignore_ascii_case(b"content-type")
                        || name_raw.eq_ignore_ascii_case(b"etag")
                        || name_raw.eq_ignore_ascii_case(b"last-modified")
                    {
                        canonical_http1_header_name(&name_raw).into_owned()
                    } else {
                        raw_custom.as_bytes().to_vec()
                    }
                } else {
                    canonical_http1_header_name(&name_raw).into_owned()
                };
                ranked_headers.push((name, val_raw));
            } else if ordered_custom
                .iter()
                .any(|(k, _)| k.as_bytes().eq_ignore_ascii_case(&name_raw))
            {
                custom_candidates.push(Some((name_raw, val_raw)));
            } else {
                custom_other.push((canonical_http1_header_name(&name_raw).into_owned(), val_raw));
            }
        }

        if !explicit_server_in_ordered && !suppress_server && !self.server_header.is_empty() {
            ranked_headers.push((b"Server".to_vec(), self.server_header.as_bytes().to_vec()));
        }
        if !has_date {
            let date = httpdate::fmt_http_date(SystemTime::now());
            ranked_headers.push((b"Date".to_vec(), date.into_bytes()));
        }
        if is_http10 || matches!(status_code, 400 | 408 | 413 | 414) {
            connection_close = true;
        }
        ranked_headers.push((
            b"Connection".to_vec(),
            if connection_close {
                b"close".to_vec()
            } else {
                b"keep-alive".to_vec()
            },
        ));

        // Stable sort standard nginx headers into exact nginx rank order.
        ranked_headers.sort_by_key(|(name, _)| nginx_header_rank(name));

        // Reconstruct custom rank-100 headers in exact configured case and order.
        let mut custom_ordered: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(ordered_custom.len());
        for (raw_name, raw_val) in &ordered_custom {
            if nginx_header_rank(raw_name.as_bytes()) < 100 {
                continue;
            }
            let matched_idx = custom_candidates
                .iter()
                .position(|slot| {
                    slot.as_ref().is_some_and(|(n, v)| {
                        n.eq_ignore_ascii_case(raw_name.as_bytes()) && v == raw_val.as_bytes()
                    })
                })
                .or_else(|| {
                    custom_candidates.iter().position(|slot| {
                        slot.as_ref()
                            .is_some_and(|(n, _)| n.eq_ignore_ascii_case(raw_name.as_bytes()))
                    })
                });
            if let Some(idx) = matched_idx
                && let Some((_, val)) = custom_candidates[idx].take()
            {
                custom_ordered.push((raw_name.as_bytes().to_vec(), val));
            }
        }
        for (orig_name, val) in custom_candidates.into_iter().flatten() {
            // Unmatched extra copies (if any) keep canonical name after ordered ones.
            custom_other.push((canonical_http1_header_name(&orig_name).into_owned(), val));
        }

        let mut headers = ranked_headers;
        headers.extend(custom_other);
        headers.extend(custom_ordered);

        // Rewrite nginx status reason for 408/413/414 and upgrade HTTP/1.0 -> HTTP/1.1.
        let rewritten_status_line: Option<Cow<'_, [u8]>> = match status_code {
            408 => Some(Cow::Borrowed(b"HTTP/1.1 408 Request Time-out")),
            413 => Some(Cow::Borrowed(b"HTTP/1.1 413 Request Entity Too Large")),
            414 => Some(Cow::Borrowed(b"HTTP/1.1 414 Request-URI Too Large")),
            _ if is_http10 => {
                if let Some(rest) = status_line.strip_prefix(b"HTTP/1.0 ") {
                    let mut line = Vec::with_capacity(status_line.len());
                    line.extend_from_slice(b"HTTP/1.1 ");
                    line.extend_from_slice(rest);
                    Some(Cow::Owned(line))
                } else {
                    None
                }
            }
            _ => None,
        };
        self.out_buf
            .extend_from_slice(rewritten_status_line.as_deref().unwrap_or(status_line));
        self.out_buf.extend_from_slice(b"\r\n");
        for (name, val) in &headers {
            self.out_buf.extend_from_slice(name);
            self.out_buf.extend_from_slice(b": ");
            self.out_buf.extend_from_slice(val);
            self.out_buf.extend_from_slice(b"\r\n");
        }
        self.out_buf.extend_from_slice(b"\r\n");

        self.state = if is_head || matches!(status_code, 204 | 304) {
            if connection_close {
                Http1WriteState::CloseBody
            } else {
                Http1WriteState::ResponseHead
            }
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
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll
            && !self.first_line_checked
            && let Some(limit) = self.max_request_line_size
        {
            let newly_read = &buf.filled()[before..];
            if let Some(pos) = newly_read.iter().position(|&b| b == b'\n') {
                if self.first_line_bytes + pos + 1 > limit {
                    self.first_line_too_long = true;
                }
                self.first_line_checked = true;
            } else {
                self.first_line_bytes = self.first_line_bytes.saturating_add(newly_read.len());
                if self.first_line_bytes > limit {
                    self.first_line_too_long = true;
                    self.first_line_checked = true;
                }
            }
        }
        poll
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for NginxHttp1Stream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.out_buf.is_empty() {
            match self.state {
                Http1WriteState::Passthrough => {
                    return Pin::new(&mut self.inner).poll_write(cx, buf);
                }
                Http1WriteState::CloseBody => {
                    self.enter_passthrough();
                    return Pin::new(&mut self.inner).poll_write(cx, buf);
                }
                Http1WriteState::FixedBody(remaining) if !buf.is_empty() => {
                    let direct_len = buf.len().min(remaining);
                    return match Pin::new(&mut self.inner).poll_write(cx, &buf[..direct_len]) {
                        Poll::Ready(Ok(n)) => {
                            let rem = remaining - n;
                            self.state = if rem == 0 {
                                Http1WriteState::ResponseHead
                            } else {
                                Http1WriteState::FixedBody(rem)
                            };
                            Poll::Ready(Ok(n))
                        }
                        other => other,
                    };
                }
                Http1WriteState::ChunkData(remaining) if !buf.is_empty() => {
                    let direct_len = buf.len().min(remaining);
                    return match Pin::new(&mut self.inner).poll_write(cx, &buf[..direct_len]) {
                        Poll::Ready(Ok(n)) => {
                            let rem = remaining - n;
                            self.state = if rem == 0 {
                                Http1WriteState::ChunkDataCrLf(2)
                            } else {
                                Http1WriteState::ChunkData(rem)
                            };
                            Poll::Ready(Ok(n))
                        }
                        other => other,
                    };
                }
                _ => {}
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
        if !self.head_buf.is_empty() {
            self.enter_passthrough();
        }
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
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.out_buf.is_empty() {
            match self.state {
                Http1WriteState::Passthrough => {
                    return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
                }
                Http1WriteState::CloseBody => {
                    self.enter_passthrough();
                    return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
                }
                Http1WriteState::FixedBody(remaining) => {
                    let total_len: usize = bufs.iter().map(|s| s.len()).sum();
                    if total_len > 0 && total_len <= remaining {
                        return match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
                            Poll::Ready(Ok(n)) => {
                                let rem = remaining - n;
                                self.state = if rem == 0 {
                                    Http1WriteState::ResponseHead
                                } else {
                                    Http1WriteState::FixedBody(rem)
                                };
                                Poll::Ready(Ok(n))
                            }
                            other => other,
                        };
                    } else if let Some(first) = bufs.iter().find(|s| !s.is_empty()) {
                        let direct_len = first.len().min(remaining);
                        return match Pin::new(&mut self.inner).poll_write(cx, &first[..direct_len])
                        {
                            Poll::Ready(Ok(n)) => {
                                let rem = remaining - n;
                                self.state = if rem == 0 {
                                    Http1WriteState::ResponseHead
                                } else {
                                    Http1WriteState::FixedBody(rem)
                                };
                                Poll::Ready(Ok(n))
                            }
                            other => other,
                        };
                    }
                }
                Http1WriteState::ChunkData(remaining) => {
                    let total_len: usize = bufs.iter().map(|s| s.len()).sum();
                    if total_len > 0 && total_len <= remaining {
                        return match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
                            Poll::Ready(Ok(n)) => {
                                let rem = remaining - n;
                                self.state = if rem == 0 {
                                    Http1WriteState::ChunkDataCrLf(2)
                                } else {
                                    Http1WriteState::ChunkData(rem)
                                };
                                Poll::Ready(Ok(n))
                            }
                            other => other,
                        };
                    } else if let Some(first) = bufs.iter().find(|s| !s.is_empty()) {
                        let direct_len = first.len().min(remaining);
                        return match Pin::new(&mut self.inner).poll_write(cx, &first[..direct_len])
                        {
                            Poll::Ready(Ok(n)) => {
                                let rem = remaining - n;
                                self.state = if rem == 0 {
                                    Http1WriteState::ChunkDataCrLf(2)
                                } else {
                                    Http1WriteState::ChunkData(rem)
                                };
                                Poll::Ready(Ok(n))
                            }
                            other => other,
                        };
                    }
                }
                _ => {}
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
        matches!(
            self.state,
            Http1WriteState::Passthrough
                | Http1WriteState::CloseBody
                | Http1WriteState::FixedBody(_)
                | Http1WriteState::ChunkData(_)
        ) && self.out_buf.is_empty()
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

const H2_FRAME_DATA: u8 = 0x00;
const H2_FRAME_HEADERS: u8 = 0x01;
const H2_FRAME_RST_STREAM: u8 = 0x03;
const H2_FRAME_SETTINGS: u8 = 0x04;
const H2_FRAME_WINDOW_UPDATE: u8 = 0x08;
const H2_FLAG_END_STREAM: u8 = 0x01;
const H2_FLAG_ACK: u8 = 0x01;
const H2_SETTING_INITIAL_WINDOW_SIZE: u16 = 0x0004;
const H2_SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x0006;
const H2_DEFAULT_CONN_WINDOW: u32 = 65_535;
const H2_DEFAULT_STREAM_WINDOW: u32 = 65_536;
const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_TRACKED_H2_STREAMS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H2PrefaceState {
    InterceptInitialSettings,
    SuppressDuplicateWindowUpdate { forwarded_frames: u8 },
    Passthrough,
}

#[derive(Debug, Default)]
struct OutboundFrameTracker {
    hdr: [u8; 9],
    hdr_len: usize,
    payload_rem: usize,
}

impl OutboundFrameTracker {
    #[inline]
    fn is_at_frame_boundary(&self) -> bool {
        self.hdr_len == 0 && self.payload_rem == 0
    }

    fn track(&mut self, data: &[u8], stream_wu_granted: &mut HashMap<u32, u32>) {
        let mut idx = 0usize;
        while idx < data.len() {
            if self.payload_rem == 0 {
                let need = 9 - self.hdr_len;
                let take = (data.len() - idx).min(need);
                self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&data[idx..idx + take]);
                self.hdr_len += take;
                idx += take;
                if self.hdr_len < 9 {
                    continue;
                }
                self.hdr_len = 0;
                let frame_len = ((self.hdr[0] as usize) << 16)
                    | ((self.hdr[1] as usize) << 8)
                    | (self.hdr[2] as usize);
                let frame_type = self.hdr[3];
                let stream_id =
                    u32::from_be_bytes([self.hdr[5] & 0x7f, self.hdr[6], self.hdr[7], self.hdr[8]]);
                self.payload_rem = frame_len;
                if frame_type == H2_FRAME_RST_STREAM && stream_id != 0 {
                    stream_wu_granted.remove(&stream_id);
                }
                continue;
            }
            let take = (data.len() - idx).min(self.payload_rem);
            self.payload_rem -= take;
            idx += take;
        }
    }

    fn track_vectored(
        &mut self,
        bufs: &[IoSlice<'_>],
        mut written: usize,
        stream_wu_granted: &mut HashMap<u32, u32>,
    ) {
        for slice in bufs {
            if written == 0 {
                break;
            }
            let take = slice.len().min(written);
            if take > 0 {
                self.track(&slice[..take], stream_wu_granted);
                written -= take;
            }
        }
    }
}

/// Wraps an HTTP/2 server stream when `h2_profile nginx` is active so that the server
/// connection preface matches nginx 1.28 byte-for-byte:
/// 1. Strips hyper's extra `SETTINGS_MAX_HEADER_LIST_SIZE` (ID 6) from the initial `SETTINGS` frame
///    and rewrites `SETTINGS_INITIAL_WINDOW_SIZE` (ID 4) on the wire to `65_536`;
/// 2. Emits `SETTINGS -> WINDOW_UPDATE(stream=0, inc) -> SETTINGS ACK` in exact nginx order;
/// 3. Suppresses the duplicate `WINDOW_UPDATE` emitted later by `h2`, then switches to zero-copy
///    outbound passthrough while emitting progressive per-stream `WINDOW_UPDATE(stream_id, delta)`
///    frames as inbound `DATA` frames arrive up to `stream_window_limit - 65_536`.
pub(crate) struct NginxH2PrefaceStream<I> {
    inner: I,
    expected_conn_window_inc: u32,
    stream_window_budget: u32,
    state: H2PrefaceState,
    scan_buf: BytesMut,
    out_buf: BytesMut,
    deferred_wu_buf: BytesMut,
    needs_inner_flush: bool,
    out_tracker: OutboundFrameTracker,
    in_preface_pos: usize,
    in_invalid: bool,
    in_hdr: [u8; 9],
    in_hdr_len: usize,
    in_payload_rem: usize,
    in_frame_type: u8,
    in_frame_flags: u8,
    in_stream_id: u32,
    stream_wu_granted: HashMap<u32, u32>,
}

impl<I> NginxH2PrefaceStream<I> {
    #[cfg(test)]
    pub(crate) fn new(inner: I, target_conn_window: u32) -> Self {
        Self::with_stream_window(inner, target_conn_window, H2_DEFAULT_STREAM_WINDOW)
    }

    pub(crate) fn with_stream_window(
        inner: I,
        target_conn_window: u32,
        target_stream_window: u32,
    ) -> Self {
        let expected_conn_window_inc = target_conn_window.saturating_sub(H2_DEFAULT_CONN_WINDOW);
        let stream_window_budget = target_stream_window.saturating_sub(H2_DEFAULT_STREAM_WINDOW);
        Self {
            inner,
            expected_conn_window_inc,
            stream_window_budget,
            state: H2PrefaceState::InterceptInitialSettings,
            scan_buf: BytesMut::with_capacity(64),
            out_buf: BytesMut::with_capacity(64),
            deferred_wu_buf: BytesMut::new(),
            needs_inner_flush: false,
            out_tracker: OutboundFrameTracker::default(),
            in_preface_pos: 0,
            in_invalid: false,
            in_hdr: [0u8; 9],
            in_hdr_len: 0,
            in_payload_rem: 0,
            in_frame_type: 0,
            in_frame_flags: 0,
            in_stream_id: 0,
            stream_wu_granted: HashMap::new(),
        }
    }

    #[inline]
    fn is_at_outbound_frame_boundary(&self) -> bool {
        self.out_buf.is_empty() && self.out_tracker.is_at_frame_boundary()
    }

    fn promote_deferred_window_updates(&mut self) {
        if self.state == H2PrefaceState::Passthrough
            && self.is_at_outbound_frame_boundary()
            && !self.deferred_wu_buf.is_empty()
        {
            let deferred = self.deferred_wu_buf.split();
            self.out_buf.extend_from_slice(&deferred);
        }
    }

    fn append_window_update(dst: &mut BytesMut, stream_id: u32, inc: u32) {
        let sid = stream_id.to_be_bytes();
        let val = inc.to_be_bytes();
        dst.extend_from_slice(&[
            0x00,
            0x00,
            0x04,
            H2_FRAME_WINDOW_UPDATE,
            0x00,
            sid[0] & 0x7f,
            sid[1],
            sid[2],
            sid[3],
            val[0] & 0x7f,
            val[1],
            val[2],
            val[3],
        ]);
    }

    fn process_inbound_for_window_updates(&mut self, data: &[u8]) {
        if self.stream_window_budget == 0 || self.in_invalid || data.is_empty() {
            return;
        }
        let mut pending: Vec<(u32, u32)> = Vec::new();
        let mut idx = 0usize;
        while idx < data.len() {
            if self.in_preface_pos < H2_CLIENT_PREFACE.len() {
                if data[idx] != H2_CLIENT_PREFACE[self.in_preface_pos] {
                    self.in_invalid = true;
                    break;
                }
                self.in_preface_pos += 1;
                idx += 1;
                continue;
            }
            if self.in_payload_rem == 0 {
                let need = 9 - self.in_hdr_len;
                let take = (data.len() - idx).min(need);
                self.in_hdr[self.in_hdr_len..self.in_hdr_len + take]
                    .copy_from_slice(&data[idx..idx + take]);
                self.in_hdr_len += take;
                idx += take;
                if self.in_hdr_len < 9 {
                    continue;
                }
                self.in_hdr_len = 0;
                let frame_len = ((self.in_hdr[0] as usize) << 16)
                    | ((self.in_hdr[1] as usize) << 8)
                    | (self.in_hdr[2] as usize);
                self.in_frame_type = self.in_hdr[3];
                self.in_frame_flags = self.in_hdr[4];
                self.in_stream_id = u32::from_be_bytes([
                    self.in_hdr[5] & 0x7f,
                    self.in_hdr[6],
                    self.in_hdr[7],
                    self.in_hdr[8],
                ]);
                self.in_payload_rem = frame_len;
                if frame_len == 0
                    && (((self.in_frame_type == H2_FRAME_DATA
                        || self.in_frame_type == H2_FRAME_HEADERS)
                        && (self.in_frame_flags & H2_FLAG_END_STREAM) != 0)
                        || self.in_frame_type == H2_FRAME_RST_STREAM)
                {
                    self.stream_wu_granted.remove(&self.in_stream_id);
                }
                continue;
            }
            let take = (data.len() - idx).min(self.in_payload_rem);
            self.in_payload_rem -= take;
            idx += take;
            let frame_has_end_stream = (self.in_frame_type == H2_FRAME_DATA
                || self.in_frame_type == H2_FRAME_HEADERS)
                && (self.in_frame_flags & H2_FLAG_END_STREAM) != 0;
            if self.in_frame_type == H2_FRAME_DATA
                && self.in_stream_id != 0
                && take > 0
                && !frame_has_end_stream
            {
                let sid = self.in_stream_id;
                if self.stream_wu_granted.contains_key(&sid)
                    || self.stream_wu_granted.len() < MAX_TRACKED_H2_STREAMS
                {
                    let granted = self.stream_wu_granted.entry(sid).or_insert(0);
                    let remaining = self.stream_window_budget.saturating_sub(*granted);
                    if remaining > 0 {
                        *granted += remaining;
                        if let Some(last) = pending.iter_mut().find(|(s, _)| *s == sid) {
                            last.1 = last.1.saturating_add(remaining);
                        } else {
                            pending.push((sid, remaining));
                        }
                    }
                }
            }
            if self.in_payload_rem == 0
                && (frame_has_end_stream || self.in_frame_type == H2_FRAME_RST_STREAM)
            {
                self.stream_wu_granted.remove(&self.in_stream_id);
            }
        }
        let at_boundary =
            self.state == H2PrefaceState::Passthrough && self.is_at_outbound_frame_boundary();
        let dst = if at_boundary {
            if !self.deferred_wu_buf.is_empty() {
                self.out_buf.extend_from_slice(&self.deferred_wu_buf);
                self.deferred_wu_buf.clear();
            }
            &mut self.out_buf
        } else {
            &mut self.deferred_wu_buf
        };
        for (sid, delta) in pending {
            if delta > 0 {
                Self::append_window_update(dst, sid, delta);
            }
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
                    for entry in frame[9..].as_chunks::<6>().0 {
                        let id = u16::from_be_bytes([entry[0], entry[1]]);
                        if id == H2_SETTING_MAX_HEADER_LIST_SIZE {
                            continue;
                        }
                        if id == H2_SETTING_INITIAL_WINDOW_SIZE && self.stream_window_budget > 0 {
                            filtered_payload.extend_from_slice(&id.to_be_bytes());
                            filtered_payload
                                .extend_from_slice(&H2_DEFAULT_STREAM_WINDOW.to_be_bytes());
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
        loop {
            while !self.out_buf.is_empty() {
                match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero flushing nginx H2 preface buffer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.needs_inner_flush = true;
                        self.out_tracker
                            .track(&self.out_buf[..n], &mut self.stream_wu_granted);
                        self.out_buf.advance(n);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.state == H2PrefaceState::Passthrough
                && self.is_at_outbound_frame_boundary()
                && !self.deferred_wu_buf.is_empty()
            {
                let deferred = self.deferred_wu_buf.split();
                self.out_buf.extend_from_slice(&deferred);
                continue;
            }
            break;
        }
        if self.needs_inner_flush {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.needs_inner_flush = false;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> AsyncRead for NginxH2PrefaceStream<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.promote_deferred_window_updates();
        if self.state == H2PrefaceState::Passthrough
            && (!self.out_buf.is_empty() || self.needs_inner_flush)
        {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let newly_read = &buf.filled()[before..];
            if !newly_read.is_empty() {
                self.process_inbound_for_window_updates(newly_read);
                if self.state == H2PrefaceState::Passthrough
                    && (!self.out_buf.is_empty() || self.needs_inner_flush)
                {
                    let _ = self.poll_flush_out(cx);
                }
            }
        }
        poll
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for NginxH2PrefaceStream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.promote_deferred_window_updates();
        if !self.out_buf.is_empty() || self.needs_inner_flush {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.state == H2PrefaceState::Passthrough && self.out_buf.is_empty() {
            let this = self.get_mut();
            let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &poll
                && *n > 0
            {
                this.out_tracker
                    .track(&buf[..*n], &mut this.stream_wu_granted);
                this.promote_deferred_window_updates();
                if !this.out_buf.is_empty() || this.needs_inner_flush {
                    let _ = this.poll_flush_out(cx);
                }
            }
            return poll;
        }
        self.process_outbound(buf);
        let _ = self.poll_flush_out(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.promote_deferred_window_updates();
        match self.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.promote_deferred_window_updates();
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
        self.promote_deferred_window_updates();
        if !self.out_buf.is_empty() || self.needs_inner_flush {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.state == H2PrefaceState::Passthrough && self.out_buf.is_empty() {
            let this = self.get_mut();
            let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
            if let Poll::Ready(Ok(n)) = &poll
                && *n > 0
            {
                this.out_tracker
                    .track_vectored(bufs, *n, &mut this.stream_wu_granted);
                this.promote_deferred_window_updates();
                if !this.out_buf.is_empty() || this.needs_inner_flush {
                    let _ = this.poll_flush_out(cx);
                }
            }
            return poll;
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
            && !self.needs_inner_flush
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
            .as_chunks::<6>()
            .0
            .iter()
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
    async fn h2_preface_rewrites_stream_window_to_64k_and_emits_progressive_window_updates() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let mut wrapper =
            NginxH2PrefaceStream::with_stream_window(server, 2_147_483_647, 4 * 1024 * 1024);

        // Outbound server SETTINGS with internal 4 MiB window -> wire gets 65_536!
        let mut srv_preface = Vec::new();
        srv_preface.extend_from_slice(&[0, 0, 18, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&3u16.to_be_bytes());
        srv_preface.extend_from_slice(&128u32.to_be_bytes());
        srv_preface.extend_from_slice(&4u16.to_be_bytes());
        srv_preface.extend_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
        srv_preface.extend_from_slice(&6u16.to_be_bytes());
        srv_preface.extend_from_slice(&65_536u32.to_be_bytes());
        srv_preface.extend_from_slice(&[0, 0, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&[0, 0, 4, H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&2_147_418_112u32.to_be_bytes());
        wrapper.write_all(&srv_preface).await.unwrap();
        wrapper.flush().await.unwrap();

        // Client reads SETTINGS -> WINDOW_UPDATE(0) -> SETTINGS ACK
        use tokio::io::AsyncReadExt;
        let mut hdr = [0u8; 9];
        client.read_exact(&mut hdr).await.unwrap();
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        let settings: Vec<(u16, u32)> = payload
            .as_chunks::<6>()
            .0
            .iter()
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                )
            })
            .collect();
        assert_eq!(settings, vec![(3, 128), (4, 65_536)]);

        // Drain WINDOW_UPDATE(0) and SETTINGS ACK
        client.read_exact(&mut hdr).await.unwrap();
        let mut wu0 = [0u8; 4];
        client.read_exact(&mut wu0).await.unwrap();
        client.read_exact(&mut hdr).await.unwrap();

        // Client writes H2 preface + HEADERS(sid=1) + 32KiB DATA(sid=1), keeping read half open
        // to receive the progressive WINDOW_UPDATE emitted on the wire.
        let (mut cr, mut cw) = tokio::io::split(client);
        cw.write_all(H2_CLIENT_PREFACE).await.unwrap();
        cw.write_all(&[0, 0, 0, H2_FRAME_HEADERS, 0x04, 0, 0, 0, 1])
            .await
            .unwrap();
        let mut data_frame = vec![0x00, 0x80, 0x00, H2_FRAME_DATA, 0x00, 0, 0, 0, 1];
        data_frame.extend(std::iter::repeat_n(b'a', 32_768));
        cw.write_all(&data_frame).await.unwrap();
        cw.shutdown().await.unwrap();

        let srv_task = tokio::spawn(async move {
            let mut read_sink = Vec::new();
            wrapper.read_to_end(&mut read_sink).await.unwrap();
            wrapper
        });

        cr.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[3], H2_FRAME_WINDOW_UPDATE);
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        assert_eq!(sid, 1);
        let mut wu_payload = [0u8; 4];
        cr.read_exact(&mut wu_payload).await.unwrap();
        let inc = u32::from_be_bytes(wu_payload) & 0x7fff_ffff;
        assert_eq!(inc, 4 * 1024 * 1024 - 65_536);

        let wrapper = srv_task.await.unwrap();
        assert_eq!(
            wrapper.stream_wu_granted.get(&1).copied(),
            Some(4 * 1024 * 1024 - 65_536),
            "should emit progressive WINDOW_UPDATE up to stream_window_limit - 65536"
        );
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

        // MED-02: Application empty 400 (pending_heads non-empty) must NOT be replaced with HTML
        // and must pop the queue cleanly (including for HEAD).
        let queue = Arc::new(Mutex::new(VecDeque::from([true])));
        let mut wrapper =
            NginxHttp1Stream::new(Vec::<u8>::new(), String::new(), Arc::clone(&queue));
        wrapper
            .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        let text = String::from_utf8(wrapper.into_inner()).unwrap();
        assert!(queue.lock().unwrap().is_empty());
        assert!(!text.contains("<title>"));
        assert!(!text.contains("Server:"));

        // MED-02: format_nginx_error_http1 omits Server header when server_label is empty.
        let err_no_server =
            String::from_utf8(format_nginx_error_http1(400, "", false, true)).unwrap();
        assert!(!err_no_server.contains("Server:"));
    }

    #[tokio::test]
    async fn headerless_204_and_304_do_not_panic_and_emit_nginx_headers() {
        for raw in [
            b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
            b"HTTP/1.1 304 Not Modified\r\n\r\n".as_slice(),
        ] {
            let queue = Arc::new(Mutex::new(VecDeque::from([false])));
            let mut wrapper = NginxHttp1Stream::new(Vec::<u8>::new(), "nginx".to_owned(), queue);
            wrapper.write_all(raw).await.unwrap();
            wrapper.flush().await.unwrap();
            let text = String::from_utf8(wrapper.into_inner()).unwrap();
            assert!(text.contains("Server: nginx\r\n"), "{text}");
            assert!(text.contains("Connection: keep-alive\r\n"), "{text}");
            assert!(text.ends_with("\r\n\r\n"), "{text}");
        }
    }

    #[tokio::test]
    async fn http1_stream_forwards_bodies_zerocopy_and_preserves_custom_header_case_order() {
        // 1) Zero-copy FixedBody + ChunkData + CloseBody passthrough
        let queue = Arc::new(Mutex::new(VecDeque::from([false, false])));
        let mut wrapper = NginxHttp1Stream::new(Vec::<u8>::new(), "nginx".to_owned(), queue);
        wrapper
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n")
            .await
            .unwrap();
        assert!(wrapper.out_buf.is_empty());
        assert_eq!(wrapper.state, Http1WriteState::FixedBody(10));
        let n = wrapper.write(b"0123456789").await.unwrap();
        assert_eq!(n, 10);
        assert!(wrapper.out_buf.is_empty());
        assert_eq!(wrapper.state, Http1WriteState::ResponseHead);

        // CloseBody transitions to Passthrough directly
        wrapper
            .write_all(b"HTTP/1.1 200 OK\r\nserver: Apache\r\n\r\n")
            .await
            .unwrap();
        assert!(wrapper.out_buf.is_empty());
        assert_eq!(wrapper.state, Http1WriteState::CloseBody);
        let n = wrapper.write(b"streamed").await.unwrap();
        assert_eq!(n, 8);
        assert_eq!(wrapper.state, Http1WriteState::Passthrough);
        let out = String::from_utf8(wrapper.into_inner()).unwrap();
        assert!(out.contains("0123456789"));
        assert!(out.contains("Server: nginx\r\n"));
        assert!(!out.contains("Apache"));
        assert!(out.ends_with("streamed"));

        // 2) Custom header case/order preservation + HTTP/1.0 -> HTTP/1.1 + Connection: close
        let heads = Arc::new(Mutex::new(VecDeque::from([false])));
        let resp_headers = Arc::new(Mutex::new(VecDeque::from([vec![
            ("x-Second-Header".to_owned(), "2".to_owned()),
            ("X-first-header".to_owned(), "1".to_owned()),
        ]])));
        let http10 = Arc::new(Mutex::new(VecDeque::from([true])));
        let mut wrapper = NginxHttp1Stream::with_queues(
            Vec::<u8>::new(),
            "nginx".to_owned(),
            heads,
            resp_headers,
            http10,
            Default::default(),
            Some(8192),
        );
        wrapper
            .write_all(
                b"HTTP/1.0 200 OK\r\nx-first-header: 1\r\nx-second-header: 2\r\ncontent-length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        let text = String::from_utf8(wrapper.into_inner()).unwrap();
        let lines: Vec<&str> = text.split("\r\n").collect();
        assert_eq!(lines[0], "HTTP/1.1 200 OK");
        assert_eq!(lines[1], "Server: nginx");
        assert!(lines[2].starts_with("Date: "));
        assert_eq!(lines[3], "Content-Length: 2");
        assert_eq!(lines[4], "Connection: close");
        assert_eq!(lines[5], "x-Second-Header: 2");
        assert_eq!(lines[6], "X-first-header: 1");
        assert_eq!(lines[7], "");
        assert_eq!(lines[8], "ok");
    }

    struct PartialWriteTestStream {
        read_data: Vec<u8>,
        read_pos: usize,
        written: Vec<u8>,
        max_write: usize,
    }

    impl PartialWriteTestStream {
        fn new(read_data: Vec<u8>, max_write: usize) -> Self {
            Self {
                read_data,
                read_pos: 0,
                written: Vec::new(),
                max_write,
            }
        }
    }

    impl AsyncRead for PartialWriteTestStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.read_pos < self.read_data.len() {
                let take = (self.read_data.len() - self.read_pos).min(buf.remaining());
                buf.put_slice(&self.read_data[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PartialWriteTestStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let take = buf.len().min(self.max_write);
            self.written.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut rem = self.max_write;
            let mut total = 0usize;
            for slice in bufs {
                if rem == 0 {
                    break;
                }
                let take = slice.len().min(rem);
                self.written.extend_from_slice(&slice[..take]);
                total += take;
                rem -= take;
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    fn parse_h2_frames(raw: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            assert!(
                pos + 9 <= raw.len(),
                "truncated H2 frame header at offset {pos} of {}",
                raw.len()
            );
            let len = ((raw[pos] as usize) << 16)
                | ((raw[pos + 1] as usize) << 8)
                | (raw[pos + 2] as usize);
            let ftype = raw[pos + 3];
            let flags = raw[pos + 4];
            let sid = u32::from_be_bytes([
                raw[pos + 5] & 0x7f,
                raw[pos + 6],
                raw[pos + 7],
                raw[pos + 8],
            ]);
            assert!(
                pos + 9 + len <= raw.len(),
                "truncated H2 frame payload (need {}, have {}) at offset {pos}",
                len,
                raw.len() - pos - 9
            );
            frames.push((ftype, flags, sid, raw[pos + 9..pos + 9 + len].to_vec()));
            pos += 9 + len;
        }
        frames
    }

    #[tokio::test]
    async fn h2_preface_defers_window_update_across_partial_outbound_writes() {
        let mut client_in = Vec::new();
        client_in.extend_from_slice(H2_CLIENT_PREFACE);
        client_in.extend_from_slice(&[0, 0, 0, H2_FRAME_HEADERS, 0x04, 0, 0, 0, 1]);
        client_in.extend_from_slice(&[0, 0, 8, H2_FRAME_DATA, 0x00, 0, 0, 0, 1]);
        client_in.extend_from_slice(b"upload12");

        let mock = PartialWriteTestStream::new(client_in, 5);
        let mut wrapper =
            NginxH2PrefaceStream::with_stream_window(mock, 2_147_483_647, 4 * 1024 * 1024);

        // Drive server preface into Passthrough
        let mut srv_preface = Vec::new();
        srv_preface.extend_from_slice(&[0, 0, 12, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&3u16.to_be_bytes());
        srv_preface.extend_from_slice(&128u32.to_be_bytes());
        srv_preface.extend_from_slice(&4u16.to_be_bytes());
        srv_preface.extend_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
        srv_preface.extend_from_slice(&[0, 0, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&[0, 0, 4, H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&2_147_418_112u32.to_be_bytes());
        wrapper.write_all(&srv_preface).await.unwrap();
        wrapper.flush().await.unwrap();
        assert_eq!(wrapper.state, H2PrefaceState::Passthrough);

        // Outbound 20-byte DATA frame (9B hdr + 11B payload), partial write returns Ok(5) mid-frame!
        let mut out_frame = vec![0, 0, 11, H2_FRAME_DATA, 0x01, 0, 0, 0, 1];
        out_frame.extend_from_slice(b"hello-world");

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let n = match Pin::new(&mut wrapper).poll_write(&mut cx, &out_frame) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected partial Ready(Ok(5)), got {other:?}"),
        };
        assert_eq!(n, 5);
        assert!(!wrapper.is_at_outbound_frame_boundary());

        // Interleave inbound DATA read while outbound frame is mid-write -> WINDOW_UPDATE must defer!
        let mut rbuf_mem = [0u8; 256];
        let mut rbuf = ReadBuf::new(&mut rbuf_mem);
        assert!(matches!(
            Pin::new(&mut wrapper).poll_read(&mut cx, &mut rbuf),
            Poll::Ready(Ok(()))
        ));
        assert!(
            !wrapper.deferred_wu_buf.is_empty(),
            "WINDOW_UPDATE must stay deferred while mid-frame"
        );
        assert!(
            wrapper.out_buf.is_empty(),
            "WINDOW_UPDATE must not enter out_buf mid-frame"
        );

        // Write the remaining 15 bytes via poll_write_vectored (in 5-byte chunks) and flush
        let mut rem = &out_frame[5..];
        while !rem.is_empty() {
            let split = rem.len().min(7);
            let slices = [IoSlice::new(&rem[..split]), IoSlice::new(&rem[split..])];
            let wn = match Pin::new(&mut wrapper).poll_write_vectored(&mut cx, &slices) {
                Poll::Ready(Ok(n)) => n,
                other => panic!("expected Ready(Ok(_)), got {other:?}"),
            };
            rem = &rem[wn..];
        }
        wrapper.flush().await.unwrap();
        assert!(wrapper.deferred_wu_buf.is_empty());
        assert!(wrapper.out_buf.is_empty());
        assert!(wrapper.is_at_outbound_frame_boundary());

        let frames = parse_h2_frames(&wrapper.inner.written);
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[3].0, H2_FRAME_DATA);
        assert_eq!(frames[3].2, 1);
        assert_eq!(frames[3].3, b"hello-world");
        assert_eq!(frames[4].0, H2_FRAME_WINDOW_UPDATE);
        assert_eq!(frames[4].2, 1);
    }

    #[tokio::test]
    async fn h2_preface_evicts_stream_wu_granted_on_outbound_rst_stream() {
        let mut wrapper = NginxH2PrefaceStream::with_stream_window(
            Vec::<u8>::new(),
            2_147_483_647,
            4 * 1024 * 1024,
        );
        // Move directly into Passthrough after server SETTINGS
        let mut srv_preface = Vec::new();
        srv_preface.extend_from_slice(&[0, 0, 6, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&4u16.to_be_bytes());
        srv_preface.extend_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
        srv_preface.extend_from_slice(&[0, 0, 4, H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&2_147_418_112u32.to_be_bytes());
        wrapper.write_all(&srv_preface).await.unwrap();
        wrapper.flush().await.unwrap();
        assert_eq!(wrapper.state, H2PrefaceState::Passthrough);

        wrapper.process_inbound_for_window_updates(H2_CLIENT_PREFACE);

        // Simulate 5000 streams (> MAX_TRACKED_H2_STREAMS = 4096) where client sends DATA without
        // END_STREAM and server responds with outbound RST_STREAM.
        let mut last_wu_sid = None;
        for i in 0..5000u32 {
            let sid = i * 2 + 1;
            let sid_bytes = sid.to_be_bytes();
            let mut inbound = Vec::new();
            inbound.extend_from_slice(&[
                0,
                0,
                0,
                H2_FRAME_HEADERS,
                0x04,
                sid_bytes[0],
                sid_bytes[1],
                sid_bytes[2],
                sid_bytes[3],
            ]);
            inbound.extend_from_slice(&[
                0,
                0,
                4,
                H2_FRAME_DATA,
                0x00,
                sid_bytes[0],
                sid_bytes[1],
                sid_bytes[2],
                sid_bytes[3],
                b'a',
                b'b',
                b'c',
                b'd',
            ]);
            wrapper.out_buf.clear();
            wrapper.process_inbound_for_window_updates(&inbound);
            if !wrapper.out_buf.is_empty() {
                last_wu_sid = Some(sid);
            }
            assert!(wrapper.stream_wu_granted.contains_key(&sid));

            let rst = [
                0,
                0,
                4,
                H2_FRAME_RST_STREAM,
                0x00,
                sid_bytes[0],
                sid_bytes[1],
                sid_bytes[2],
                sid_bytes[3],
                0,
                0,
                0,
                0,
            ];
            wrapper.write_all(&rst).await.unwrap();
            wrapper.flush().await.unwrap();
            assert!(!wrapper.stream_wu_granted.contains_key(&sid));
        }

        assert_eq!(last_wu_sid, Some(9999));
        assert!(wrapper.stream_wu_granted.is_empty());
    }

    #[tokio::test]
    async fn http1_stream_preserves_duplicate_custom_headers_without_x_extra() {
        let heads = Arc::new(Mutex::new(VecDeque::from([false])));
        let resp_headers = Arc::new(Mutex::new(VecDeque::from([vec![
            ("Set-Cookie".to_owned(), "b=2; Path=/".to_owned()),
            ("X-Custom-Dup".to_owned(), "second".to_owned()),
            ("x-custom-dup".to_owned(), "first".to_owned()),
        ]])));
        let mut wrapper = NginxHttp1Stream::with_queues(
            Vec::<u8>::new(),
            "nginx".to_owned(),
            heads,
            resp_headers,
            Default::default(),
            Default::default(),
            Some(8192),
        );
        wrapper
            .write_all(
                b"HTTP/1.1 200 OK\r\nset-cookie: a=1; Path=/\r\nset-cookie: b=2; Path=/\r\nx-custom-dup: first\r\nx-custom-dup: second\r\nx-custom-dup: third\r\ncontent-length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        let text = String::from_utf8(wrapper.into_inner()).unwrap();
        assert!(!text.contains("X-Extra"), "unexpected X-Extra in:\n{text}");
        assert!(text.contains("Set-Cookie: a=1; Path=/\r\n"), "{text}");
        assert!(text.contains("Set-Cookie: b=2; Path=/\r\n"), "{text}");
        assert!(text.contains("X-Custom-Dup: third\r\n"), "{text}");
        assert!(text.contains("X-Custom-Dup: second\r\n"), "{text}");
        assert!(text.contains("x-custom-dup: first\r\n"), "{text}");
    }

    #[tokio::test]
    async fn http1_stream_resets_first_line_checked_across_keep_alive_requests() {
        use tokio::io::AsyncReadExt;

        let req1 = b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let long_path = "a".repeat(120);
        let req2 = format!("GET /{long_path} HTTP/1.1\r\nHost: example.com\r\n\r\n");

        let (mut client, server) = tokio::io::duplex(4096);
        let heads = Arc::new(Mutex::new(VecDeque::from([false])));
        let mut wrapper = NginxHttp1Stream::with_queues(
            server,
            "nginx".to_owned(),
            heads,
            Default::default(),
            Default::default(),
            Default::default(),
            Some(64),
        );

        client.write_all(req1).await.unwrap();
        let mut buf = vec![0u8; req1.len()];
        wrapper.read_exact(&mut buf).await.unwrap();
        assert!(wrapper.first_line_checked);
        assert!(!wrapper.first_line_too_long());

        // Non-interim response resets request-line tracking for keep-alive request #2
        wrapper
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        assert!(!wrapper.first_line_checked);
        assert_eq!(wrapper.first_line_bytes, 0);
        assert!(!wrapper.first_line_too_long());

        client.write_all(req2.as_bytes()).await.unwrap();
        let mut buf2 = vec![0u8; req2.len()];
        wrapper.read_exact(&mut buf2).await.unwrap();
        assert!(
            wrapper.first_line_too_long(),
            "keep-alive request #2 > max_request_line_size must set first_line_too_long"
        );
    }

    #[tokio::test]
    async fn h2_partial_end_stream_data_skips_window_update_and_flushes_inner_on_read() {
        struct FlushTrackingStream {
            read_data: Vec<u8>,
            read_pos: usize,
            staged: Vec<u8>,
            flushed: Vec<u8>,
            flush_calls: usize,
        }

        impl AsyncRead for FlushTrackingStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.read_pos < self.read_data.len() {
                    // Yield at most 12 bytes per read to force partial DATA frame reads!
                    let take = (self.read_data.len() - self.read_pos)
                        .min(buf.remaining())
                        .min(12);
                    buf.put_slice(&self.read_data[self.read_pos..self.read_pos + take]);
                    self.read_pos += take;
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for FlushTrackingStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.staged.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flush_calls += 1;
                let bytes = std::mem::take(&mut self.staged);
                self.flushed.extend_from_slice(&bytes);
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        // Stream 1: partial reads of DATA with END_STREAM (0x01) -> MUST NOT emit stream WINDOW_UPDATE.
        // Stream 3: partial reads of DATA without END_STREAM (0x00) -> MUST emit stream WINDOW_UPDATE
        //           and immediately call inner.poll_flush() during poll_read!
        let mut client_in = Vec::new();
        client_in.extend_from_slice(H2_CLIENT_PREFACE);
        client_in.extend_from_slice(&[0, 0, 0, H2_FRAME_HEADERS, 0x04, 0, 0, 0, 1]);
        client_in.extend_from_slice(&[0, 0, 16, H2_FRAME_DATA, H2_FLAG_END_STREAM, 0, 0, 0, 1]);
        client_in.extend_from_slice(b"0123456789abcdef");
        client_in.extend_from_slice(&[0, 0, 0, H2_FRAME_HEADERS, 0x04, 0, 0, 0, 3]);
        client_in.extend_from_slice(&[0, 0, 16, H2_FRAME_DATA, 0x00, 0, 0, 0, 3]);
        client_in.extend_from_slice(b"fedcba9876543210");

        let inner = FlushTrackingStream {
            read_data: client_in,
            read_pos: 0,
            staged: Vec::new(),
            flushed: Vec::new(),
            flush_calls: 0,
        };
        let mut wrapper =
            NginxH2PrefaceStream::with_stream_window(inner, 2_147_483_647, 4 * 1024 * 1024);

        let mut srv_preface = Vec::new();
        srv_preface.extend_from_slice(&[0, 0, 6, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&4u16.to_be_bytes());
        srv_preface.extend_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
        srv_preface.extend_from_slice(&[0, 0, 4, H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0]);
        srv_preface.extend_from_slice(&2_147_418_112u32.to_be_bytes());
        wrapper.write_all(&srv_preface).await.unwrap();
        wrapper.flush().await.unwrap();
        wrapper.inner.flushed.clear();
        let baseline_flushes = wrapper.inner.flush_calls;

        use tokio::io::AsyncReadExt;
        let mut sink = Vec::new();
        wrapper.read_to_end(&mut sink).await.unwrap();

        assert!(
            wrapper.inner.staged.is_empty(),
            "poll_read WINDOW_UPDATE must flush inner stream immediately"
        );
        assert!(wrapper.inner.flush_calls > baseline_flushes);
        let frames = parse_h2_frames(&wrapper.inner.flushed);
        assert_eq!(
            frames.len(),
            1,
            "only stream 3 (without END_STREAM) may emit WINDOW_UPDATE, got {frames:?}"
        );
        assert_eq!(frames[0].0, H2_FRAME_WINDOW_UPDATE);
        assert_eq!(frames[0].2, 3);
    }

    #[tokio::test]
    async fn http1_chunked_split_crlf_preserves_keep_alive_rewriting_and_passthrough_drains_pending()
     {
        // L-12: Write 1 ends right after `5\r` and Write 2 begins with `\nhello\r\n0\r\n\r\n`.
        // Must stitch `5\r` + `\n` before scanning Write 2 for `\r\n`, keeping state in ResponseHead
        // so response #2 on the keep-alive connection still receives nginx header ordering!
        let heads = Arc::new(Mutex::new(VecDeque::from([false, false])));
        let mut wrapper = NginxHttp1Stream::new(Vec::<u8>::new(), "nginx".to_owned(), heads);

        wrapper
            .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r")
            .await
            .unwrap();
        wrapper.write_all(b"\nhello\r\n0\r\n\r\n").await.unwrap();
        assert_eq!(
            wrapper.state,
            Http1WriteState::ResponseHead,
            "split \\r + \\n chunk size line must not fall back to Passthrough"
        );

        // Keep-alive response #2 must still have its headers rewritten to nginx order/Title-Case!
        wrapper
            .write_all(b"HTTP/1.1 200 OK\r\nx-after-chunk: yes\r\ncontent-length: 2\r\n\r\nok")
            .await
            .unwrap();
        wrapper.flush().await.unwrap();
        let out = String::from_utf8(wrapper.into_inner()).unwrap();
        assert!(out.contains("5\r\nhello\r\n0\r\n\r\n"), "{out}");
        assert!(out.contains("X-After-Chunk: yes\r\n"), "{out}");
        assert_eq!(out.matches("Server: nginx\r\n").count(), 2, "{out}");

        // Switching to Passthrough (e.g. 101 Switching Protocols or partial head on shutdown)
        // drains pending_* queues and flushes head_buf without stranding bytes.
        let p_heads = Arc::new(Mutex::new(VecDeque::from([false, true])));
        let p_hdrs = Arc::new(Mutex::new(VecDeque::from([vec![(
            "X-Test".to_owned(),
            "1".to_owned(),
        )]])));
        let mut ws_wrapper = NginxHttp1Stream::with_queues(
            Vec::<u8>::new(),
            "nginx".to_owned(),
            Arc::clone(&p_heads),
            Arc::clone(&p_hdrs),
            Default::default(),
            Default::default(),
            None,
        );
        ws_wrapper
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nraw-ws")
            .await
            .unwrap();
        ws_wrapper.shutdown().await.unwrap();
        assert!(p_heads.lock().unwrap().is_empty());
        assert!(p_hdrs.lock().unwrap().is_empty());
        let ws_out = String::from_utf8(ws_wrapper.into_inner()).unwrap();
        assert!(ws_out.ends_with("raw-ws"));
    }
}
