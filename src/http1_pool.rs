#[cfg(unix)]
use std::path::Path;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use http::{HeaderValue, Request, Response, Uri, header::HOST};
use hyper::{
    body::Incoming,
    client::conn::http1::{self, SendRequest},
};
use hyper_util::{client::legacy::connect::HttpConnector, rt::TokioIo};
use tokio::{task::JoinHandle, time::Instant};
use tower_service::Service;

use crate::{
    http1_proxy_fast::UpstreamStream,
    server::{Body, BoxError, empty_body},
};

#[derive(Clone, Copy)]
pub(crate) enum Http1Target<'a> {
    Tcp(&'a HttpConnector, &'a Uri),
    #[cfg(unix)]
    Unix(&'a Path, Duration),
}

const MAX_IDLE: usize = 512;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
type Sender = SendRequest<Body>;

#[derive(Default)]
pub(crate) struct Pool {
    idle: Mutex<VecDeque<(Instant, Sender)>>,
    sweeper: OnceLock<JoinHandle<()>>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.get() {
            task.abort();
        }
    }
}

impl Pool {
    fn take(&self) -> Option<Sender> {
        let mut evicted = Vec::new();
        let chosen = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            // Prune expired/closed entries from the oldest front first.
            while idle.front().is_some_and(|(since, conn)| {
                now.saturating_duration_since(*since) >= IDLE_TIMEOUT || conn.is_closed()
            }) {
                if let Some((_, conn)) = idle.pop_front() {
                    evicted.push(conn);
                }
            }
            // Prefer the most recent entry that is already `is_ready()` (LIFO hot end).
            let ready_idx = idle
                .iter()
                .enumerate()
                .rev()
                .find_map(|(idx, (since, tx))| {
                    (now.saturating_duration_since(*since) < IDLE_TIMEOUT
                        && !tx.is_closed()
                        && tx.is_ready())
                    .then_some(idx)
                });
            if let Some(idx) = ready_idx {
                idle.remove(idx).map(|(_, tx)| tx)
            } else {
                let mut fallback = None;
                while let Some((since, tx)) = idle.pop_back() {
                    if now.saturating_duration_since(since) < IDLE_TIMEOUT && !tx.is_closed() {
                        fallback = Some(tx);
                        break;
                    }
                    evicted.push(tx);
                }
                fallback
            }
        };
        drop(evicted);
        chosen
    }

    fn put(self: &Arc<Self>, tx: Sender) {
        if tx.is_closed() {
            return;
        }
        let mut evicted = Vec::new();
        {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            while idle.front().is_some_and(|(since, conn)| {
                now.saturating_duration_since(*since) >= IDLE_TIMEOUT || conn.is_closed()
            }) {
                if let Some((_, conn)) = idle.pop_front() {
                    evicted.push(conn);
                }
            }
            if idle.len() >= MAX_IDLE {
                let mut kept = VecDeque::with_capacity(idle.len());
                while let Some((since, conn)) = idle.pop_front() {
                    if now.saturating_duration_since(since) < IDLE_TIMEOUT && !conn.is_closed() {
                        kept.push_back((since, conn));
                    } else {
                        evicted.push(conn);
                    }
                }
                *idle = kept;
                if idle.len() >= MAX_IDLE
                    && let Some((_, conn)) = idle.pop_front()
                {
                    evicted.push(conn);
                }
            }
            idle.push_back((now, tx));
        }
        drop(evicted);
        self.sweeper.get_or_init(|| {
            let pool = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(pool) = pool.upgrade() else { break };
                    let mut evicted = Vec::new();
                    let next = {
                        let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                        let now = Instant::now();
                        let mut kept = VecDeque::with_capacity(idle.len());
                        while let Some((since, conn)) = idle.pop_front() {
                            if now.saturating_duration_since(since) < IDLE_TIMEOUT
                                && !conn.is_closed()
                            {
                                kept.push_back((since, conn));
                            } else {
                                evicted.push(conn);
                            }
                        }
                        *idle = kept;
                        idle.front().map_or(now, |(since, _)| *since) + IDLE_TIMEOUT
                    };
                    drop(evicted);
                    drop(pool);
                    tokio::time::sleep_until(next).await;
                }
            })
        });
    }

    #[cfg(test)]
    pub(crate) async fn request(
        self: &Arc<Self>,
        target: Http1Target<'_>,
        request: Request<Body>,
        replayable: bool,
    ) -> Result<(Response<Incoming>, Lease), BoxError> {
        self.request_recoverable(target, request, replayable)
            .await
            .map_err(|(err, _)| err)
    }

    #[allow(clippy::result_large_err)]
    pub(crate) async fn request_recoverable(
        self: &Arc<Self>,
        target: Http1Target<'_>,
        mut request: Request<Body>,
        replayable: bool,
    ) -> Result<(Response<Incoming>, Lease), (BoxError, Option<Body>)> {
        if !request.headers().contains_key(HOST) {
            match target {
                Http1Target::Tcp(_, origin) => {
                    let Some(authority) = origin.authority() else {
                        return Err((
                            "missing upstream authority".into(),
                            Some(request.into_body()),
                        ));
                    };
                    let host = if authority.port_u16() == Some(80) {
                        authority.host()
                    } else {
                        authority.as_str()
                    };
                    let hv: HeaderValue = match host.parse() {
                        Ok(v) => v,
                        Err(e) => return Err((e.into(), Some(request.into_body()))),
                    };
                    request.headers_mut().insert(HOST, hv);
                }
                #[cfg(unix)]
                Http1Target::Unix(_, _) => {
                    request
                        .headers_mut()
                        .insert(HOST, HeaderValue::from_static("localhost"));
                }
            }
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

        let mut replay_parts: Option<http::request::Parts> = None;
        while let Some(mut tx) = self.take() {
            if !tx.is_ready() {
                // Allow a brief tick for a just-recycled connection driver to mark itself ready,
                // but never block an unrelated caller behind a long-lived/stalled upload body.
                match tokio::time::timeout(Duration::from_millis(5), tx.ready()).await {
                    Ok(Ok(())) => {}
                    _ => continue,
                }
            }
            if replayable && replay_parts.is_none() {
                let mut parts = Request::new(()).into_parts().0;
                parts.method = request.method().clone();
                parts.uri = request.uri().clone();
                parts.version = request.version();
                parts.headers = request.headers().clone();
                replay_parts = Some(parts);
            }
            match tx.try_send_request(request).await {
                Ok(response) => {
                    crate::metrics::global()
                        .total_pool_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Ok((
                        response,
                        Lease {
                            pool: self.clone(),
                            tx,
                        },
                    ));
                }
                Err(mut error) => match error.take_message() {
                    Some(unsent) => {
                        request = unsent;
                        continue;
                    }
                    None => {
                        let err = error.into_error();
                        if is_stale_connection_error(&err)
                            && let Some(parts) = replay_parts.take()
                        {
                            // Stale keep-alive socket closed concurrently with sending an
                            // idempotent bodyless request; fall through to a fresh connection.
                            request = Request::from_parts(parts, empty_body());
                            break;
                        }
                        return Err((err.into(), None));
                    }
                },
            }
        }
        crate::metrics::global()
            .total_pool_dials
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let io = match target {
            Http1Target::Tcp(connector, origin) => {
                match connector.clone().call(origin.clone()).await {
                    Ok(socket) => TokioIo::new(UpstreamStream::Tcp(socket.into_inner())),
                    Err(err) => return Err((err.into(), Some(request.into_body()))),
                }
            }
            #[cfg(unix)]
            Http1Target::Unix(path, connect_timeout) => {
                let stream = match tokio::time::timeout(
                    connect_timeout,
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
                TokioIo::new(UpstreamStream::Unix(stream))
            }
        };
        let (mut tx, conn) = match http1::Builder::new().max_headers(1024).handshake(io).await {
            Ok(pair) => pair,
            Err(err) => return Err((err.into(), Some(request.into_body()))),
        };
        tokio::spawn(async move {
            if let Err(error) = conn.await {
                tracing::debug!(%error, "HTTP/1.1 pooled upstream connection closed");
            }
        });
        if let Err(err) = tx.ready().await {
            return Err((err.into(), Some(request.into_body())));
        }
        match tx.try_send_request(request).await {
            Ok(response) => Ok((
                response,
                Lease {
                    pool: self.clone(),
                    tx,
                },
            )),
            Err(mut error) => {
                let unsent = error.take_message().map(Request::into_body);
                Err((error.into_error().into(), unsent))
            }
        }
    }
}

pub(crate) struct Lease {
    pool: Arc<Pool>,
    tx: Sender,
}

impl Lease {
    pub(crate) fn recycle(self) {
        self.pool.put(self.tx);
    }
}

fn is_stale_connection_error(err: &hyper::Error) -> bool {
    if err.is_closed() || err.is_incomplete_message() || err.is_canceled() {
        return true;
    }
    let mut source = std::error::Error::source(err);
    while let Some(inner) = source {
        if let Some(io_err) = inner.downcast_ref::<std::io::Error>() {
            return matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
            );
        }
        source = inner.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::{Method, StatusCode};
    use http_body_util::BodyExt;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    #[tokio::test]
    async fn retries_replayable_get_when_pooled_connection_closes_mid_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin: Uri = format!("http://{addr}/").parse().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
                .await
                .unwrap();
            let _ = s1.read(&mut buf).await.unwrap();
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let _ = s2.read(&mut buf).await.unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
                .await
                .unwrap();
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::default());

        let req1 = Request::builder()
            .method(Method::GET)
            .uri("/one")
            .body(empty_body())
            .unwrap();
        let (resp1, lease1) = pool
            .request(Http1Target::Tcp(&connector, &origin), req1, true)
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1.into_body().collect().await.unwrap().to_bytes(),
            "first"
        );
        lease1.recycle();
        tokio::task::yield_now().await;

        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/two")
            .body(empty_body())
            .unwrap();
        let (resp2, lease2) = pool
            .request(Http1Target::Tcp(&connector, &origin), req2, true)
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            resp2.into_body().collect().await.unwrap().to_bytes(),
            "second"
        );
        lease2.recycle();
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn never_replays_non_replayable_post_on_closed_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin: Uri = format!("http://{addr}/").parse().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = s1.read(&mut buf).await.unwrap();
            drop(s1);
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Arc::new(Pool::default());

        let req1 = Request::builder()
            .method(Method::GET)
            .uri("/warm")
            .body(empty_body())
            .unwrap();
        let (resp1, lease1) = pool
            .request(Http1Target::Tcp(&connector, &origin), req1, true)
            .await
            .unwrap();
        let _ = resp1.into_body().collect().await.unwrap();
        lease1.recycle();
        tokio::task::yield_now().await;

        let req2 = Request::builder()
            .method(Method::POST)
            .uri("/mutate")
            .body(Body::from_bytes(Bytes::from_static(b"data")))
            .unwrap();
        assert!(
            pool.request(Http1Target::Tcp(&connector, &origin), req2, false)
                .await
                .is_err()
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
    }

    #[tokio::test]
    async fn never_replays_get_on_malformed_upstream_http_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin: Uri = format!("http://{addr}/").parse().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(b"NOT_VALID_HTTP\r\n\r\n").await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(150), listener.accept()).await;
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Arc::new(Pool::default());

        let req1 = Request::builder()
            .method(Method::GET)
            .uri("/warm")
            .body(empty_body())
            .unwrap();
        let (resp1, lease1) = pool
            .request(Http1Target::Tcp(&connector, &origin), req1, true)
            .await
            .unwrap();
        let _ = resp1.into_body().collect().await.unwrap();
        lease1.recycle();
        tokio::task::yield_now().await;

        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/bad")
            .body(empty_body())
            .unwrap();
        assert!(
            pool.request(Http1Target::Tcp(&connector, &origin), req2, true)
                .await
                .is_err()
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pools_unix_socket_connections_and_preserves_host() {
        let dir = std::env::temp_dir().join(format!("raddy-h1pool-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("backend.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            for reply in [b"one".as_slice(), b"two".as_slice()] {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                assert!(
                    req_str.contains("host: app.example.com\r\n"),
                    "Host header must be preserved over Unix socket: {req_str}"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    reply.len(),
                    std::str::from_utf8(reply).unwrap()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let pool = Arc::new(Pool::default());
        for (path, expected) in [("/a", "one"), ("/b", "two")] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "app.example.com")
                .body(empty_body())
                .unwrap();
            let (resp, lease) = pool
                .request(
                    Http1Target::Unix(&sock_path, Duration::from_secs(2)),
                    req,
                    true,
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.into_body().collect().await.unwrap().to_bytes(),
                expected
            );
            lease.recycle();
            tokio::task::yield_now().await;
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_upstream_authority_returns_error_without_panicking() {
        let pool = Arc::new(Pool::default());
        let connector = HttpConnector::new();
        let bad_origin = Uri::from_static("/no-authority");
        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .body(empty_body())
            .unwrap();
        let err = pool
            .request(Http1Target::Tcp(&connector, &bad_origin), req, true)
            .await
            .err()
            .expect("must return Err instead of panicking");
        assert!(err.to_string().contains("missing upstream authority"));
    }
}
