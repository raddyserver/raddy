#[cfg(unix)]
use std::path::Path;
use std::{future::poll_fn, sync::Mutex, task::Poll, time::Duration};

use http::{Request, Response, Uri};
use hyper::{
    body::Incoming,
    client::conn::http2::{self, SendRequest},
};
use hyper_util::{
    client::legacy::connect::HttpConnector,
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tower_service::Service;

use crate::{
    http1_proxy_fast::UpstreamStream,
    server::{Body, BoxError, empty_body},
};

const INITIAL_STREAM_WINDOW: u32 = 1024 * 1024;
const INITIAL_CONN_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_H2C_CONNS: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(crate) struct H2Config {
    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) keepalive_timeout: Duration,
    pub(crate) max_frame_size: u32,
}

impl Default for H2Config {
    fn default() -> Self {
        Self {
            keepalive_interval: None,
            keepalive_timeout: Duration::from_secs(10),
            max_frame_size: 16_384,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum H2cTarget<'a> {
    Tcp(&'a HttpConnector, &'a Uri),
    #[cfg(unix)]
    Unix(&'a Path, Duration),
}

impl H2cTarget<'_> {
    fn is_unix(&self) -> bool {
        match self {
            Self::Tcp(_, _) => false,
            #[cfg(unix)]
            Self::Unix(_, _) => true,
        }
    }

    async fn dial(&self) -> Result<TokioIo<UpstreamStream>, BoxError> {
        match *self {
            Self::Tcp(connector, target) => {
                let socket = connector.clone().call(target.clone()).await?;
                Ok(TokioIo::new(UpstreamStream::Tcp(socket.into_inner())))
            }
            #[cfg(unix)]
            Self::Unix(path, connect_timeout) => {
                let stream =
                    tokio::time::timeout(connect_timeout, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream Unix socket connect timed out",
                            )
                        })??;
                Ok(TokioIo::new(UpstreamStream::Unix(stream)))
            }
        }
    }
}

fn h2_builder(config: H2Config, is_unix: bool) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .initial_stream_window_size(INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(INITIAL_CONN_WINDOW)
        .max_frame_size(Some(config.max_frame_size));
    if !is_unix && let Some(interval) = config.keepalive_interval {
        builder
            .keep_alive_interval(interval)
            .keep_alive_timeout(config.keepalive_timeout)
            .keep_alive_while_idle(true);
    }
    builder
}

struct Active {
    generation: u64,
    tx: SendRequest<Body>,
}

/// Per-upstream HTTP/2 cleartext (h2c) connection pool.
///
/// Keyed strictly by `Upstream` rather than client request `:authority`, so wildcard
/// or multi-host sites multiplex traffic over shared HTTP/2 connections instead of
/// spawning one connection per distinct `Host` header. When all active connections
/// reach the upstream's `SETTINGS_MAX_CONCURRENT_STREAMS` limit, the pool scales
/// out to additional connections (up to `MAX_H2C_CONNS`) instead of blocking new
/// streams behind long-lived gRPC/XHTTP tunnels.
#[derive(Default)]
pub(crate) struct Pool {
    active: Mutex<Vec<Active>>,
    next_generation: std::sync::atomic::AtomicU64,
    next_wait_index: std::sync::atomic::AtomicUsize,
    dial: tokio::sync::Mutex<()>,
}

fn is_refused_stream(err: &hyper::Error) -> bool {
    format!("{err:?}").contains("REFUSED_STREAM")
}

fn clone_empty_request_parts(request: &Request<Body>) -> Option<http::request::Parts> {
    if !hyper::body::Body::is_end_stream(request.body()) {
        return None;
    }
    let mut parts = Request::new(()).into_parts().0;
    parts.method = request.method().clone();
    parts.uri = request.uri().clone();
    parts.version = request.version();
    parts.headers = request.headers().clone();
    Some(parts)
}

impl Pool {
    fn snapshot(&self) -> Vec<(u64, SendRequest<Body>)> {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|active| !active.tx.is_closed());
        guard
            .iter()
            .map(|active| (active.generation, active.tx.clone()))
            .collect()
    }

    fn live_count(&self) -> usize {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|active| !active.tx.is_closed());
        guard.len()
    }

    fn evict(&self, generation: u64) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|active| active.generation != generation && !active.tx.is_closed());
    }

    /// Probes active h2c connections non-blockingly and returns the first handle that
    /// immediately has stream capacity (`Poll::Ready(Ok(()))`), evicting closed/GOAWAY
    /// connections along the way and skipping saturated (`Poll::Pending`) ones.
    async fn try_acquire_ready(
        &self,
        skip_generations: &[u64],
    ) -> Option<(u64, SendRequest<Body>)> {
        let candidates = self.snapshot();
        for (generation, mut tx) in candidates {
            if skip_generations.contains(&generation) {
                continue;
            }
            let status = poll_fn(|cx| Poll::Ready(tx.poll_ready(cx))).await;
            match status {
                Poll::Ready(Ok(())) => return Some((generation, tx)),
                Poll::Ready(Err(_)) => self.evict(generation),
                Poll::Pending => continue,
            }
        }
        None
    }

    async fn connect(
        &self,
        target: H2cTarget<'_>,
        h2_config: H2Config,
        skip_generations: &[u64],
    ) -> Result<(u64, SendRequest<Body>, bool), BoxError> {
        let is_unix = target.is_unix();
        {
            let _dial = self.dial.lock().await;
            if let Some((generation, tx)) = self.try_acquire_ready(skip_generations).await {
                return Ok((generation, tx, true));
            }
            if self.live_count() < MAX_H2C_CONNS {
                crate::metrics::global()
                    .total_pool_dials
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let io = target.dial().await?;
                let (mut tx, conn) = h2_builder(h2_config, is_unix).handshake(io).await?;
                tokio::spawn(async move {
                    if let Err(error) = conn.await {
                        tracing::debug!(%error, "h2c upstream connection closed");
                    }
                });
                tx.ready().await?;
                let generation = self
                    .next_generation
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    .wrapping_add(1);
                let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|active| !active.tx.is_closed());
                guard.push(Active {
                    generation,
                    tx: tx.clone(),
                });
                return Ok((generation, tx, false));
            }
        }

        // Pool is at MAX_H2C_CONNS and all connections are currently saturated;
        // wait on an existing connection for a stream slot to open.
        let candidates = self.snapshot();
        if !candidates.is_empty() {
            let start = self
                .next_wait_index
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % candidates.len();
            for (generation, mut tx) in candidates[start..]
                .iter()
                .chain(&candidates[..start])
                .cloned()
            {
                if skip_generations.contains(&generation) {
                    continue;
                }
                if tx.ready().await.is_ok() {
                    return Ok((generation, tx, true));
                }
                self.evict(generation);
            }
        }

        // Fallback if every candidate closed while waiting.
        crate::metrics::global()
            .total_pool_dials
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let io = target.dial().await?;
        let (mut tx, conn) = h2_builder(h2_config, is_unix).handshake(io).await?;
        tokio::spawn(async move {
            if let Err(error) = conn.await {
                tracing::debug!(%error, "h2c upstream connection closed");
            }
        });
        tx.ready().await?;
        let generation = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .wrapping_add(1);
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|active| !active.tx.is_closed());
        if guard.len() < MAX_H2C_CONNS {
            guard.push(Active {
                generation,
                tx: tx.clone(),
            });
        }
        Ok((generation, tx, false))
    }

    pub(crate) async fn request(
        &self,
        target: H2cTarget<'_>,
        mut request: Request<Body>,
        h2_config: H2Config,
    ) -> Result<Response<Incoming>, BoxError> {
        let mut skip_generations: Vec<u64> = Vec::new();
        let replay_parts = clone_empty_request_parts(&request);

        if let Some((generation, mut tx)) = self.try_acquire_ready(&skip_generations).await {
            match tx.try_send_request(request).await {
                Ok(response) => {
                    crate::metrics::global()
                        .total_pool_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Ok(response);
                }
                Err(mut error) => match error.take_message() {
                    Some(unsent) => {
                        request = unsent;
                        let ready_state = poll_fn(|cx| Poll::Ready(tx.poll_ready(cx))).await;
                        if !tx.is_closed() && matches!(ready_state, Poll::Ready(Ok(()))) {
                            // Connection is still healthy with capacity (e.g., transient REFUSED_STREAM);
                            // retry once on it without evicting the live connection.
                            return match tx.send_request(request).await {
                                Ok(response) => {
                                    crate::metrics::global()
                                        .total_pool_hits
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    Ok(response)
                                }
                                Err(err) => {
                                    if tx.is_closed() {
                                        self.evict(generation);
                                    }
                                    Err(err.into())
                                }
                            };
                        }
                        if tx.is_closed() || matches!(ready_state, Poll::Ready(Err(_))) {
                            self.evict(generation);
                        }
                        skip_generations.push(generation);
                    }
                    None => {
                        let err = error.into_error();
                        if tx.is_closed() {
                            self.evict(generation);
                        }
                        if is_refused_stream(&err)
                            && let Some(parts) = replay_parts.clone()
                        {
                            // RFC 9113 §8.1.4: REFUSED_STREAM guarantees zero server processing;
                            // retry on another or newly dialed connection.
                            skip_generations.push(generation);
                            request = Request::from_parts(parts, empty_body());
                        } else {
                            return Err(err.into());
                        }
                    }
                },
            }
        }

        for attempt in 0..4 {
            let (generation, mut tx, reused) =
                self.connect(target, h2_config, &skip_generations).await?;
            match tx.try_send_request(request).await {
                Ok(response) => {
                    if reused {
                        crate::metrics::global()
                            .total_pool_hits
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    return Ok(response);
                }
                Err(mut error) => match error.take_message() {
                    Some(unsent) if attempt < 3 => {
                        request = unsent;
                        if tx.is_closed() || tx.ready().await.is_err() {
                            self.evict(generation);
                            skip_generations.push(generation);
                        } else {
                            return match tx.send_request(request).await {
                                Ok(response) => {
                                    if reused {
                                        crate::metrics::global()
                                            .total_pool_hits
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    Ok(response)
                                }
                                Err(err) => {
                                    if tx.is_closed() {
                                        self.evict(generation);
                                    }
                                    Err(err.into())
                                }
                            };
                        }
                    }
                    Some(_) | None => {
                        let err = error.into_error();
                        if tx.is_closed() {
                            self.evict(generation);
                        }
                        if attempt < 3
                            && is_refused_stream(&err)
                            && let Some(parts) = replay_parts.clone()
                        {
                            skip_generations.push(generation);
                            request = Request::from_parts(parts, empty_body());
                            continue;
                        }
                        return Err(err.into());
                    }
                },
            }
        }
        unreachable!("h2c request retry loop always returns by attempt 3")
    }
}

/// Sends a single h2c request over a freshly established transport (used with PROXY protocol).
pub(crate) async fn request_once<I>(
    io: I,
    request: Request<Body>,
    h2_config: H2Config,
    is_unix: bool,
) -> Result<Response<Incoming>, BoxError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    crate::metrics::global()
        .total_pool_dials
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (mut tx, conn) = h2_builder(h2_config, is_unix).handshake(io).await?;
    tokio::spawn(async move {
        if let Err(error) = conn.await {
            tracing::debug!(%error, "h2c proxy-protocol upstream connection closed");
        }
    });
    tx.ready().await?;
    Ok(tx.send_request(request).await?)
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use bytes::Bytes;
    use http::{Request, Response, StatusCode, Version};
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, server::conn::http2 as h2_server, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::net::TcpListener;

    use super::*;

    fn empty_body() -> Body {
        crate::server::empty_body()
    }

    #[tokio::test]
    async fn multiplexes_distinct_hosts_over_one_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                let auth = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_default();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::default());
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..20 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            tasks.spawn(async move {
                let host = format!("tenant-{i}.example.com");
                let req = Request::get(format!("http://{host}/ping"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let resp = pool
                    .request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, host.as_bytes());
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
    }

    #[tokio::test]
    async fn reconnects_automatically_after_upstream_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            // Accept first connection, serve 1 request, then close gracefully.
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let n = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let conn = h2_server::Builder::new(TokioExecutor::new()).serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                            "conn-{n}"
                        )))))
                    }),
                );
                let mut conn = Box::pin(conn);
                // On first connection, shut down gracefully after serving.
                if n == 1 {
                    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                    let _ = tx;
                    tokio::select! {
                        _ = &mut conn => {},
                        _ = tokio::time::sleep(Duration::from_millis(80)) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                        _ = rx => {},
                    }
                } else {
                    let _ = conn.await;
                }
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Pool::default();
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let req1 = Request::get("http://a.example/1")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let r1 = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req1,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r1.into_body().collect().await.unwrap().to_bytes(), "conn-1");

        tokio::time::sleep(Duration::from_millis(120)).await;

        let req2 = Request::get("http://b.example/2")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let r2 = pool
            .request(
                H2cTarget::Tcp(&connector, &target),
                req2,
                H2Config::default(),
            )
            .await
            .unwrap();
        assert_eq!(r2.into_body().collect().await.unwrap().to_bytes(), "conn-2");
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn recovers_cleanly_from_graceful_goaway_while_stream_in_flight() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let (in_flight_started_tx, in_flight_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_stream_tx, release_stream_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(tokio::sync::Mutex::new(Some(in_flight_started_tx)));
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_stream_rx)));

        let server = tokio::spawn(async move {
            // Connection 1: accepts a slow stream, triggers graceful GOAWAY while stream is still open!
            let (socket1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let started_tx_c = started_tx.clone();
            let release_rx_c = release_rx.clone();
            let conn1 = h2_server::Builder::new(TokioExecutor::new()).serve_connection(
                TokioIo::new(socket1),
                service_fn(move |_req: Request<Incoming>| {
                    let started_tx_c = started_tx_c.clone();
                    let release_rx_c = release_rx_c.clone();
                    async move {
                        if let Some(tx) = started_tx_c.lock().await.take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release_rx_c.lock().await.take() {
                            let _ = rx.await;
                        }
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"slow-1"))))
                    }
                }),
            );
            let conn1_task = tokio::spawn(async move {
                let mut conn1 = Box::pin(conn1);
                tokio::select! {
                    _ = &mut conn1 => {}
                    _ = tokio::time::sleep(Duration::from_millis(40)) => {
                        conn1.as_mut().graceful_shutdown();
                        let _ = conn1.await;
                    }
                }
            });

            // Connection 2: serves concurrent requests that arrive during GOAWAY on conn1.
            let (socket2, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(socket2),
                    service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"conn-2"))))
                    }),
                )
                .await;
            let _ = conn1_task.await;
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let pool = Arc::new(Pool::default());
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let slow_pool = pool.clone();
        let slow_conn = connector.clone();
        let slow_target = target.clone();
        let slow_req = tokio::spawn(async move {
            let req = Request::get("http://a.example/slow")
                .version(Version::HTTP_2)
                .body(empty_body())
                .unwrap();
            let resp = slow_pool
                .request(
                    H2cTarget::Tcp(&slow_conn, &slow_target),
                    req,
                    H2Config::default(),
                )
                .await
                .unwrap();
            resp.into_body().collect().await.unwrap().to_bytes()
        });

        in_flight_started_rx.await.unwrap();
        // Wait for conn1 to send graceful GOAWAY while slow_req keeps conn1 open (is_closed() == false).
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut concurrent = tokio::task::JoinSet::new();
        for i in 0..8 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            concurrent.spawn(async move {
                let req = Request::get(format!("http://b.example/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let resp = pool
                    .request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                resp.into_body().collect().await.unwrap().to_bytes()
            });
        }
        while let Some(res) = concurrent.join_next().await {
            assert_eq!(res.unwrap(), "conn-2");
        }

        let _ = release_stream_tx.send(());
        assert_eq!(slow_req.await.unwrap(), "slow-1");
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        server.abort();
    }

    #[tokio::test]
    async fn scales_out_connections_beyond_max_concurrent_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        // All 5 streams must arrive simultaneously before any stream responds;
        // with max_concurrent_streams(2), a single-connection pool deadlocks here!
        let barrier = Arc::new(tokio::sync::Barrier::new(5));
        let barrier_bg = barrier.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = accepts_bg.fetch_add(1, Ordering::Relaxed) + 1;
                let barrier = barrier_bg.clone();
                tokio::spawn(async move {
                    let mut builder = h2_server::Builder::new(TokioExecutor::new());
                    builder.max_concurrent_streams(2);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |_req: Request<Incoming>| {
                                let barrier = barrier.clone();
                                async move {
                                    barrier.wait().await;
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                        format!("ok-{conn_id}"),
                                    ))))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let pool = Arc::new(Pool::default());
        let target: Uri = format!("http://{addr}/").parse().unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..5 {
            let pool = pool.clone();
            let connector = connector.clone();
            let target = target.clone();
            tasks.spawn(async move {
                let req = Request::get(format!("http://xray.example/stream/{i}"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let resp = tokio::time::timeout(
                    Duration::from_secs(5),
                    pool.request(
                        H2cTarget::Tcp(&connector, &target),
                        req,
                        H2Config::default(),
                    ),
                )
                .await
                .expect("must scale out instead of deadlocking at max_concurrent_streams")
                .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                resp.into_body().collect().await.unwrap().to_bytes()
            });
        }
        while let Some(res) = tasks.join_next().await {
            let body = res.unwrap();
            assert!(body.starts_with(b"ok-"));
        }
        assert!(
            accepts.load(Ordering::Relaxed) >= 3,
            "expected >= 3 h2c connections for 5 simultaneous streams with max_concurrent_streams=2, got {}",
            accepts.load(Ordering::Relaxed)
        );
        server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn multiplexes_distinct_hosts_over_unix_socket() {
        let dir = std::env::temp_dir().join(format!("raddy-h2cpool-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("h2c.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|req: Request<Incoming>| async move {
                                let auth = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_default();
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
                            }),
                        )
                        .await;
                });
            }
        });

        let pool = Arc::new(Pool::default());
        let h2_cfg = H2Config {
            keepalive_interval: Some(Duration::from_secs(1)),
            keepalive_timeout: Duration::from_secs(5),
            max_frame_size: 32_768,
        };
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..10 {
            let pool = pool.clone();
            let path = sock_path.clone();
            tasks.spawn(async move {
                let host = format!("xhttp-{i}.unix.test");
                let req = Request::get(format!("http://{host}/xhttp"))
                    .version(Version::HTTP_2)
                    .body(empty_body())
                    .unwrap();
                let resp = pool
                    .request(H2cTarget::Unix(&path, Duration::from_secs(2)), req, h2_cfg)
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, host.as_bytes());
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
