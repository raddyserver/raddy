use std::{sync::Mutex, time::Duration};

use http::{Request, Response, Uri};
use hyper::{
    body::Incoming,
    client::conn::http2::{self, SendRequest},
};
use hyper_util::{
    client::legacy::connect::HttpConnector,
    rt::{TokioExecutor, TokioTimer},
};
use tower_service::Service;

use crate::server::{Body, BoxError};

const INITIAL_STREAM_WINDOW: u32 = 1024 * 1024;
const INITIAL_CONN_WINDOW: u32 = 2 * 1024 * 1024;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

fn h2_builder() -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .initial_stream_window_size(INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(INITIAL_CONN_WINDOW)
        .keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true);
    builder
}

struct Active {
    generation: u64,
    tx: SendRequest<Body>,
}

/// Per-upstream HTTP/2 cleartext (h2c) connection pool.
///
/// Keyed strictly by `Upstream` rather than client request `:authority`, so wildcard
/// or multi-host sites multiplex all traffic to an h2c backend over a single HTTP/2
/// connection instead of spawning one connection per distinct `Host` header.
#[derive(Default)]
pub(crate) struct Pool {
    active: Mutex<Option<Active>>,
    next_generation: std::sync::atomic::AtomicU64,
    dial: tokio::sync::Mutex<()>,
}

impl Pool {
    fn current(&self) -> Option<(u64, SendRequest<Body>)> {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = guard.as_ref() {
            if !active.tx.is_closed() {
                return Some((active.generation, active.tx.clone()));
            }
            *guard = None;
        }
        None
    }

    fn evict(&self, generation: u64) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|active| active.generation == generation || active.tx.is_closed())
        {
            *guard = None;
        }
    }

    async fn connect(
        &self,
        connector: &HttpConnector,
        target: Uri,
        failed_generation: Option<u64>,
    ) -> Result<(u64, SendRequest<Body>, bool), BoxError> {
        let _dial = self.dial.lock().await;
        if let Some((generation, mut tx)) = self.current() {
            if failed_generation != Some(generation) && tx.ready().await.is_ok() {
                return Ok((generation, tx, true));
            }
            self.evict(generation);
        }
        let socket = connector.clone().call(target).await?;
        let (mut tx, conn) = h2_builder().handshake(socket).await?;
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
        *guard = Some(Active {
            generation,
            tx: tx.clone(),
        });
        Ok((generation, tx, false))
    }

    pub(crate) async fn request(
        &self,
        connector: &HttpConnector,
        target: Uri,
        mut request: Request<Body>,
    ) -> Result<Response<Incoming>, BoxError> {
        let mut failed_generation: Option<u64> = None;

        if let Some((generation, mut tx)) = self.current() {
            if tx.ready().await.is_ok() {
                match tx.try_send_request(request).await {
                    Ok(response) => return Ok(response),
                    Err(mut error) => match error.take_message() {
                        Some(unsent) => {
                            request = unsent;
                            if !tx.is_closed() && tx.ready().await.is_ok() {
                                // Connection is still live (e.g., transient REFUSED_STREAM);
                                // retry once on it without evicting the active connection.
                                return match tx.send_request(request).await {
                                    Ok(response) => Ok(response),
                                    Err(err) => {
                                        if tx.is_closed() {
                                            self.evict(generation);
                                        }
                                        Err(err.into())
                                    }
                                };
                            }
                            self.evict(generation);
                            failed_generation = Some(generation);
                        }
                        None => {
                            if tx.is_closed() {
                                self.evict(generation);
                            }
                            return Err(error.into_error().into());
                        }
                    },
                }
            } else {
                self.evict(generation);
                failed_generation = Some(generation);
            }
        }

        for attempt in 0..2 {
            let (generation, mut tx, reused) = self
                .connect(connector, target.clone(), failed_generation)
                .await?;
            match tx.try_send_request(request).await {
                Ok(response) => return Ok(response),
                Err(mut error) => match error.take_message() {
                    Some(unsent) if attempt == 0 && reused => {
                        request = unsent;
                        if tx.is_closed() || tx.ready().await.is_err() {
                            self.evict(generation);
                            failed_generation = Some(generation);
                        } else {
                            return match tx.send_request(request).await {
                                Ok(response) => Ok(response),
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
                        if tx.is_closed() {
                            self.evict(generation);
                        }
                        return Err(error.into_error().into());
                    }
                },
            }
        }
        unreachable!("h2c request retry loop always returns by attempt 1")
    }
}

/// Sends a single h2c request over a freshly established transport (used with PROXY protocol).
pub(crate) async fn request_once<I>(
    io: I,
    request: Request<Body>,
) -> Result<Response<Incoming>, BoxError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut tx, conn) = h2_builder().handshake(io).await?;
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
                let resp = pool.request(&connector, target, req).await.unwrap();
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
            .request(&connector, target.clone(), req1)
            .await
            .unwrap();
        assert_eq!(r1.into_body().collect().await.unwrap().to_bytes(), "conn-1");

        tokio::time::sleep(Duration::from_millis(120)).await;

        let req2 = Request::get("http://b.example/2")
            .version(Version::HTTP_2)
            .body(empty_body())
            .unwrap();
        let r2 = pool.request(&connector, target, req2).await.unwrap();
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
                .request(&slow_conn, slow_target, req)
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
                let resp = pool.request(&connector, target, req).await.unwrap();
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
}
