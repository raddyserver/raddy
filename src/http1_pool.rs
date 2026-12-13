use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use http::{Request, Response, Uri, header::HOST};
use hyper::{
    body::Incoming,
    client::conn::http1::{self, SendRequest},
};
use hyper_util::client::legacy::connect::HttpConnector;
use tokio::{task::JoinHandle, time::Instant};
use tower_service::Service;

use crate::server::{Body, BoxError, empty_body};

const MAX_IDLE: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const RECYCLE_READY_TIMEOUT: Duration = Duration::from_secs(2);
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
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while let Some((since, tx)) = idle.pop_back() {
            if now.saturating_duration_since(since) < IDLE_TIMEOUT && tx.is_ready() {
                return Some(tx);
            }
        }
        None
    }

    fn put(self: &Arc<Self>, mut tx: Sender) {
        if tx.is_ready() {
            self.put_ready(tx);
            return;
        }
        if tx.is_closed() {
            return;
        }
        // `conn` runs concurrently in its own task and may not have polled
        // back to Idle/Ready yet when the final body frame finishes.
        let pool = Arc::downgrade(self);
        tokio::spawn(async move {
            if tokio::time::timeout(RECYCLE_READY_TIMEOUT, tx.ready())
                .await
                .is_ok_and(|result| result.is_ok())
                && let Some(pool) = pool.upgrade()
            {
                pool.put_ready(tx);
            }
        });
    }

    fn put_ready(self: &Arc<Self>, tx: Sender) {
        if !tx.is_ready() {
            return;
        }
        {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            while idle.front().is_some_and(|(since, conn)| {
                now.saturating_duration_since(*since) >= IDLE_TIMEOUT || !conn.is_ready()
            }) {
                idle.pop_front();
            }
            if idle.len() >= MAX_IDLE {
                idle.retain(|(since, conn)| {
                    now.saturating_duration_since(*since) < IDLE_TIMEOUT && conn.is_ready()
                });
                if idle.len() >= MAX_IDLE {
                    idle.pop_front();
                }
            }
            idle.push_back((now, tx));
        }
        self.sweeper.get_or_init(|| {
            let pool = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(pool) = pool.upgrade() else { break };
                    let next = {
                        let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                        let now = Instant::now();
                        idle.retain(|(since, conn)| {
                            now.saturating_duration_since(*since) < IDLE_TIMEOUT && conn.is_ready()
                        });
                        idle.front().map_or(now, |(since, _)| *since) + IDLE_TIMEOUT
                    };
                    drop(pool);
                    tokio::time::sleep_until(next).await;
                }
            })
        });
    }

    pub(crate) async fn request(
        self: &Arc<Self>,
        connector: &HttpConnector,
        origin: &Uri,
        mut request: Request<Body>,
        replayable: bool,
    ) -> Result<(Response<Incoming>, Lease), BoxError> {
        if !request.headers().contains_key(HOST) {
            let authority = origin.authority().expect("configured HTTP origin");
            let host = if authority.port_u16() == Some(80) {
                authority.host()
            } else {
                authority.as_str()
            };
            request.headers_mut().insert(HOST, host.parse()?);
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
                        if let Some(parts) = replay_parts.take() {
                            // Stale keep-alive socket closed concurrently with sending an
                            // idempotent bodyless request; fall through to a fresh connection.
                            request = Request::from_parts(parts, empty_body());
                            break;
                        }
                        return Err(error.into_error().into());
                    }
                },
            }
        }
        let socket = connector.clone().call(origin.clone()).await?;
        let (mut tx, conn) = http1::Builder::new().writev(true).handshake(socket).await?;
        tokio::spawn(async move {
            if let Err(error) = conn.await {
                tracing::debug!(%error, "HTTP/1.1 pooled upstream connection closed");
            }
        });
        tx.ready().await?;
        let response = tx.send_request(request).await?;
        Ok((
            response,
            Lease {
                pool: self.clone(),
                tx,
            },
        ))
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
            // Connection 1: serve first GET, then immediately close after reading
            // the second GET (simulating an HTTP/1.1 keep-alive close race).
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
                .await
                .unwrap();
            let _ = s1.read(&mut buf).await.unwrap();
            drop(s1);

            // Connection 2: serve the retried GET cleanly.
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
        let (resp1, lease1) = pool.request(&connector, &origin, req1, true).await.unwrap();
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
        let (resp2, lease2) = pool.request(&connector, &origin, req2, true).await.unwrap();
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
        let (resp1, lease1) = pool.request(&connector, &origin, req1, true).await.unwrap();
        let _ = resp1.into_body().collect().await.unwrap();
        lease1.recycle();
        tokio::task::yield_now().await;

        let req2 = Request::builder()
            .method(Method::POST)
            .uri("/mutate")
            .body(Body::from_bytes(Bytes::from_static(b"data")))
            .unwrap();
        assert!(
            pool.request(&connector, &origin, req2, false)
                .await
                .is_err()
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server.abort();
    }
}
