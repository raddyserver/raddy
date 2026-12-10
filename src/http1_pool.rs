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

use crate::server::{Body, BoxError};

const MAX_IDLE: usize = 128;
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
        let mut idle = self.idle.lock().unwrap();
        while let Some((since, tx)) = idle.pop_back() {
            if since.elapsed() < IDLE_TIMEOUT && tx.is_ready() {
                return Some(tx);
            }
        }
        None
    }

    fn put(self: &Arc<Self>, tx: Sender) {
        if !tx.is_ready() {
            return;
        }
        let mut idle = self.idle.lock().unwrap();
        if idle.len() == MAX_IDLE {
            return;
        }
        idle.push_back((Instant::now(), tx));
        self.sweeper.get_or_init(|| {
            let pool = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(pool) = pool.upgrade() else { break };
                    let next = {
                        let mut idle = pool.idle.lock().unwrap();
                        let now = Instant::now();
                        while idle
                            .front()
                            .is_some_and(|(since, _)| now - *since >= IDLE_TIMEOUT)
                        {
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

    pub(crate) async fn request(
        self: &Arc<Self>,
        connector: &HttpConnector,
        mut request: Request<Body>,
    ) -> Result<(Response<Incoming>, Lease), BoxError> {
        let target = request.uri().clone();
        if !request.headers().contains_key(HOST) {
            let authority = target.authority().expect("configured HTTP origin");
            let host = if authority.port_u16() == Some(80) {
                authority.host()
            } else {
                authority.as_str()
            };
            request.headers_mut().insert(HOST, host.parse()?);
        }
        *request.uri_mut() = Uri::from(
            target
                .path_and_query()
                .cloned()
                .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
        );
        if let Some(mut tx) = self.take() {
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
                    Some(unsent) => request = unsent,
                    None => return Err(error.into_error().into()),
                },
            }
        }
        let socket = connector.clone().call(target).await?;
        let (mut tx, conn) = http1::handshake(socket).await?;
        tokio::spawn(conn);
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
