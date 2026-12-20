use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;

const SUMMARY_INTERVAL_SECS: u64 = 60;
const WARN_LIMIT_PER_WINDOW: u64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeNoise {
    Closed,
    InvalidContentType,
    MiddleboxCcs,
}

pub(crate) fn is_middlebox_ccs_probe(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::IllegalMiddleboxChangeCipherSpec
        ))
    )
}

fn classify(error: &io::Error) -> Option<HandshakeNoise> {
    match error.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof => Some(HandshakeNoise::Closed),
        _ if is_middlebox_ccs_probe(error) => Some(HandshakeNoise::MiddleboxCcs),
        _ if matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidMessage(
                rustls::InvalidMessage::InvalidContentType
            ))
        ) =>
        {
            Some(HandshakeNoise::InvalidContentType)
        }
        _ => None,
    }
}

pub(crate) struct HandshakeLog {
    closed: AtomicU64,
    invalid_content_type: AtomicU64,
    timed_out: AtomicU64,
    started_at: Instant,
    /// Packed `(window_index << 16) | count_in_window` for race-free rate limiting.
    warn_state: AtomicU64,
    suppressed_warnings: AtomicU64,
}

impl Default for HandshakeLog {
    fn default() -> Self {
        Self {
            closed: AtomicU64::new(0),
            invalid_content_type: AtomicU64::new(0),
            timed_out: AtomicU64::new(0),
            started_at: Instant::now(),
            warn_state: AtomicU64::new(0),
            suppressed_warnings: AtomicU64::new(0),
        }
    }
}

impl HandshakeLog {
    fn allow_warning(&self) -> bool {
        let window = self.started_at.elapsed().as_secs() / SUMMARY_INTERVAL_SECS;
        self.allow_warning_in_window(window)
    }

    fn allow_warning_in_window(&self, window: u64) -> bool {
        let mut current = self.warn_state.load(Ordering::Relaxed);
        loop {
            let cur_window = current >> 16;
            let cur_count = current & 0xffff;
            let effective_window = window.max(cur_window);
            let next_count = if cur_window == effective_window {
                cur_count
            } else {
                0
            };
            if next_count >= WARN_LIMIT_PER_WINDOW {
                self.suppressed_warnings.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let next = (effective_window << 16) | (next_count + 1);
            match self.warn_state.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    pub(crate) fn failed(&self, peer: SocketAddr, error: io::Error) {
        let counter = match classify(&error) {
            Some(HandshakeNoise::Closed) => &self.closed,
            Some(HandshakeNoise::InvalidContentType) => &self.invalid_content_type,
            Some(HandshakeNoise::MiddleboxCcs) => {
                tracing::debug!(%peer, %error, "TLS handshake failed (middlebox CCS probe)");
                return;
            }
            None => {
                if self.allow_warning() {
                    tracing::warn!(%peer, %error, "TLS handshake failed");
                } else {
                    tracing::debug!(%peer, %error, "TLS handshake failed (rate-limited)");
                }
                return;
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%peer, %error, "TLS handshake failed");
    }

    pub(crate) fn timeout(&self, peer: SocketAddr) {
        self.timed_out.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%peer, "TLS handshake timed out");
    }

    fn take_counts(&self) -> [u64; 3] {
        [&self.closed, &self.invalid_content_type, &self.timed_out]
            .map(|n| n.swap(0, Ordering::Relaxed))
    }

    fn take_suppressed_warnings(&self) -> u64 {
        self.suppressed_warnings.swap(0, Ordering::Relaxed)
    }

    pub(crate) fn start(self: &Arc<Self>, address: SocketAddr, stop: CancellationToken) {
        let log = self.clone();
        tokio::spawn(async move {
            loop {
                let stopped = tokio::select! {
                    biased;
                    _ = stop.cancelled() => true,
                    _ = tokio::time::sleep(Duration::from_secs(SUMMARY_INTERVAL_SECS)) => false,
                };
                let [closed, invalid_content_type, timed_out] = log.take_counts();
                if closed != 0 || invalid_content_type != 0 || timed_out != 0 {
                    tracing::info!(%address, closed, invalid_content_type, timed_out, "TLS handshake summary");
                }
                let suppressed = log.take_suppressed_warnings();
                if suppressed != 0 {
                    tracing::warn!(%address, suppressed, "TLS handshake warnings suppressed");
                }
                if stopped {
                    return;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expected_handshake_noise_is_aggregated() {
        let peer = "127.0.0.1:1234".parse().unwrap();
        let log = HandshakeLog::default();
        for kind in [io::ErrorKind::UnexpectedEof, io::ErrorKind::ConnectionReset] {
            log.failed(peer, io::Error::from(kind));
        }
        log.failed(
            peer,
            io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType),
            ),
        );
        log.timeout(peer);
        assert_eq!(log.take_counts(), [2, 1, 1]);
        assert_eq!(log.take_counts(), [0; 3]);
        for error in [
            io::Error::new(io::ErrorKind::InvalidData, rustls::Error::DecryptError),
            io::Error::other("InvalidContentType"),
        ] {
            assert_eq!(classify(&error), None);
        }
    }

    #[test]
    fn rate_limits_excess_malformed_handshake_warnings() {
        let peer = "127.0.0.1:1234".parse().unwrap();
        let log = HandshakeLog::default();
        for _ in 0..(WARN_LIMIT_PER_WINDOW + 15) {
            log.failed(
                peer,
                io::Error::new(io::ErrorKind::InvalidData, rustls::Error::DecryptError),
            );
        }
        assert_eq!(log.take_counts(), [0; 3]);
        assert_eq!(log.take_suppressed_warnings(), 15);
        assert_eq!(log.take_suppressed_warnings(), 0);
    }

    #[test]
    fn allow_warning_window_is_monotonic_against_delayed_threads() {
        let log = HandshakeLog::default();
        for _ in 0..WARN_LIMIT_PER_WINDOW {
            assert!(log.allow_warning_in_window(5));
        }
        assert!(!log.allow_warning_in_window(5));
        assert_eq!(log.warn_state.load(Ordering::Relaxed) >> 16, 5);

        // A delayed thread from an earlier window (4) must NOT rewind cur_window back to 4
        // or reset the count in window 5.
        assert!(!log.allow_warning_in_window(4));
        assert_eq!(log.warn_state.load(Ordering::Relaxed) >> 16, 5);
        assert_eq!(log.take_suppressed_warnings(), 2);

        // Advancing to window 6 cleanly resets the per-window budget.
        assert!(log.allow_warning_in_window(6));
        assert_eq!(log.warn_state.load(Ordering::Relaxed) >> 16, 6);
        assert_eq!(log.warn_state.load(Ordering::Relaxed) & 0xffff, 1);
    }
}
