use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const SHARDS: usize = 64;
const MAX_ENTRIES_PER_SHARD: usize = 1024;

#[inline]
fn shard_index(ip: IpAddr) -> usize {
    let mut h: u64 = match ip {
        IpAddr::V4(v4) => u32::from(v4) as u64,
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            (bits as u64) ^ ((bits >> 64) as u64).rotate_left(17)
        }
    };
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (h as usize) & (SHARDS - 1)
}

/// 64-shard per-IP concurrent connection limiter with automatic cleanup on guard drop.
#[derive(Debug)]
pub struct PerIpLimit {
    shards: [Mutex<HashMap<IpAddr, u32>>; SHARDS],
}

impl Default for PerIpLimit {
    fn default() -> Self {
        Self::new()
    }
}

impl PerIpLimit {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    /// Attempts to acquire one connection slot for `ip` (canonicalized) up to `max`.
    ///
    /// Callers should skip invoking this completely when `max_connections_per_ip == 0`;
    /// passing `max == 0` always returns `None`.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<PerIpGuard> {
        if max == 0 {
            return None;
        }
        let ip = ip.to_canonical();
        let shard = &self.shards[shard_index(ip)];
        let mut map = shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = map.get(&ip).copied().unwrap_or(0) as usize;
        if current >= max || current >= u32::MAX as usize {
            return None;
        }
        map.insert(ip, (current + 1) as u32);
        Some(PerIpGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }

    /// Returns the active connection count for `ip` (canonicalized).
    pub fn current_count(&self, ip: IpAddr) -> u32 {
        let ip = ip.to_canonical();
        let map = self.shards[shard_index(ip)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&ip).copied().unwrap_or(0)
    }

    /// Returns the number of distinct IPs currently tracked across all shards.
    pub fn tracked_ips(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .len()
            })
            .sum()
    }
}

/// RAII guard releasing one per-IP connection slot on drop.
#[derive(Debug)]
pub struct PerIpGuard {
    limiter: Arc<PerIpLimit>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let shard = &self.limiter.shards[shard_index(self.ip)];
        let mut map = shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct WindowEntry {
    window_start: Instant,
    count: u32,
}

#[derive(Debug, Default)]
struct RateShard {
    entries: HashMap<IpAddr, WindowEntry>,
}

/// 64-shard bounded fixed-window per-IP HTTP rate limiter.
///
/// Each shard caps tracked entries at `1024` (`65,536` total IPs max), evicting
/// expired entries first and oldest entries if still full, preventing memory exhaustion
/// under spoofed-IP floods.
#[derive(Debug)]
pub struct RateLimiter {
    requests: u32,
    window: Duration,
    shards: [Mutex<RateShard>; SHARDS],
}

impl RateLimiter {
    pub fn new(requests: u32, window: Duration) -> Self {
        Self {
            requests: requests.max(1),
            window: if window.is_zero() {
                Duration::from_secs(1)
            } else {
                window
            },
            shards: std::array::from_fn(|_| Mutex::new(RateShard::default())),
        }
    }

    pub fn requests(&self) -> u32 {
        self.requests
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// Checks whether `ip` (canonicalized) is allowed under the rate limit right now.
    /// Returns `Err(retry_after)` when the current window's quota is exhausted.
    #[inline]
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.check_at(ip, Instant::now())
    }

    /// Deterministic variant of [`Self::check`] using a caller-provided [`Instant`].
    pub fn check_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let ip = ip.to_canonical();
        let mut shard = self.shards[shard_index(ip)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = shard.entries.get_mut(&ip) {
            let elapsed = now.saturating_duration_since(entry.window_start);
            if elapsed >= self.window {
                entry.window_start = now;
                entry.count = 1;
                return Ok(());
            }
            if entry.count < self.requests {
                entry.count += 1;
                return Ok(());
            }
            return Err(self.window.saturating_sub(elapsed));
        }
        if shard.entries.len() >= MAX_ENTRIES_PER_SHARD {
            let window = self.window;
            shard
                .entries
                .retain(|_, entry| now.saturating_duration_since(entry.window_start) < window);
            if shard.entries.len() >= MAX_ENTRIES_PER_SHARD
                && let Some((&oldest_ip, _)) = shard
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.window_start)
            {
                shard.entries.remove(&oldest_ip);
            }
        }
        shard.entries.insert(
            ip,
            WindowEntry {
                window_start: now,
                count: 1,
            },
        );
        Ok(())
    }

    /// Returns the total number of tracked IPs across all shards.
    pub fn tracked_ips(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .entries
                    .len()
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn per_ip_limit_enforces_cap_canonicalizes_and_cleans_up_on_drop() {
        let limiter = Arc::new(PerIpLimit::new());
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();

        assert!(limiter.try_acquire(v4, 0).is_none());
        let g1 = limiter.try_acquire(v4, 2).unwrap();
        let g2 = limiter.try_acquire(mapped, 2).unwrap();
        assert_eq!(limiter.current_count(v4), 2);
        assert_eq!(limiter.tracked_ips(), 1);
        assert!(limiter.try_acquire(v4, 2).is_none());

        drop(g1);
        assert_eq!(limiter.current_count(v4), 1);
        let g3 = limiter.try_acquire(mapped, 2).unwrap();
        assert_eq!(limiter.current_count(v4), 2);
        drop(g2);
        drop(g3);
        assert_eq!(limiter.current_count(v4), 0);
        assert_eq!(limiter.tracked_ips(), 0);
    }

    #[test]
    fn per_ip_limit_handles_high_concurrency_cleanly() {
        let limiter = Arc::new(PerIpLimit::new());
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let max = 8usize;
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        std::thread::scope(|scope| {
            for _ in 0..16 {
                let limiter = Arc::clone(&limiter);
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                scope.spawn(move || {
                    for _ in 0..200 {
                        if let Some(_guard) = limiter.try_acquire(ip, max) {
                            let cur = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            peak.fetch_max(cur, std::sync::atomic::Ordering::SeqCst);
                            std::thread::yield_now();
                            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        assert!(peak.load(std::sync::atomic::Ordering::SeqCst) <= max);
        assert_eq!(limiter.current_count(ip), 0);
        assert_eq!(limiter.tracked_ips(), 0);
    }

    #[test]
    fn rate_limiter_enforces_window_retry_after_and_resets() {
        let limiter = RateLimiter::new(3, Duration::from_secs(10));
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        let t0 = Instant::now();

        assert!(limiter.check_at(ip, t0).is_ok());
        assert!(
            limiter
                .check_at(mapped, t0 + Duration::from_secs(1))
                .is_ok()
        );
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(2)).is_ok());

        let err = limiter
            .check_at(ip, t0 + Duration::from_secs(3))
            .unwrap_err();
        assert_eq!(err, Duration::from_secs(7));

        // Window expires at t0 + 10s
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(10)).is_ok());
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(11)).is_ok());
    }

    #[test]
    fn rate_limiter_bounds_memory_per_shard_under_ip_flood() {
        let limiter = RateLimiter::new(5, Duration::from_secs(60));
        let t0 = Instant::now();

        // Pick a target shard and generate > MAX_ENTRIES_PER_SHARD unique IPs that hash to it.
        let target_shard = 0usize;
        let mut inserted = 0usize;
        let mut n: u32 = 1;
        while inserted < MAX_ENTRIES_PER_SHARD + 250 {
            let ip = IpAddr::V4(Ipv4Addr::from(n));
            if shard_index(ip) == target_shard {
                assert!(
                    limiter
                        .check_at(ip, t0 + Duration::from_millis(inserted as u64))
                        .is_ok()
                );
                inserted += 1;
            }
            n += 1;
        }
        let shard_len = limiter.shards[target_shard].lock().unwrap().entries.len();
        assert_eq!(shard_len, MAX_ENTRIES_PER_SHARD);

        // Once the window expires, the next insert sweeps all expired entries.
        let mut next_ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
        for candidate in 1u32.. {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + candidate));
            if shard_index(ip) == target_shard {
                next_ip = ip;
                break;
            }
        }
        assert!(
            limiter
                .check_at(next_ip, t0 + Duration::from_secs(120))
                .is_ok()
        );
        let after_sweep = limiter.shards[target_shard].lock().unwrap().entries.len();
        assert_eq!(after_sweep, 1);
    }
}
