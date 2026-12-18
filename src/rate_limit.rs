use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ring::rand::{SecureRandom, SystemRandom};

const SHARDS: usize = 64;
const MAX_ENTRIES_PER_SHARD: usize = 1024;
const EVICT_BATCH: usize = 16;
const EVICT_SAMPLE: usize = 64;

static JITTER_SEED: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
static SHARD_SECRET: OnceLock<[u8; 16]> = OnceLock::new();

#[inline]
fn shard_secret() -> &'static [u8; 16] {
    SHARD_SECRET.get_or_init(|| {
        let mut bytes = [0u8; 16];
        if SystemRandom::new().fill(&mut bytes).is_err() {
            let fallback = JITTER_SEED.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
            bytes[..8].copy_from_slice(&fallback.to_le_bytes());
            bytes[8..].copy_from_slice(&fallback.rotate_left(29).to_le_bytes());
        }
        bytes
    })
}

#[inline]
fn shard_index(ip: IpAddr) -> usize {
    let secret = shard_secret();
    let k0 = u64::from_le_bytes(secret[..8].try_into().expect("16-byte secret"));
    let k1 = u64::from_le_bytes(secret[8..16].try_into().expect("16-byte secret"));
    let mut h: u64 = match ip {
        IpAddr::V4(v4) => (u32::from(v4) as u64) ^ k0,
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            ((bits as u64) ^ k0) ^ (((bits >> 64) as u64) ^ k1).rotate_left(17)
        }
    };
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    (h as usize) & (SHARDS - 1)
}

#[inline]
fn hash_str_key(key: &str) -> ([u8; 16], usize) {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(shard_secret());
    ctx.update(key.as_bytes());
    let digest = ctx.finish();
    let bytes = digest.as_ref();
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[..16]);
    let shard = (u64::from_le_bytes(bytes[..8].try_into().expect("sha256 has >= 8 bytes"))
        as usize)
        & (SHARDS - 1);
    (out, shard)
}

/// Masks a canonicalized IP address to an optional IPv4 (`0..=32`) or IPv6 (`0..=128`) prefix.
#[inline]
pub fn mask_ip(ip: IpAddr, ipv4_prefix: Option<u8>, ipv6_prefix: Option<u8>) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => match ipv4_prefix {
            Some(0) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Some(bits) if (1..32).contains(&bits) => {
                let mask = !0u32 << (32 - bits);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            _ => IpAddr::V4(v4),
        },
        IpAddr::V6(v6) => match ipv6_prefix {
            Some(0) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            Some(bits) if (1..128).contains(&bits) => {
                let mask = !0u128 << (128 - bits);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
            _ => IpAddr::V6(v6),
        },
    }
}

/// Applies deterministic fast multiplicative jitter (`0.0..=1.0`) to a `Retry-After` duration,
/// clamping the base to at least 1 second before applying jitter.
pub fn apply_retry_after_jitter(retry_after: Duration, jitter: f64) -> Duration {
    if !jitter.is_finite() || jitter <= 0.0 {
        return retry_after.max(Duration::from_secs(1));
    }
    let base_secs = retry_after.as_secs_f64().max(1.0);
    let clamped_jitter = jitter.min(1.0);
    // Lock-free SplitMix64 step for fast uniform [0.0, 1.0) factor.
    let mut z = JITTER_SEED
        .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        .wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let unit = ((z >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
    let jittered = base_secs * (1.0 + clamped_jitter * unit);
    Duration::try_from_secs_f64(jittered).unwrap_or(Duration::MAX)
}

/// Typed rate-limit bucket key specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RateLimitKey {
    ClientIp,
    RemoteIp,
    Static,
    Template(String),
}

/// Parses a Caddyfile/JSON rate-limit key specification into a typed [`RateLimitKey`].
pub fn parse_rate_limit_key(spec: &str) -> RateLimitKey {
    match spec.trim() {
        "" | "{client_ip}" | "{http.vars.client_ip}" => RateLimitKey::ClientIp,
        "{remote_ip}"
        | "{remote_host}"
        | "{http.request.remote.ip}"
        | "{http.request.remote.host}" => RateLimitKey::RemoteIp,
        "static" => RateLimitKey::Static,
        other => RateLimitKey::Template(other.to_owned()),
    }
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
                if map.capacity() > 4096 && map.len().saturating_mul(4) < map.capacity() {
                    map.shrink_to(1024);
                }
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct SlidingEntry {
    window_start: Instant,
    prev_count: u32,
    curr_count: u32,
    rejected_hits: u32,
}

impl SlidingEntry {
    #[inline]
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            prev_count: 0,
            curr_count: 1,
            rejected_hits: 0,
        }
    }

    #[inline]
    fn is_expired(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.window_start) >= window.saturating_mul(2)
    }

    /// Evaluates the O(1) two-bucket sliding window counter:
    /// `effective = prev_count * (1 - elapsed/window) + curr_count`.
    fn check(&mut self, now: Instant, limit: u32, window: Duration) -> Result<(), Duration> {
        let mut elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= window.saturating_mul(2) {
            self.window_start = now;
            self.prev_count = 0;
            self.curr_count = 1;
            self.rejected_hits = 0;
            return Ok(());
        }
        if elapsed >= window {
            self.window_start += window;
            self.prev_count = self.curr_count;
            self.curr_count = 0;
            self.rejected_hits /= 2;
            elapsed = now.saturating_duration_since(self.window_start);
        }

        let window_secs = window.as_secs_f64();
        let elapsed_secs = elapsed.as_secs_f64();
        let prev_weight = (1.0 - (elapsed_secs / window_secs)).clamp(0.0, 1.0);
        let effective = f64::from(self.prev_count) * prev_weight + f64::from(self.curr_count);

        if effective + 1.0 <= f64::from(limit) + 1e-9 {
            self.curr_count = self.curr_count.saturating_add(1);
            return Ok(());
        }

        // Bump rejected hit weight so rate-limited entries are not trivially evicted ahead of
        // fresh spray entries when a shard hits capacity.
        self.rejected_hits = self.rejected_hits.saturating_add(1);

        // Exact time until effective + 1.0 <= limit.
        let retry_secs = if self.curr_count >= limit {
            // Must wait for current window to end, plus enough of the next window
            // for `curr_count` (becoming `prev_count`) to decay below `limit - 1`.
            let rem_curr = (window_secs - elapsed_secs).max(0.0);
            let frac_needed = 1.0 - (f64::from(limit - 1) / f64::from(self.curr_count));
            rem_curr + (window_secs * frac_needed).max(0.0)
        } else if self.prev_count > 0 {
            let headroom = f64::from(limit - 1 - self.curr_count);
            let target_elapsed = window_secs * (1.0 - (headroom / f64::from(self.prev_count)));
            (target_elapsed - elapsed_secs).max(0.0)
        } else {
            (window_secs - elapsed_secs).max(0.0)
        };
        Err(Duration::try_from_secs_f64(retry_secs.max(0.0)).unwrap_or(window))
    }
}

#[derive(Clone, Copy)]
enum EvictKey {
    Ip(IpAddr),
    Text([u8; 16]),
}

#[derive(Debug, Default)]
struct ZoneShard {
    ip_entries: HashMap<IpAddr, SlidingEntry>,
    text_entries: HashMap<[u8; 16], SlidingEntry>,
    last_sweep: Option<Instant>,
    sample_cursor: usize,
}

impl ZoneShard {
    #[inline]
    fn len(&self) -> usize {
        self.ip_entries.len() + self.text_entries.len()
    }

    fn evict_if_full(&mut self, now: Instant, window: Duration) {
        if self.len() < MAX_ENTRIES_PER_SHARD {
            return;
        }
        let sweep_interval = (window / 4).max(Duration::from_millis(100));
        let should_sweep = self
            .last_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= sweep_interval);
        if should_sweep {
            self.last_sweep = Some(now);
            self.ip_entries.retain(|_, e| !e.is_expired(now, window));
            self.text_entries.retain(|_, e| !e.is_expired(now, window));
            if self.len() < MAX_ENTRIES_PER_SHARD {
                return;
            }
        }

        let mut candidates: Vec<(u32, Instant, EvictKey)> = Vec::with_capacity(EVICT_SAMPLE * 2);
        let ip_len = self.ip_entries.len();
        let ip_skip = if ip_len > EVICT_SAMPLE {
            self.sample_cursor % ip_len
        } else {
            0
        };
        for (&ip, e) in self.ip_entries.iter().skip(ip_skip).take(EVICT_SAMPLE) {
            let weight = e
                .prev_count
                .saturating_add(e.curr_count)
                .saturating_add(e.rejected_hits);
            candidates.push((weight, e.window_start, EvictKey::Ip(ip)));
        }
        let text_len = self.text_entries.len();
        let text_skip = if text_len > EVICT_SAMPLE {
            self.sample_cursor % text_len
        } else {
            0
        };
        for (&k, e) in self.text_entries.iter().skip(text_skip).take(EVICT_SAMPLE) {
            let weight = e
                .prev_count
                .saturating_add(e.curr_count)
                .saturating_add(e.rejected_hits);
            candidates.push((weight, e.window_start, EvictKey::Text(k)));
        }
        self.sample_cursor = self.sample_cursor.wrapping_add(EVICT_SAMPLE);
        let evict_count = EVICT_BATCH.min(candidates.len());
        if evict_count == 0 {
            return;
        }
        if evict_count < candidates.len() {
            candidates.select_nth_unstable_by(evict_count - 1, |a, b| {
                a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1))
            });
        }
        for &(_, _, key) in &candidates[..evict_count] {
            match key {
                EvictKey::Ip(ip) => {
                    self.ip_entries.remove(&ip);
                }
                EvictKey::Text(k) => {
                    self.text_entries.remove(&k);
                }
            }
        }
    }
}

/// 64-shard bounded O(1) two-bucket sliding-window limiter supporting zero-alloc IP/static
/// keys, optional IPv4/IPv6 CIDR prefix masking, and arbitrary string keys.
///
/// Each shard caps tracked keys at `1024` (`65,536` total keys max per zone).
#[derive(Debug)]
pub struct ZoneLimiter {
    events: u32,
    window: Duration,
    ipv4_prefix: Option<u8>,
    ipv6_prefix: Option<u8>,
    static_entry: Mutex<Option<SlidingEntry>>,
    shards: [Mutex<ZoneShard>; SHARDS],
}

impl ZoneLimiter {
    pub fn new(
        events: u32,
        window: Duration,
        ipv4_prefix: Option<u8>,
        ipv6_prefix: Option<u8>,
    ) -> Self {
        Self {
            events: events.max(1),
            window: if window.is_zero() {
                Duration::from_secs(1)
            } else {
                window
            },
            ipv4_prefix,
            ipv6_prefix,
            static_entry: Mutex::new(None),
            shards: std::array::from_fn(|_| Mutex::new(ZoneShard::default())),
        }
    }

    pub fn events(&self) -> u32 {
        self.events
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// Checks a static global bucket (zero hashing, zero allocations).
    #[inline]
    pub fn check_static(&self) -> Result<(), Duration> {
        self.check_static_at(Instant::now())
    }

    pub fn check_static_at(&self, now: Instant) -> Result<(), Duration> {
        let mut guard = self
            .static_entry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_mut() {
            Some(entry) => entry.check(now, self.events, self.window),
            None => {
                *guard = Some(SlidingEntry::new(now));
                Ok(())
            }
        }
    }

    /// Checks an IP bucket after canonicalization and optional CIDR prefix masking (zero allocs).
    #[inline]
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), Duration> {
        self.check_ip_at(ip, Instant::now())
    }

    pub fn check_ip_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let ip = mask_ip(ip, self.ipv4_prefix, self.ipv6_prefix);
        let mut shard = self.shards[shard_index(ip)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = shard.ip_entries.get_mut(&ip) {
            return entry.check(now, self.events, self.window);
        }
        shard.evict_if_full(now, self.window);
        shard.ip_entries.insert(ip, SlidingEntry::new(now));
        Ok(())
    }

    /// Checks a dynamic string key. If `key` parses as an [`IpAddr`], it is canonicalized,
    /// masked with `ipv4_prefix`/`ipv6_prefix`, and checked without heap allocation.
    #[inline]
    pub fn check_str(&self, key: &str) -> Result<(), Duration> {
        self.check_str_at(key, Instant::now())
    }

    pub fn check_str_at(&self, key: &str, now: Instant) -> Result<(), Duration> {
        if let Ok(ip) = key.parse::<IpAddr>() {
            return self.check_ip_at(ip, now);
        }
        let (hashed, shard_idx) = hash_str_key(key);
        let mut shard = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = shard.text_entries.get_mut(&hashed) {
            return entry.check(now, self.events, self.window);
        }
        shard.evict_if_full(now, self.window);
        shard.text_entries.insert(hashed, SlidingEntry::new(now));
        Ok(())
    }

    /// Returns total tracked dynamic keys across all shards (excluding the static bucket).
    pub fn tracked_keys(&self) -> usize {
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

/// 64-shard bounded per-IP sliding-window HTTP rate limiter (wrapper over [`ZoneLimiter`]).
#[derive(Debug)]
pub struct RateLimiter {
    inner: ZoneLimiter,
}

impl RateLimiter {
    pub fn new(requests: u32, window: Duration) -> Self {
        Self {
            inner: ZoneLimiter::new(requests, window, None, None),
        }
    }

    pub fn requests(&self) -> u32 {
        self.inner.events()
    }

    pub fn window(&self) -> Duration {
        self.inner.window()
    }

    /// Checks whether `ip` (canonicalized) is allowed under the sliding window right now.
    /// Returns `Err(retry_after)` when the quota is exhausted.
    #[inline]
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.inner.check_ip(ip)
    }

    /// Deterministic variant of [`Self::check`] using a caller-provided [`Instant`].
    pub fn check_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        self.inner.check_ip_at(ip, now)
    }

    /// Returns the total number of tracked IPs across all shards.
    pub fn tracked_ips(&self) -> usize {
        self.inner.tracked_keys()
    }
}

#[cfg(test)]
mod tests {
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
                            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(cur, Ordering::SeqCst);
                            std::thread::yield_now();
                            active.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        assert!(peak.load(Ordering::SeqCst) <= max);
        assert_eq!(limiter.current_count(ip), 0);
        assert_eq!(limiter.tracked_ips(), 0);
    }

    #[test]
    fn rate_limiter_sliding_window_prevents_boundary_burst_and_computes_retry_after() {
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

        // Rejected at t0 + 3s: needs remaining 7s of window 0 + 3.333s of window 1 for 1 slot.
        let err = limiter
            .check_at(ip, t0 + Duration::from_secs(3))
            .unwrap_err();
        assert!(
            err >= Duration::from_secs(10) && err <= Duration::from_millis(10_500),
            "{err:?}"
        );

        // At exact boundary t0 + 10s, prev_weight = 1.0 -> effective = 3.0 -> still blocked (no 2x burst!).
        let boundary_err = limiter
            .check_at(ip, t0 + Duration::from_secs(10))
            .unwrap_err();
        assert!(
            boundary_err >= Duration::from_millis(3_300)
                && boundary_err <= Duration::from_millis(3_400),
            "{boundary_err:?}"
        );

        // At t0 + 13.4s, prev_weight = 0.66 -> effective = 1.98 -> allows 1 request, blocks 2nd!
        assert!(
            limiter
                .check_at(ip, t0 + Duration::from_millis(13_400))
                .is_ok()
        );
        assert!(
            limiter
                .check_at(ip, t0 + Duration::from_millis(13_500))
                .is_err()
        );

        // After 2 full windows (t0 + 35s), full quota is restored.
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(35)).is_ok());
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(35)).is_ok());
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(35)).is_ok());
        assert!(limiter.check_at(ip, t0 + Duration::from_secs(35)).is_err());
    }

    #[test]
    fn zone_limiter_supports_prefix_masking_static_and_string_keys_and_jitter() {
        let t0 = Instant::now();
        let v6_zone = ZoneLimiter::new(2, Duration::from_secs(10), Some(24), Some(64));

        // Two IPv6 addresses in the same /64 share one bucket.
        let a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:1234:ffff::99".parse().unwrap();
        let other: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
        assert!(v6_zone.check_ip_at(a, t0).is_ok());
        assert!(v6_zone.check_ip_at(b, t0).is_ok());
        assert!(v6_zone.check_ip_at(b, t0).is_err());
        assert!(v6_zone.check_ip_at(other, t0).is_ok());

        // Two IPv4 addresses in the same /24 (including via check_str) share one bucket.
        assert!(v6_zone.check_str_at("198.51.100.1", t0).is_ok());
        assert!(v6_zone.check_str_at("::ffff:198.51.100.250", t0).is_ok());
        assert!(v6_zone.check_str_at("198.51.100.42", t0).is_err());

        // Arbitrary string keys (e.g. API keys) have independent buckets.
        assert!(v6_zone.check_str_at("api-key-1", t0).is_ok());
        assert!(v6_zone.check_str_at("api-key-1", t0).is_ok());
        assert!(v6_zone.check_str_at("api-key-1", t0).is_err());
        assert!(v6_zone.check_str_at("api-key-2", t0).is_ok());

        // Static bucket.
        assert!(v6_zone.check_static_at(t0).is_ok());
        assert!(v6_zone.check_static_at(t0).is_ok());
        assert!(v6_zone.check_static_at(t0).is_err());

        // Key parser & jitter bounds.
        assert_eq!(parse_rate_limit_key("{client_ip}"), RateLimitKey::ClientIp);
        assert_eq!(
            parse_rate_limit_key("{http.request.remote.host}"),
            RateLimitKey::RemoteIp
        );
        assert_eq!(parse_rate_limit_key("static"), RateLimitKey::Static);
        assert_eq!(
            parse_rate_limit_key("{http.request.header.X-API-Key}"),
            RateLimitKey::Template("{http.request.header.X-API-Key}".to_owned())
        );

        assert_eq!(
            apply_retry_after_jitter(Duration::from_millis(200), 0.0),
            Duration::from_secs(1)
        );
        for _ in 0..32 {
            let d = apply_retry_after_jitter(Duration::from_secs(10), 0.25);
            assert!(
                d >= Duration::from_secs(10) && d <= Duration::from_millis(12_501),
                "{d:?}"
            );
        }
    }

    #[test]
    fn rate_limiter_bounds_memory_per_shard_under_ip_flood() {
        let limiter = RateLimiter::new(5, Duration::from_secs(60));
        let t0 = Instant::now();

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
        let shard_len = limiter.inner.shards[target_shard].lock().unwrap().len();
        assert!(
            shard_len <= MAX_ENTRIES_PER_SHARD && shard_len > MAX_ENTRIES_PER_SHARD - EVICT_BATCH,
            "unexpected shard len {shard_len}"
        );

        // Fill back up to MAX_ENTRIES_PER_SHARD so the next insert at t0 + 200s triggers sweep.
        while limiter.inner.shards[target_shard].lock().unwrap().len() < MAX_ENTRIES_PER_SHARD {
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

        // Once 2 windows elapse, expired entries are swept cleanly on the next insert.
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
                .check_at(next_ip, t0 + Duration::from_secs(200))
                .is_ok()
        );
        let after_sweep = limiter.inner.shards[target_shard].lock().unwrap().len();
        assert_eq!(after_sweep, 1);
    }

    #[test]
    fn eviction_prefers_low_pressure_flood_keys_over_throttled_offender() {
        let limiter = RateLimiter::new(5, Duration::from_secs(60));
        let t0 = Instant::now();
        let target_shard = 0usize;

        // Pick an offender in target_shard and exhaust its quota at t0 (oldest window_start).
        let mut offender = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for candidate in 1u32.. {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + candidate));
            if shard_index(ip) == target_shard {
                offender = ip;
                break;
            }
        }
        for _ in 0..5 {
            assert!(limiter.check_at(offender, t0).is_ok());
        }
        assert!(limiter.check_at(offender, t0).is_err());

        // Flood the same shard with single-hit keys at later timestamps.
        let mut inserted = 0usize;
        let mut n = 1u32;
        while inserted < MAX_ENTRIES_PER_SHARD + 128 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0c00_0000 + n));
            if shard_index(ip) == target_shard {
                assert!(
                    limiter
                        .check_at(ip, t0 + Duration::from_millis(100 + inserted as u64))
                        .is_ok()
                );
                inserted += 1;
            }
            n += 1;
        }

        // The actively throttled offender must NOT have been evicted by single-hit flood keys.
        assert!(
            limiter
                .check_at(offender, t0 + Duration::from_secs(1))
                .is_err(),
            "throttled offender should remain rate-limited under single-hit key flood"
        );
    }

    #[test]
    fn mask_ip_zero_prefix_and_jitter_and_extreme_durations_do_not_panic() {
        assert_eq!(
            mask_ip("203.0.113.42".parse().unwrap(), Some(0), None),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            mask_ip("2001:db8::1".parse().unwrap(), None, Some(0)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );

        // Sub-second retry_after still receives jitter above 1.0s.
        let mut saw_above_one = false;
        for _ in 0..32 {
            let d = apply_retry_after_jitter(Duration::from_millis(100), 0.5);
            assert!(d >= Duration::from_secs(1) && d <= Duration::from_millis(1501));
            if d > Duration::from_secs(1) {
                saw_above_one = true;
            }
        }
        assert!(
            saw_above_one,
            "expected sub-second retry_after to get jitter"
        );

        // Huge durations never panic in Duration::try_from_secs_f64.
        let huge = apply_retry_after_jitter(Duration::MAX, 0.5);
        assert!(huge >= Duration::from_secs(1));
        let zone = ZoneLimiter::new(1, Duration::from_secs(u64::MAX), None, None);
        let t0 = Instant::now();
        assert!(zone.check_static_at(t0).is_ok());
        assert!(zone.check_static_at(t0).is_err());
    }

    #[test]
    fn zone_limiter_hashes_large_string_keys_with_fixed_size_entries() {
        let zone = ZoneLimiter::new(2, Duration::from_secs(60), None, None);
        let t0 = Instant::now();
        let mut large_a = "x".repeat(64 * 1024);
        let mut large_b = large_a.clone();
        large_a.push('a');
        large_b.push('b');

        assert!(zone.check_str_at(&large_a, t0).is_ok());
        assert!(zone.check_str_at(&large_a, t0).is_ok());
        assert!(zone.check_str_at(&large_a, t0).is_err());
        assert!(zone.check_str_at(&large_b, t0).is_ok());
        assert_eq!(zone.tracked_keys(), 2);
        assert_eq!(std::mem::size_of::<[u8; 16]>(), 16);
    }
}
