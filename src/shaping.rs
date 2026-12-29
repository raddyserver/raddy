use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write as _,
    io::{self, IoSlice},
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};

const MAX_SHAPING_VARIANTS: usize = 64;
const MIN_TLS_RECORD_BYTES: usize = 256;
const MAX_TLS_RECORD_BYTES: usize = 16_384;

static GLOBAL_SHAPING_TELEMETRY: OnceLock<ShapingTelemetry> = OnceLock::new();
static SHAPING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Returns the process-wide [`ShapingTelemetry`] singleton.
#[inline]
pub fn global_telemetry() -> &'static ShapingTelemetry {
    GLOBAL_SHAPING_TELEMETRY.get_or_init(ShapingTelemetry::new)
}

/// Fast lock-free check indicating whether packet shaping is currently enabled.
#[inline]
pub fn is_enabled() -> bool {
    SHAPING_ENABLED.load(Ordering::Relaxed)
}

/// Updates the global fast-path enabled flag (called on config apply/reload).
pub fn set_enabled(enabled: bool) {
    SHAPING_ENABLED.store(enabled, Ordering::Relaxed);
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PacketShapingConfig {
    pub enabled: bool,
    pub rules: Vec<ShapingRule>,
}

impl PacketShapingConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        ShapingPolicy::compile_rules(&self.rules)?;
        Ok(())
    }

    pub fn compile(&self) -> Result<ShapingPolicy> {
        ShapingPolicy::compile(self)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ShapingRule {
    pub variant: String,
    pub subnets: Vec<String>,
    pub sni: Vec<String>,
    #[serde(default = "default_fraction")]
    pub fraction: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_record_max_bytes: Option<usize>,
    pub initial_window_bytes: usize,
    pub chunk_bytes: usize,
    pub chunk_delay_ms: u64,
    pub h2_padding_bytes: u16,
}

fn default_fraction() -> f64 {
    1.0
}

impl Default for ShapingRule {
    fn default() -> Self {
        Self {
            variant: String::new(),
            subnets: Vec::new(),
            sni: Vec::new(),
            fraction: default_fraction(),
            tls_record_max_bytes: None,
            initial_window_bytes: 0,
            chunk_bytes: 0,
            chunk_delay_ms: 0,
            h2_padding_bytes: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedShapingRule {
    pub variant: String,
    pub tls_record_max_bytes: Option<usize>,
    pub initial_window_bytes: usize,
    pub chunk_bytes: usize,
    pub chunk_delay_ms: u64,
    pub h2_padding_bytes: u16,
}

impl MatchedShapingRule {
    #[inline]
    pub fn needs_stream_shaping(&self) -> bool {
        self.initial_window_bytes > 0 && self.chunk_bytes > 0
    }

    #[inline]
    pub fn needs_h2_frame_padding(&self) -> bool {
        self.h2_padding_bytes > 0
    }
}

#[derive(Clone, Debug)]
struct CompiledRule {
    variant: String,
    subnets: Vec<IpNet>,
    sni: Vec<String>,
    fraction: f64,
    tls_record_max_bytes: Option<usize>,
    initial_window_bytes: usize,
    chunk_bytes: usize,
    chunk_delay_ms: u64,
    h2_padding_bytes: u16,
}

impl CompiledRule {
    fn to_matched(&self) -> MatchedShapingRule {
        MatchedShapingRule {
            variant: self.variant.clone(),
            tls_record_max_bytes: self.tls_record_max_bytes,
            initial_window_bytes: self.initial_window_bytes,
            chunk_bytes: self.chunk_bytes,
            chunk_delay_ms: self.chunk_delay_ms,
            h2_padding_bytes: self.h2_padding_bytes,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ShapingPolicy {
    enabled: bool,
    rules: Vec<CompiledRule>,
}

impl ShapingPolicy {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn compile(cfg: &PacketShapingConfig) -> Result<Self> {
        if !cfg.enabled {
            return Ok(Self::disabled());
        }
        let compiled = Self::compile_rules_vec(&cfg.rules)?;
        Ok(Self {
            enabled: true,
            rules: compiled,
        })
    }

    pub fn compile_rules(rules: &[ShapingRule]) -> Result<Self> {
        let compiled = Self::compile_rules_vec(rules)?;
        Ok(Self {
            enabled: true,
            rules: compiled,
        })
    }

    fn compile_rules_vec(rules: &[ShapingRule]) -> Result<Vec<CompiledRule>> {
        let mut compiled = Vec::with_capacity(rules.len());
        for (idx, rule) in rules.iter().enumerate() {
            let variant = rule.variant.trim();
            if variant.is_empty() {
                bail!("packet_shaping.rules[{idx}].variant must not be empty");
            }
            if variant.contains(['\r', '\n', '"']) {
                bail!("packet_shaping.rules[{idx}].variant contains invalid characters");
            }
            if !rule.fraction.is_finite() || !(0.0..=1.0).contains(&rule.fraction) {
                bail!(
                    "packet_shaping.rules[{idx}].fraction must be finite and within 0.0..=1.0 (got {})",
                    rule.fraction
                );
            }
            if let Some(max_bytes) = rule.tls_record_max_bytes
                && !(MIN_TLS_RECORD_BYTES..=MAX_TLS_RECORD_BYTES).contains(&max_bytes)
            {
                bail!(
                    "packet_shaping.rules[{idx}].tls_record_max_bytes must be within {MIN_TLS_RECORD_BYTES}..={MAX_TLS_RECORD_BYTES} (got {max_bytes})"
                );
            }
            if rule.initial_window_bytes > 0 && rule.chunk_bytes == 0 {
                bail!(
                    "packet_shaping.rules[{idx}].chunk_bytes must be > 0 when initial_window_bytes > 0"
                );
            }

            let mut subnets = Vec::with_capacity(rule.subnets.len());
            for cidr in &rule.subnets {
                let net: IpNet = cidr.trim().parse().with_context(|| {
                    format!("invalid CIDR {cidr:?} in packet_shaping.rules[{idx}]")
                })?;
                subnets.push(net);
            }

            let mut sni_patterns = Vec::with_capacity(rule.sni.len());
            for pat in &rule.sni {
                let norm = pat.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    bail!("packet_shaping.rules[{idx}].sni must not contain empty patterns");
                }
                sni_patterns.push(norm);
            }

            compiled.push(CompiledRule {
                variant: variant.to_owned(),
                subnets,
                sni: sni_patterns,
                fraction: rule.fraction,
                tls_record_max_bytes: rule.tls_record_max_bytes,
                initial_window_bytes: rule.initial_window_bytes,
                chunk_bytes: rule.chunk_bytes,
                chunk_delay_ms: rule.chunk_delay_ms,
                h2_padding_bytes: rule.h2_padding_bytes,
            });
        }
        Ok(compiled)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Deterministically selects the first matching shaping rule for `(peer_ip, sni, conn_seq)`.
    pub fn match_connection(
        &self,
        peer_ip: IpAddr,
        sni: Option<&str>,
        conn_seq: u64,
    ) -> Option<MatchedShapingRule> {
        if !self.enabled {
            return None;
        }
        let canonical_ip = peer_ip.to_canonical();
        let norm_sni = sni
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.subnets.is_empty()
                && !rule.subnets.iter().any(|net| net.contains(&canonical_ip))
            {
                continue;
            }
            if !rule.sni.is_empty() {
                let Some(host) = norm_sni.as_deref() else {
                    continue;
                };
                if !rule.sni.iter().any(|pat| match_sni_pattern(pat, host)) {
                    continue;
                }
            }
            if rule.fraction <= 0.0 {
                continue;
            }
            if rule.fraction < 1.0 {
                let sample = deterministic_unit_sample(
                    idx,
                    &rule.variant,
                    canonical_ip,
                    norm_sni.as_deref(),
                    conn_seq,
                );
                if sample >= rule.fraction {
                    continue;
                }
            }
            return Some(rule.to_matched());
        }
        None
    }
}

fn match_sni_pattern(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    pattern == host
}

fn deterministic_unit_sample(
    rule_idx: usize,
    variant: &str,
    ip: IpAddr,
    sni: Option<&str>,
    conn_seq: u64,
) -> f64 {
    // FNV-1a 64-bit followed by SplitMix64 finalizer for uniform [0.0, 1.0) sampling.
    let mut h: u64 = 0xcbf29ce484222325;
    let mix_bytes = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x100000001b3);
        }
        *h ^= 0xff;
        *h = h.wrapping_mul(0x100000001b3);
    };
    mix_bytes(&mut h, &(rule_idx as u64).to_le_bytes());
    mix_bytes(&mut h, variant.as_bytes());
    match ip {
        IpAddr::V4(v4) => mix_bytes(&mut h, &v4.octets()),
        IpAddr::V6(v6) => mix_bytes(&mut h, &v6.octets()),
    }
    if let Some(s) = sni {
        mix_bytes(&mut h, s.as_bytes());
    }
    mix_bytes(&mut h, &conn_seq.to_le_bytes());

    let mut z = h.wrapping_add(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^= z >> 31;

    const SCALE: f64 = 1.0 / ((1u64 << 53) as f64);
    ((z >> 11) as f64) * SCALE
}

/// Applies `tls_record_max_bytes` via `rustls::ServerConnection::set_buffer_limit`.
#[inline]
pub fn apply_tls_record_limit(conn: &mut rustls::ServerConnection, rule: &MatchedShapingRule) {
    conn.set_buffer_limit(rule.tls_record_max_bytes);
}

pub type ShapedTlsStream<I> = ShapedStream<I>;
pub type ShapedH2Stream<I> = ShapedStream<I>;

/// Stream wrapper applying chunked and paced writes for the first `initial_window_bytes`,
/// then transitioning permanently to zero-overhead passthrough.
pub struct ShapedStream<I> {
    inner: I,
    remaining_shaped_bytes: usize,
    chunk_bytes: usize,
    chunk_delay: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<I> ShapedStream<I> {
    pub fn new(inner: I, rule: &MatchedShapingRule) -> Self {
        let active = rule.needs_stream_shaping();
        Self {
            inner,
            remaining_shaped_bytes: if active { rule.initial_window_bytes } else { 0 },
            chunk_bytes: rule.chunk_bytes,
            chunk_delay: Duration::from_millis(rule.chunk_delay_ms),
            sleep: None,
        }
    }

    pub fn passthrough(inner: I) -> Self {
        Self {
            inner,
            remaining_shaped_bytes: 0,
            chunk_bytes: 0,
            chunk_delay: Duration::ZERO,
            sleep: None,
        }
    }

    #[inline]
    pub fn is_passthrough(&self) -> bool {
        self.remaining_shaped_bytes == 0 && self.sleep.is_none()
    }

    #[inline]
    pub fn remaining_shaped_bytes(&self) -> usize {
        self.remaining_shaped_bytes
    }

    pub fn inner(&self) -> &I {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut I {
        &mut self.inner
    }

    pub fn into_inner(self) -> I {
        self.inner
    }

    fn poll_pending_sleep(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(sleep) = self.sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.sleep = None,
            }
        }
        Poll::Ready(())
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for ShapedStream<I> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for ShapedStream<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_passthrough() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if self.poll_pending_sleep(cx).is_pending() {
            return Poll::Pending;
        }
        if self.remaining_shaped_bytes == 0 {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        let cap = self
            .remaining_shaped_bytes
            .min(self.chunk_bytes.max(1))
            .min(buf.len());
        let poll = Pin::new(&mut self.inner).poll_write(cx, &buf[..cap]);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.remaining_shaped_bytes = self.remaining_shaped_bytes.saturating_sub(*n);
            if self.remaining_shaped_bytes > 0 && !self.chunk_delay.is_zero() {
                self.sleep = Some(Box::pin(tokio::time::sleep(self.chunk_delay)));
            }
        }
        poll
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.is_passthrough() {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        let Some(first_non_empty) = bufs.iter().find(|s| !s.is_empty()) else {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        };
        if self.poll_pending_sleep(cx).is_pending() {
            return Poll::Pending;
        }
        if self.remaining_shaped_bytes == 0 {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }

        let cap = self
            .remaining_shaped_bytes
            .min(self.chunk_bytes.max(1))
            .min(first_non_empty.len());
        let poll = Pin::new(&mut self.inner).poll_write(cx, &first_non_empty[..cap]);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.remaining_shaped_bytes = self.remaining_shaped_bytes.saturating_sub(*n);
            if self.remaining_shaped_bytes > 0 && !self.chunk_delay.is_zero() {
                self.sleep = Some(Box::pin(tokio::time::sleep(self.chunk_delay)));
            }
        }
        poll
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Pass-through HTTP/2 stream wrapper retained for API compatibility with `MatchedShapingRule`.
///
/// Per RFC 9113 §6.9.1, HTTP/2 `DATA` padding bytes (`Pad Length` + `Padding`) count against both
/// stream and connection flow-control windows. Injecting `DATA` padding below `hyper`/`h2` without
/// flow-control coordination desynchronizes send/receive windows and triggers `FLOW_CONTROL_ERROR`
/// disconnects. This wrapper therefore forwards all HTTP/2 frames unmodified at zero overhead;
/// packet shaping relies on TLS record sizing (`apply_tls_record_limit`) and TCP chunk pacing
/// (`ShapedStream`).
pub struct ShapedH2FrameStream<I> {
    inner: I,
}

impl<I> ShapedH2FrameStream<I> {
    pub fn new(inner: I, rule: &MatchedShapingRule) -> Self {
        Self::with_params(inner, rule.h2_padding_bytes, rule.initial_window_bytes)
    }

    pub fn with_params(inner: I, _h2_padding_bytes: u16, _initial_window_bytes: usize) -> Self {
        Self { inner }
    }

    #[inline]
    pub fn is_passthrough(&self) -> bool {
        true
    }

    pub fn inner(&self) -> &I {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut I {
        &mut self.inner
    }

    pub fn into_inner(self) -> I {
        self.inner
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for ShapedH2FrameStream<I> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for ShapedH2FrameStream<I> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShapingOutcome {
    Completed,
    #[serde(rename = "drop_14k_64k")]
    Drop14k64k,
    Stall,
    HandshakeFail,
}

/// Connection-scoped RAII guard ensuring at most one terminal [`ShapingOutcome`] is recorded
/// per shaped connection (recording [`ShapingOutcome::Completed`] on drop unless an earlier
/// terminal outcome such as `Stall`, `Drop14k64k`, or `HandshakeFail` already claimed `recorded`).
#[derive(Debug)]
pub struct ShapingConnGuard {
    variant: String,
    recorded: Arc<AtomicBool>,
}

impl ShapingConnGuard {
    pub fn new(variant: impl Into<String>) -> Self {
        Self {
            variant: variant.into(),
            recorded: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn recorded_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.recorded)
    }

    pub fn disarm(&mut self) {
        self.recorded.store(true, Ordering::Relaxed);
    }
}

impl Drop for ShapingConnGuard {
    fn drop(&mut self) {
        if !self.recorded.swap(true, Ordering::Relaxed) {
            global_telemetry().record_outcome(&self.variant, ShapingOutcome::Completed);
        }
    }
}

/// Zero-overhead pass-through transport wrapper tying [`ShapingConnGuard`]'s lifetime to the
/// true lifetime of the underlying I/O stream (including across HTTP/1.1 `101` `OnUpgrade`
/// WebSocket tunnels that outlive `Server::serve_tls_prefixed`).
///
/// Field declaration order is load-bearing: Rust drops struct fields top-to-bottom, so `inner`
/// (and its nested `MonitoredTcpStream`) drops FIRST—allowing `TcpConnMonitor` to evaluate
/// `Drop14k64k` and claim `recorded`—before `_guard` drops SECOND to record `Completed` only
/// if no earlier terminal outcome claimed `recorded`.
pub struct ShapedConnStream<S> {
    inner: S,
    _guard: Option<ShapingConnGuard>,
}

impl<S> ShapedConnStream<S> {
    #[inline]
    pub fn new(inner: S, guard: Option<ShapingConnGuard>) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShapedConnStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShapedConnStream<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl ShapingOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Drop14k64k => "drop_14k_64k",
            Self::Stall => "stall",
            Self::HandshakeFail => "handshake_fail",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
struct VariantCounters {
    connections: u64,
    completed: u64,
    drop_14k_64k: u64,
    stall: u64,
    handshake_fail: u64,
}

#[derive(Default)]
struct ShapingTelemetryState {
    seen_variants: HashSet<String>,
    variants: BTreeMap<String, VariantCounters>,
}

pub struct ShapingTelemetry {
    state: Mutex<ShapingTelemetryState>,
}

impl Default for ShapingTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl ShapingTelemetry {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ShapingTelemetryState::default()),
        }
    }

    pub fn record_connection(&self, variant: &str) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let label = normalize_variant(&mut st.seen_variants, variant);
        st.variants.entry(label).or_default().connections += 1;
    }

    pub fn record_outcome(&self, variant: &str, outcome: ShapingOutcome) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let label = normalize_variant(&mut st.seen_variants, variant);
        let entry = st.variants.entry(label).or_default();
        match outcome {
            ShapingOutcome::Completed => entry.completed += 1,
            ShapingOutcome::Drop14k64k => entry.drop_14k_64k += 1,
            ShapingOutcome::Stall => entry.stall += 1,
            ShapingOutcome::HandshakeFail => entry.handshake_fail += 1,
        }
    }

    pub fn render_prometheus(&self, out: &mut String) {
        let snapshot: BTreeMap<String, VariantCounters> = {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.variants.clone()
        };
        if snapshot.is_empty() {
            return;
        }

        let _ = writeln!(
            out,
            "# HELP raddy_shaping_connections_total Total connections matched to a packet shaping A/B variant."
        );
        let _ = writeln!(out, "# TYPE raddy_shaping_connections_total counter");
        for (variant, c) in &snapshot {
            let _ = writeln!(
                out,
                "raddy_shaping_connections_total{{variant=\"{}\"}} {}",
                escape_label(variant),
                c.connections
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_shaping_outcome_total Connection outcomes grouped by packet shaping A/B variant."
        );
        let _ = writeln!(out, "# TYPE raddy_shaping_outcome_total counter");
        for (variant, c) in &snapshot {
            let v_esc = escape_label(variant);
            for (outcome, val) in [
                (ShapingOutcome::Completed, c.completed),
                (ShapingOutcome::Drop14k64k, c.drop_14k_64k),
                (ShapingOutcome::Stall, c.stall),
                (ShapingOutcome::HandshakeFail, c.handshake_fail),
            ] {
                if val > 0 {
                    let _ = writeln!(
                        out,
                        "raddy_shaping_outcome_total{{variant=\"{v_esc}\",outcome=\"{}\"}} {val}",
                        outcome.as_str()
                    );
                }
            }
        }
    }

    pub fn summary_json(&self) -> String {
        let snapshot: BTreeMap<String, VariantCounters> = {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.variants.clone()
        };
        serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_owned())
    }
}

fn normalize_variant(seen: &mut HashSet<String>, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    if trimmed == "other" {
        return "other".to_owned();
    }
    let owned = trimmed.to_owned();
    if seen.contains(&owned) {
        return owned;
    }
    if seen.len() < MAX_SHAPING_VARIANTS {
        seen.insert(owned.clone());
        return owned;
    }
    "other".to_owned()
}

fn escape_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn validates_cidr_fraction_and_tls_record_bounds() {
        let bad_cidr = PacketShapingConfig {
            enabled: true,
            rules: vec![ShapingRule {
                variant: "rec512".to_owned(),
                subnets: vec!["not-a-cidr".to_owned()],
                ..ShapingRule::default()
            }],
        };
        assert!(bad_cidr.validate().is_err());

        let bad_fraction = PacketShapingConfig {
            enabled: true,
            rules: vec![ShapingRule {
                variant: "rec512".to_owned(),
                fraction: 1.25,
                ..ShapingRule::default()
            }],
        };
        assert!(bad_fraction.validate().is_err());

        let bad_tls_record_low = PacketShapingConfig {
            enabled: true,
            rules: vec![ShapingRule {
                variant: "rec128".to_owned(),
                tls_record_max_bytes: Some(128),
                ..ShapingRule::default()
            }],
        };
        assert!(bad_tls_record_low.validate().is_err());

        let bad_tls_record_high = PacketShapingConfig {
            enabled: true,
            rules: vec![ShapingRule {
                variant: "rec32k".to_owned(),
                tls_record_max_bytes: Some(32768),
                ..ShapingRule::default()
            }],
        };
        assert!(bad_tls_record_high.validate().is_err());

        let ok_cfg = PacketShapingConfig {
            enabled: true,
            rules: vec![ShapingRule {
                variant: "rec512".to_owned(),
                subnets: vec!["203.0.113.0/24".to_owned(), "2001:db8::/32".to_owned()],
                sni: vec!["*.example.com".to_owned()],
                fraction: 0.5,
                tls_record_max_bytes: Some(512),
                initial_window_bytes: 32_768,
                chunk_bytes: 1024,
                chunk_delay_ms: 5,
                h2_padding_bytes: 64,
            }],
        };
        assert!(ok_cfg.validate().is_ok());
        assert!(ok_cfg.compile().is_ok());
    }

    #[test]
    fn matches_subnet_sni_and_deterministic_fraction() {
        let cfg = PacketShapingConfig {
            enabled: true,
            rules: vec![
                ShapingRule {
                    variant: "rec512".to_owned(),
                    subnets: vec!["198.51.100.0/24".to_owned()],
                    sni: vec![
                        "*.cdn.example.com".to_owned(),
                        "edge.example.net".to_owned(),
                    ],
                    fraction: 0.5,
                    tls_record_max_bytes: Some(512),
                    ..ShapingRule::default()
                },
                ShapingRule {
                    variant: "ctrl".to_owned(),
                    subnets: vec!["198.51.100.0/24".to_owned()],
                    sni: vec![
                        "*.cdn.example.com".to_owned(),
                        "edge.example.net".to_owned(),
                    ],
                    fraction: 1.0,
                    ..ShapingRule::default()
                },
            ],
        };
        let policy = cfg.compile().unwrap();

        let matched_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let mapped_v6: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x642a));
        let other_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

        // Non-matching subnet or SNI returns None
        assert_eq!(
            policy.match_connection(other_ip, Some("a.cdn.example.com"), 1),
            None
        );
        assert_eq!(
            policy.match_connection(matched_ip, Some("other.example.org"), 1),
            None
        );
        assert_eq!(policy.match_connection(matched_ip, None, 1), None);

        // Matching IP (including IPv4-mapped IPv6) and SNI is deterministic for given conn_seq
        let r1 = policy
            .match_connection(matched_ip, Some("a.cdn.example.com"), 7)
            .unwrap();
        let r1_repeat = policy
            .match_connection(mapped_v6, Some("A.CDN.EXAMPLE.COM"), 7)
            .unwrap();
        assert_eq!(r1, r1_repeat);

        // Over 1000 connections, ~50% select rec512 and the rest fall through to ctrl
        let mut rec512_count = 0usize;
        let mut ctrl_count = 0usize;
        for seq in 0..1000u64 {
            match policy
                .match_connection(matched_ip, Some("edge.example.net"), seq)
                .unwrap()
                .variant
                .as_str()
            {
                "rec512" => rec512_count += 1,
                "ctrl" => ctrl_count += 1,
                other => panic!("unexpected variant {other}"),
            }
        }
        assert_eq!(rec512_count + ctrl_count, 1000);
        assert!(
            (400..=600).contains(&rec512_count),
            "expected ~500 rec512 matches, got {rec512_count}"
        );
    }

    struct RecordingWriter {
        writes: Vec<usize>,
        buf: Vec<u8>,
    }

    impl RecordingWriter {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                buf: Vec::new(),
            }
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(data.len());
            self.buf.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for RecordingWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn shaped_stream_chunks_and_paces_initial_window_then_passthrough() {
        let rule = MatchedShapingRule {
            variant: "paced".to_owned(),
            tls_record_max_bytes: None,
            initial_window_bytes: 10,
            chunk_bytes: 4,
            chunk_delay_ms: 15,
            h2_padding_bytes: 0,
        };
        let mut stream = ShapedStream::new(RecordingWriter::new(), &rule);
        assert!(!stream.is_passthrough());

        let payload: Vec<u8> = (0..30u8).collect();
        let start = tokio::time::Instant::now();
        stream.write_all(&payload).await.unwrap();
        let elapsed = start.elapsed();

        assert!(stream.is_passthrough());
        assert_eq!(stream.remaining_shaped_bytes(), 0);
        // 10-byte window with 4-byte chunks -> 4, 4, 2 (2 inter-chunk delays = ~30ms),
        // then remaining 20 bytes written in a single passthrough write!
        assert_eq!(stream.inner().writes, vec![4, 4, 2, 20]);
        assert_eq!(stream.inner().buf, payload);
        assert!(
            elapsed >= Duration::from_millis(25),
            "expected >= 25ms pacing delay, got {elapsed:?}"
        );

        // Subsequent writes remain zero-overhead passthrough
        stream.write_all(&[99u8; 50]).await.unwrap();
        assert_eq!(stream.inner().writes, vec![4, 4, 2, 20, 50]);

        // Also verify AsyncRead passthrough on DuplexStream
        let (mut client, server) = tokio::io::duplex(256);
        let mut shaped = ShapedStream::new(server, &rule);
        client.write_all(b"hello").await.unwrap();
        let mut read_buf = [0u8; 5];
        shaped.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf, b"hello");
    }

    #[test]
    fn apply_tls_record_limit_configures_rustls_server_connection() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert =
            rcgen::generate_simple_self_signed(vec!["shaping.example.test".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let server_cfg = std::sync::Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        let mut conn = rustls::ServerConnection::new(server_cfg).unwrap();
        let rule = MatchedShapingRule {
            variant: "rec512".to_owned(),
            tls_record_max_bytes: Some(512),
            initial_window_bytes: 0,
            chunk_bytes: 0,
            chunk_delay_ms: 0,
            h2_padding_bytes: 0,
        };
        apply_tls_record_limit(&mut conn, &rule);
        // Verify clear works too when tls_record_max_bytes is None
        let clear_rule = MatchedShapingRule {
            tls_record_max_bytes: None,
            ..rule
        };
        apply_tls_record_limit(&mut conn, &clear_rule);
    }

    #[test]
    fn telemetry_renders_per_variant_connections_and_outcomes() {
        let tel = ShapingTelemetry::new();
        tel.record_connection("ctrl");
        tel.record_connection("ctrl");
        tel.record_outcome("ctrl", ShapingOutcome::Completed);
        tel.record_outcome("ctrl", ShapingOutcome::Drop14k64k);

        tel.record_connection("rec512");
        tel.record_outcome("rec512", ShapingOutcome::Stall);
        tel.record_outcome("rec512", ShapingOutcome::HandshakeFail);

        let mut prom = String::new();
        tel.render_prometheus(&mut prom);
        assert!(prom.contains("raddy_shaping_connections_total{variant=\"ctrl\"} 2"));
        assert!(prom.contains("raddy_shaping_connections_total{variant=\"rec512\"} 1"));
        assert!(
            prom.contains("raddy_shaping_outcome_total{variant=\"ctrl\",outcome=\"completed\"} 1")
        );
        assert!(
            prom.contains(
                "raddy_shaping_outcome_total{variant=\"ctrl\",outcome=\"drop_14k_64k\"} 1"
            )
        );
        assert!(
            prom.contains("raddy_shaping_outcome_total{variant=\"rec512\",outcome=\"stall\"} 1")
        );
        assert!(prom.contains(
            "raddy_shaping_outcome_total{variant=\"rec512\",outcome=\"handshake_fail\"} 1"
        ));
    }

    fn make_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let sid = stream_id.to_be_bytes();
        let mut out = Vec::with_capacity(9 + len);
        out.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            frame_type,
            flags,
            sid[0] & 0x7f,
            sid[1],
            sid[2],
            sid[3],
        ]);
        out.extend_from_slice(payload);
        out
    }

    fn parse_h2_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while !bytes.is_empty() {
            assert!(bytes.len() >= 9, "truncated H2 frame header");
            let len =
                ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
            let ftype = bytes[3];
            let flags = bytes[4];
            let sid = u32::from_be_bytes([bytes[5] & 0x7f, bytes[6], bytes[7], bytes[8]]);
            assert!(bytes.len() >= 9 + len, "truncated H2 frame payload");
            frames.push((ftype, flags, sid, bytes[9..9 + len].to_vec()));
            bytes = &bytes[9 + len..];
        }
        frames
    }

    #[tokio::test]
    async fn shaped_h2_frame_stream_preserves_rfc9113_flow_control_without_wire_inflation() {
        let rule = MatchedShapingRule {
            variant: "h2pad".to_owned(),
            tls_record_max_bytes: None,
            initial_window_bytes: 65_536,
            chunk_bytes: 0,
            chunk_delay_ms: 0,
            h2_padding_bytes: 64,
        };
        let mut stream = ShapedH2FrameStream::new(RecordingWriter::new(), &rule);
        assert!(stream.is_passthrough());

        // SETTINGS, HEADERS, and DATA frames must pass through unmodified so wire bytes
        // never exceed h2's RFC 9113 §6.9.1 flow-control window accounting.
        let mut wire_in = Vec::new();
        wire_in.extend_from_slice(&make_h2_frame(0x04, 0x00, 0, &[0, 3, 0, 0, 0, 128]));
        wire_in.extend_from_slice(&make_h2_frame(0x01, 0x04, 1, b"hdrs"));
        wire_in.extend_from_slice(&make_h2_frame(0x00, 0x00, 1, b"abcdef"));
        wire_in.extend_from_slice(&make_h2_frame(0x00, 0x01, 1, b"123456"));
        wire_in.extend_from_slice(&make_h2_frame(0x00, 0x01, 3, b"unpadded"));

        let mut pos = 0;
        let step_sizes = [3usize, 7, 1, 5, 2, 11];
        let mut step_idx = 0;
        while pos < wire_in.len() {
            let take = step_sizes[step_idx % step_sizes.len()].min(wire_in.len() - pos);
            stream.write_all(&wire_in[pos..pos + take]).await.unwrap();
            pos += take;
            step_idx += 1;
        }
        stream.flush().await.unwrap();

        assert!(stream.is_passthrough());
        assert_eq!(stream.inner().buf, wire_in);
        let frames = parse_h2_frames(&stream.inner().buf);
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[0], (0x04, 0x00, 0, vec![0, 3, 0, 0, 0, 128]));
        assert_eq!(frames[1], (0x01, 0x04, 1, b"hdrs".to_vec()));
        assert_eq!(frames[2], (0x00, 0x00, 1, b"abcdef".to_vec()));
        assert_eq!(frames[3], (0x00, 0x01, 1, b"123456".to_vec()));
        assert_eq!(frames[4], (0x00, 0x01, 3, b"unpadded".to_vec()));

        // Verify a full 65,535-byte RFC 9113 initial window of DATA frames suffers zero byte inflation.
        let mut win_stream = ShapedH2FrameStream::with_params(RecordingWriter::new(), 64, 65_536);
        let mut total_data_bytes = 0usize;
        for chunk_len in [16_384usize, 16_384, 16_384, 16_383] {
            let payload = vec![b'z'; chunk_len];
            let frame = make_h2_frame(0x00, 0x00, 1, &payload);
            win_stream.write_all(&frame).await.unwrap();
            total_data_bytes += chunk_len;
        }
        win_stream.flush().await.unwrap();
        let win_frames = parse_h2_frames(&win_stream.inner().buf);
        let wire_data_bytes: usize = win_frames.iter().map(|f| f.3.len()).sum();
        assert_eq!(total_data_bytes, 65_535);
        assert_eq!(
            wire_data_bytes, 65_535,
            "wire DATA payload bytes must exactly match h2 flow-control accounting"
        );
    }

    #[tokio::test]
    async fn shaped_h2_frame_stream_passes_through_vectored_writes_unmodified() {
        let mut stream = ShapedH2FrameStream::with_params(RecordingWriter::new(), 20, 0);

        let already_padded = make_h2_frame(0x00, 0x08, 1, &[2, b'a', b'b', 0, 0]);
        let max_payload = vec![b'x'; 16_380];
        let oversized = make_h2_frame(0x00, 0x00, 1, &max_payload);
        let normal = make_h2_frame(0x00, 0x01, 1, b"ok");

        let slices = [
            IoSlice::new(&already_padded),
            IoSlice::new(&oversized),
            IoSlice::new(&normal),
        ];
        let mut written = 0usize;
        let expected_total = already_padded.len() + oversized.len() + normal.len();
        // RecordingWriter uses default poll_write_vectored (writes first non-empty slice per call).
        let mut offset = 0usize;
        let mut combined = Vec::with_capacity(expected_total);
        combined.extend_from_slice(&already_padded);
        combined.extend_from_slice(&oversized);
        combined.extend_from_slice(&normal);
        while offset < expected_total {
            let rem = &combined[offset..];
            let slice_arr = [IoSlice::new(rem)];
            let n = std::future::poll_fn(|cx| {
                Pin::new(&mut stream).poll_write_vectored(cx, &slice_arr)
            })
            .await
            .unwrap();
            assert!(n > 0);
            offset += n;
            written += n;
        }
        let _ = slices;
        assert_eq!(written, expected_total);
        stream.flush().await.unwrap();

        let frames = parse_h2_frames(&stream.inner().buf);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0], (0x00, 0x08, 1, vec![2, b'a', b'b', 0, 0]));
        assert_eq!(frames[1], (0x00, 0x00, 1, max_payload));
        assert_eq!(frames[2], (0x00, 0x01, 1, b"ok".to_vec()));
    }

    #[test]
    fn shaping_conn_guard_records_single_terminal_outcome() {
        let variant = format!("guard_test_{}", std::process::id());
        global_telemetry().record_connection(&variant);
        {
            let _guard = ShapingConnGuard::new(&variant);
        }
        let mut prom = String::new();
        global_telemetry().render_prometheus(&mut prom);
        assert!(
            prom.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"completed\"}} 1"
            )),
            "{prom}"
        );

        // Disarmed guard (e.g. after HandshakeFail) must not emit Completed on drop.
        global_telemetry().record_connection(&variant);
        {
            let mut guard = ShapingConnGuard::new(&variant);
            guard.disarm();
        }
        // Shared recorded_flag claimed by Stall/Drop14k64k must also suppress Completed on drop.
        global_telemetry().record_connection(&variant);
        {
            let guard = ShapingConnGuard::new(&variant);
            let flag = guard.recorded_flag();
            assert!(!flag.swap(true, Ordering::Relaxed));
            global_telemetry().record_outcome(&variant, ShapingOutcome::Stall);
        }

        let mut prom2 = String::new();
        global_telemetry().render_prometheus(&mut prom2);
        assert!(
            prom2.contains(&format!(
                "raddy_shaping_connections_total{{variant=\"{variant}\"}} 3"
            )),
            "{prom2}"
        );
        assert!(
            prom2.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"completed\"}} 1"
            )),
            "{prom2}"
        );
        assert!(
            prom2.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"stall\"}} 1"
            )),
            "{prom2}"
        );

        // ShapedConnStream drops `inner` BEFORE `_guard`, so `inner::drop` claiming `recorded`
        // (e.g. MonitoredTcpStream recording Drop14k64k) suppresses `Completed`.
        struct Drop14kClaimer {
            variant: String,
            flag: Arc<AtomicBool>,
        }
        impl Drop for Drop14kClaimer {
            fn drop(&mut self) {
                if !self.flag.swap(true, Ordering::Relaxed) {
                    global_telemetry().record_outcome(&self.variant, ShapingOutcome::Drop14k64k);
                }
            }
        }
        global_telemetry().record_connection(&variant);
        {
            let guard = ShapingConnGuard::new(&variant);
            let flag = guard.recorded_flag();
            let stream = ShapedConnStream::new(
                Drop14kClaimer {
                    variant: variant.clone(),
                    flag,
                },
                Some(guard),
            );
            drop(stream);
        }
        let mut prom3 = String::new();
        global_telemetry().render_prometheus(&mut prom3);
        assert!(
            prom3.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"drop_14k_64k\"}} 1"
            )),
            "{prom3}"
        );
        assert!(
            prom3.contains(&format!(
                "raddy_shaping_outcome_total{{variant=\"{variant}\",outcome=\"completed\"}} 1"
            )),
            "Completed must stay 1 when inner drop claims Drop14k64k:\n{prom3}"
        );
    }
}
