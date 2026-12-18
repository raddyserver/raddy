use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write as _,
    io::{self, IoSlice},
    net::IpAddr,
    pin::Pin,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use bytes::{Buf, BytesMut};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};

const MAX_SHAPING_VARIANTS: usize = 64;
const MIN_TLS_RECORD_BYTES: usize = 256;
const MAX_TLS_RECORD_BYTES: usize = 16_384;
const H2_FRAME_DATA: u8 = 0x00;
const H2_FLAG_PADDED: u8 = 0x08;
const H2_DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
const ZERO_PAD: [u8; 255] = [0u8; 255];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H2FrameParseState {
    ReadHeader { buf: [u8; 9], len: usize },
    CopyPayload { remaining: usize },
    PadDataPayload { remaining: usize, pad_len: u8 },
    Passthrough,
}

/// Wraps an HTTP/2 stream (`AsyncRead + AsyncWrite`) to add RFC 9113 `PADDED` zero-padding
/// to outbound `DATA` frames within `initial_window_bytes` (or all initial `DATA` frames when
/// `initial_window_bytes == 0`), then transitions cleanly to zero-overhead passthrough at the
/// frame boundary.
pub struct ShapedH2FrameStream<I> {
    inner: I,
    pad_len: u8,
    remaining_window: Option<usize>,
    state: H2FrameParseState,
    out_buf: BytesMut,
}

impl<I> ShapedH2FrameStream<I> {
    pub fn new(inner: I, rule: &MatchedShapingRule) -> Self {
        Self::with_params(inner, rule.h2_padding_bytes, rule.initial_window_bytes)
    }

    pub fn with_params(inner: I, h2_padding_bytes: u16, initial_window_bytes: usize) -> Self {
        let pad_len = h2_padding_bytes.min(255) as u8;
        let state = if pad_len == 0 {
            H2FrameParseState::Passthrough
        } else {
            H2FrameParseState::ReadHeader {
                buf: [0u8; 9],
                len: 0,
            }
        };
        let remaining_window = (initial_window_bytes > 0).then_some(initial_window_bytes);
        Self {
            inner,
            pad_len,
            remaining_window,
            state,
            out_buf: BytesMut::with_capacity(if pad_len > 0 { 1024 } else { 0 }),
        }
    }

    #[inline]
    pub fn is_passthrough(&self) -> bool {
        self.state == H2FrameParseState::Passthrough && self.out_buf.is_empty()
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

    fn process_outbound(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            match self.state {
                H2FrameParseState::Passthrough => {
                    self.out_buf.extend_from_slice(input);
                    return;
                }
                H2FrameParseState::ReadHeader { mut buf, mut len } => {
                    let need = 9 - len;
                    let take = need.min(input.len());
                    buf[len..len + take].copy_from_slice(&input[..take]);
                    len += take;
                    input = &input[take..];
                    if len < 9 {
                        self.state = H2FrameParseState::ReadHeader { buf, len };
                        return;
                    }
                    let payload_len =
                        ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
                    let frame_type = buf[3];
                    let flags = buf[4];
                    let is_padded = (flags & H2_FLAG_PADDED) != 0;
                    let pad = self.pad_len;
                    let window_allows = self.remaining_window.is_none_or(|w| w > 0);
                    let can_pad = frame_type == H2_FRAME_DATA
                        && !is_padded
                        && pad > 0
                        && window_allows
                        && payload_len.saturating_add(1 + pad as usize)
                            <= H2_DEFAULT_MAX_FRAME_SIZE;
                    if can_pad {
                        let new_len = payload_len + 1 + pad as usize;
                        let mut new_hdr = buf;
                        new_hdr[0] = ((new_len >> 16) & 0xff) as u8;
                        new_hdr[1] = ((new_len >> 8) & 0xff) as u8;
                        new_hdr[2] = (new_len & 0xff) as u8;
                        new_hdr[4] |= H2_FLAG_PADDED;
                        self.out_buf.extend_from_slice(&new_hdr);
                        self.out_buf.extend_from_slice(&[pad]);
                        if let Some(rem) = &mut self.remaining_window {
                            *rem = rem.saturating_sub(payload_len);
                        }
                        if payload_len == 0 {
                            self.out_buf.extend_from_slice(&ZERO_PAD[..pad as usize]);
                            self.state = if self.remaining_window == Some(0) {
                                H2FrameParseState::Passthrough
                            } else {
                                H2FrameParseState::ReadHeader {
                                    buf: [0u8; 9],
                                    len: 0,
                                }
                            };
                        } else {
                            self.state = H2FrameParseState::PadDataPayload {
                                remaining: payload_len,
                                pad_len: pad,
                            };
                        }
                    } else {
                        self.out_buf.extend_from_slice(&buf);
                        if payload_len == 0 {
                            self.state = if self.remaining_window == Some(0) {
                                H2FrameParseState::Passthrough
                            } else {
                                H2FrameParseState::ReadHeader {
                                    buf: [0u8; 9],
                                    len: 0,
                                }
                            };
                        } else {
                            self.state = H2FrameParseState::CopyPayload {
                                remaining: payload_len,
                            };
                        }
                    }
                }
                H2FrameParseState::CopyPayload { mut remaining } => {
                    let take = remaining.min(input.len());
                    self.out_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    remaining -= take;
                    if remaining == 0 {
                        self.state = if self.remaining_window == Some(0) {
                            H2FrameParseState::Passthrough
                        } else {
                            H2FrameParseState::ReadHeader {
                                buf: [0u8; 9],
                                len: 0,
                            }
                        };
                    } else {
                        self.state = H2FrameParseState::CopyPayload { remaining };
                    }
                }
                H2FrameParseState::PadDataPayload {
                    mut remaining,
                    pad_len,
                } => {
                    let take = remaining.min(input.len());
                    self.out_buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    remaining -= take;
                    if remaining == 0 {
                        self.out_buf
                            .extend_from_slice(&ZERO_PAD[..pad_len as usize]);
                        self.state = if self.remaining_window == Some(0) {
                            H2FrameParseState::Passthrough
                        } else {
                            H2FrameParseState::ReadHeader {
                                buf: [0u8; 9],
                                len: 0,
                            }
                        };
                    } else {
                        self.state = H2FrameParseState::PadDataPayload { remaining, pad_len };
                    }
                }
            }
        }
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
                        "write zero flushing H2 shaping buffer",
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
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state == H2FrameParseState::Passthrough && self.out_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.process_outbound(buf);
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
        if self.state == H2FrameParseState::Passthrough && self.out_buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        if !self.out_buf.is_empty() {
            match self.poll_flush_out(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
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

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.state == H2FrameParseState::Passthrough
            && self.out_buf.is_empty()
            && self.inner.is_write_vectored()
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
    async fn shaped_h2_frame_stream_pads_data_frames_and_transitions_to_passthrough() {
        let rule = MatchedShapingRule {
            variant: "h2pad".to_owned(),
            tls_record_max_bytes: None,
            initial_window_bytes: 10,
            chunk_bytes: 0,
            chunk_delay_ms: 0,
            h2_padding_bytes: 16,
        };
        let mut stream = ShapedH2FrameStream::new(RecordingWriter::new(), &rule);
        assert!(!stream.is_passthrough());

        // SETTINGS + HEADERS must remain untouched; DATA #1 (6B) + DATA #2 (6B) get padded
        // (window 10 -> 4 after #1, -> 0 after #2), then DATA #3 (8B) passes through unpadded.
        let mut wire_in = Vec::new();
        wire_in.extend_from_slice(&make_h2_frame(0x04, 0x00, 0, &[0, 3, 0, 0, 0, 128]));
        wire_in.extend_from_slice(&make_h2_frame(0x01, 0x04, 1, b"hdrs"));
        wire_in.extend_from_slice(&make_h2_frame(0x00, 0x00, 1, b"abcdef"));
        wire_in.extend_from_slice(&make_h2_frame(0x00, 0x01, 1, b"123456"));
        wire_in.extend_from_slice(&make_h2_frame(0x00, 0x01, 3, b"unpadded"));

        // Feed in uneven partial chunks (3 bytes, 7 bytes, 1 byte, ...) to test frame-boundary safety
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
        let frames = parse_h2_frames(&stream.inner().buf);
        assert_eq!(frames.len(), 5);

        // 0: SETTINGS untouched
        assert_eq!(frames[0], (0x04, 0x00, 0, vec![0, 3, 0, 0, 0, 128]));
        // 1: HEADERS untouched
        assert_eq!(frames[1], (0x01, 0x04, 1, b"hdrs".to_vec()));

        // 2: DATA #1 padded with 16 zero bytes (flags |= 0x08, len = 1 + 6 + 16 = 23)
        assert_eq!(frames[2].0, 0x00);
        assert_eq!(frames[2].1, 0x08);
        assert_eq!(frames[2].2, 1);
        assert_eq!(frames[2].3.len(), 23);
        assert_eq!(frames[2].3[0], 16);
        assert_eq!(&frames[2].3[1..7], b"abcdef");
        assert_eq!(&frames[2].3[7..], &[0u8; 16]);

        // 3: DATA #2 padded with 16 zero bytes while preserving END_STREAM (0x01 | 0x08 = 0x09)
        assert_eq!(frames[3].0, 0x00);
        assert_eq!(frames[3].1, 0x09);
        assert_eq!(frames[3].2, 1);
        assert_eq!(frames[3].3.len(), 23);
        assert_eq!(frames[3].3[0], 16);
        assert_eq!(&frames[3].3[1..7], b"123456");
        assert_eq!(&frames[3].3[7..], &[0u8; 16]);

        // 4: DATA #3 after initial_window_bytes exhausted -> untouched passthrough
        assert_eq!(frames[4], (0x00, 0x01, 3, b"unpadded".to_vec()));

        // Subsequent writes go directly to inner via zero-overhead passthrough
        let prev_writes = stream.inner().writes.len();
        let data4 = make_h2_frame(0x00, 0x01, 5, b"direct");
        stream.write_all(&data4).await.unwrap();
        assert_eq!(stream.inner().writes.len(), prev_writes + 1);
        assert_eq!(stream.inner().writes[prev_writes], data4.len());
    }

    #[tokio::test]
    async fn shaped_h2_frame_stream_respects_existing_padding_max_frame_and_vectored() {
        let mut stream = ShapedH2FrameStream::with_params(RecordingWriter::new(), 20, 0);

        // Already-padded DATA frame (flags=0x08) must NOT be double-padded
        let already_padded = make_h2_frame(0x00, 0x08, 1, &[2, b'a', b'b', 0, 0]);
        // Large DATA frame where payload + 1 + 20 > 16384 must NOT exceed 16384
        let max_payload = vec![b'x'; 16_380];
        let oversized = make_h2_frame(0x00, 0x00, 1, &max_payload);
        // Normal DATA frame gets padded with 20 zero bytes via vectored write
        let normal = make_h2_frame(0x00, 0x01, 1, b"ok");

        let slices = [
            IoSlice::new(&already_padded),
            IoSlice::new(&oversized),
            IoSlice::new(&normal),
        ];
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
        assert_eq!(
            written,
            already_padded.len() + oversized.len() + normal.len()
        );
        stream.flush().await.unwrap();

        let frames = parse_h2_frames(&stream.inner().buf);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0], (0x00, 0x08, 1, vec![2, b'a', b'b', 0, 0]));
        assert_eq!(frames[1], (0x00, 0x00, 1, max_payload));
        assert_eq!(frames[2].0, 0x00);
        assert_eq!(frames[2].1, 0x09);
        assert_eq!(frames[2].3[0], 20);
        assert_eq!(&frames[2].3[1..3], b"ok");
        assert_eq!(&frames[2].3[3..], &[0u8; 20]);
    }
}
