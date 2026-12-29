use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    str::FromStr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use hyper_util::{client::legacy::connect::HttpConnector, rt::TokioIo};
use ring::{
    digest::{SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
};

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    static CT_KEY: OnceLock<hmac::Key> = OnceLock::new();
    let key = CT_KEY.get_or_init(|| {
        let mut seed = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut seed);
        hmac::Key::new(hmac::HMAC_SHA256, &seed)
    });
    if a.len() != b.len() {
        return false;
    }
    let tag_b = hmac::sign(key, b);
    hmac::verify(key, a, tag_b.as_ref()).is_ok()
}
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncWrite, net::TcpStream};

use crate::{
    h2c_pool::{H2Config, H2StreamPermit, H2cTarget, Pool, request_once},
    proxy_protocol::{self, Addresses, Version as ProxyVersion},
    server::{Body, BoxError},
};

pub const DEFAULT_MARKER_HEADER: &str = "x-padding";
pub const DEFAULT_MAX_TRANSIT_CONNS: usize = 4096;
pub const DEFAULT_MARKER_TTL_SECS: u64 = 300;
pub const MIN_PADDED_MARKER_LEN: usize = 100;

pub const MESH_CLIENT_IP_HEADER: &str = "x-raddy-mesh-client-ip";
pub const MESH_CLIENT_SIG_HEADER: &str = "x-raddy-mesh-client-sig";

const ROUTE_MARKER_VERSION_V1: u8 = 0x01;
const ROUTE_MARKER_PAYLOAD_BYTES: usize = 29;
const ROUTE_MARKER_B64_LEN: usize = 39;
const MAX_TRACKED_MESH_PAIRS: usize = 4096;
const MAX_TRACKED_MESH_STATUS_SERIES: usize = 8192;
const TOKEN_BUCKET_MIN_BURST: u64 = 4096;
const TOKEN_BUCKET_MAX_BURST: u64 = 65_536;
const MAX_TRANSIT_QUEUE_WAIT_SECS: f64 = 60.0;
const PROXY_PROTOCOL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const ALPHANUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn default_marker_header() -> String {
    DEFAULT_MARKER_HEADER.to_owned()
}

fn default_max_transit_conns() -> usize {
    DEFAULT_MAX_TRANSIT_CONNS
}

fn default_marker_ttl_secs() -> u64 {
    DEFAULT_MARKER_TTL_SECS
}

/// Front-mesh configuration (`B10`) for cross-entry XHTTP forwarding over NetBird `h2c`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MeshConfig {
    pub enabled: bool,
    pub node_id: String,
    pub shared_secret: String,
    pub peers: BTreeMap<String, String>,
    #[serde(default = "default_marker_header")]
    pub marker_header: String,
    pub proxy_protocol: bool,
    #[serde(default = "default_max_transit_conns")]
    pub max_transit_conns: usize,
    pub max_transit_bps: u64,
    #[serde(default = "default_marker_ttl_secs")]
    pub marker_ttl_secs: u64,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: String::new(),
            shared_secret: String::new(),
            peers: BTreeMap::new(),
            marker_header: default_marker_header(),
            proxy_protocol: false,
            max_transit_conns: default_max_transit_conns(),
            max_transit_bps: 0,
            marker_ttl_secs: default_marker_ttl_secs(),
        }
    }
}

impl MeshConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.node_id.trim().is_empty() {
            bail!("mesh.node_id must not be empty when mesh is enabled");
        }
        if self.shared_secret.is_empty() {
            bail!("mesh.shared_secret must not be empty when mesh is enabled");
        }
        HeaderName::from_bytes(self.marker_header.trim().as_bytes()).map_err(|e| {
            anyhow::anyhow!("invalid mesh.marker_header {:?}: {e}", self.marker_header)
        })?;
        if self.max_transit_conns == 0 {
            bail!("mesh.max_transit_conns must be at least 1");
        }
        if self.marker_ttl_secs == 0 {
            bail!("mesh.marker_ttl_secs must be at least 1");
        }
        for (peer_id, target) in &self.peers {
            if peer_id.trim().is_empty() {
                bail!("mesh.peers contains an empty node_id key");
            }
            parse_peer_uri(target)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CompiledPeer {
    node_id: String,
    node_hash: [u8; 8],
    http_uri: Uri,
    dial_authority: String,
    pool: Arc<Pool>,
}

fn parse_peer_uri(raw: &str) -> Result<(Uri, String)> {
    let trimmed = raw.trim();
    let normalized = if let Some(rest) = trimmed.strip_prefix("h2c://") {
        format!("http://{rest}")
    } else if trimmed.starts_with("http://") {
        trimmed.to_owned()
    } else {
        bail!("mesh peer {raw:?} must use http:// or h2c:// scheme");
    };
    let uri: Uri = normalized
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid mesh peer URI {raw:?}: {e}"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("mesh peer URI {raw:?} is missing host:port"))?;
    let host = authority.host();
    if host.is_empty() {
        bail!("mesh peer URI {raw:?} is missing host");
    }
    let port = authority.port_u16().unwrap_or(80);
    if port == 0 {
        bail!("mesh peer URI {raw:?} has invalid port 0");
    }
    let dial_authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let base_uri: Uri = format!("http://{dial_authority}/")
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid normalized mesh peer URI for {raw:?}: {e}"))?;
    Ok((base_uri, dial_authority))
}

/// Computes the 8-byte `SHA256(node_id)[..8]` identifier used in `B10` signed markers.
pub fn hash_node_id(node_id: &str) -> [u8; 8] {
    let d = digest(&SHA256, node_id.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&d.as_ref()[..8]);
    out
}

/// Encodes an indistinguishable signed route marker inside an `X-Padding`-compatible string:
/// `base64url_nopad(v1[1] || node_id_hash[8] || ts_bucket[4 BE] || hmac_tag[16])` (39 chars)
/// followed by random alphanumeric padding so total length is `>= 100` chars.
pub fn encode_route_marker(target_node_id: &str, shared_secret: &str, now_unix: u64) -> String {
    let rng = SystemRandom::new();
    let mut extra_byte = [0u8; 1];
    let jitter = if rng.fill(&mut extra_byte).is_ok() {
        usize::from(extra_byte[0] % 48)
    } else {
        16
    };
    encode_route_marker_with_len(
        target_node_id,
        shared_secret,
        now_unix,
        MIN_PADDED_MARKER_LEN + jitter,
    )
}

/// Deterministic-length variant of [`encode_route_marker`] (clamped to `>= 39` chars).
pub fn encode_route_marker_with_len(
    target_node_id: &str,
    shared_secret: &str,
    now_unix: u64,
    total_len: usize,
) -> String {
    let mut payload = [0u8; ROUTE_MARKER_PAYLOAD_BYTES];
    payload[0] = ROUTE_MARKER_VERSION_V1;
    payload[1..9].copy_from_slice(&hash_node_id(target_node_id));
    let ts_bucket = (now_unix.min(u64::from(u32::MAX))) as u32;
    payload[9..13].copy_from_slice(&ts_bucket.to_be_bytes());

    let key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret.as_bytes());
    let tag = hmac::sign(&key, &payload[..13]);
    payload[13..29].copy_from_slice(&tag.as_ref()[..16]);

    let target = total_len.max(ROUTE_MARKER_B64_LEN);
    let mut out = String::with_capacity(target);
    URL_SAFE_NO_PAD.encode_string(payload, &mut out);
    debug_assert_eq!(out.len(), ROUTE_MARKER_B64_LEN);

    let pad_len = target.saturating_sub(out.len());
    if pad_len > 0 {
        let rng = SystemRandom::new();
        let mut rand_bytes = vec![0u8; pad_len];
        if rng.fill(&mut rand_bytes).is_err() {
            // Fallback mixing if SystemRandom fails transiently
            let mut state = now_unix ^ 0x9e37_79b9_7f4a_7c15;
            for b in &mut rand_bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state & 0xff) as u8;
            }
        }
        for b in rand_bytes {
            out.push(ALPHANUM[usize::from(b) % ALPHANUM.len()] as char);
        }
    }
    out
}

/// Silently verifies and decodes a route marker against `peers` keys.
///
/// Any invalid base64, expired timestamp, bad HMAC, or unknown `node_id_hash` returns `None`
/// with zero side effects or error oracle.
pub fn decode_route_marker(
    header_value: &str,
    shared_secret: &str,
    peers: &BTreeMap<String, String>,
    marker_ttl_secs: u64,
    now_unix: u64,
) -> Option<String> {
    if shared_secret.is_empty() || peers.is_empty() {
        return None;
    }
    let trimmed = header_value.trim();
    if trimmed.len() < ROUTE_MARKER_B64_LEN || !trimmed.is_char_boundary(ROUTE_MARKER_B64_LEN) {
        return None;
    }
    let prefix = &trimmed[..ROUTE_MARKER_B64_LEN];
    let mut decoded = [0u8; ROUTE_MARKER_PAYLOAD_BYTES];
    let decoded_len = URL_SAFE_NO_PAD.decode_slice(prefix, &mut decoded).ok()?;
    if decoded_len != ROUTE_MARKER_PAYLOAD_BYTES || decoded[0] != ROUTE_MARKER_VERSION_V1 {
        return None;
    }

    let key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret.as_bytes());
    let expected = hmac::sign(&key, &decoded[..13]);
    if !ct_eq(&expected.as_ref()[..16], &decoded[13..29]) {
        return None;
    }

    let ts_bucket = u32::from_be_bytes([decoded[9], decoded[10], decoded[11], decoded[12]]);
    if now_unix.abs_diff(u64::from(ts_bucket)) > marker_ttl_secs {
        return None;
    }

    let mut target_hash = [0u8; 8];
    target_hash.copy_from_slice(&decoded[1..9]);
    peers
        .keys()
        .find(|peer_id| hash_node_id(peer_id) == target_hash)
        .cloned()
}

fn decode_route_marker_compiled<'a>(
    header_value: &str,
    shared_secret: &str,
    peers: &'a [CompiledPeer],
    marker_ttl_secs: u64,
    now_unix: u64,
) -> Option<&'a CompiledPeer> {
    if shared_secret.is_empty() || peers.is_empty() {
        return None;
    }
    let trimmed = header_value.trim();
    if trimmed.len() < ROUTE_MARKER_B64_LEN || !trimmed.is_char_boundary(ROUTE_MARKER_B64_LEN) {
        return None;
    }
    let prefix = &trimmed[..ROUTE_MARKER_B64_LEN];
    let mut decoded = [0u8; ROUTE_MARKER_PAYLOAD_BYTES];
    let decoded_len = URL_SAFE_NO_PAD.decode_slice(prefix, &mut decoded).ok()?;
    if decoded_len != ROUTE_MARKER_PAYLOAD_BYTES || decoded[0] != ROUTE_MARKER_VERSION_V1 {
        return None;
    }

    let key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret.as_bytes());
    let expected = hmac::sign(&key, &decoded[..13]);
    if !ct_eq(&expected.as_ref()[..16], &decoded[13..29]) {
        return None;
    }

    let ts_bucket = u32::from_be_bytes([decoded[9], decoded[10], decoded[11], decoded[12]]);
    if now_unix.abs_diff(u64::from(ts_bucket)) > marker_ttl_secs {
        return None;
    }

    let mut target_hash = [0u8; 8];
    target_hash.copy_from_slice(&decoded[1..9]);
    peers.iter().find(|p| p.node_hash == target_hash)
}

/// Generates `(X-Raddy-Mesh-Client-Ip, X-Raddy-Mesh-Client-Sig)` values for pooled `h2c` forwarding.
pub fn sign_forwarded_client_ip(
    client_ip: IpAddr,
    shared_secret: &str,
    now_unix: u64,
) -> (String, String) {
    let canonical = client_ip.to_canonical().to_string();
    let msg = format!("{now_unix}.{canonical}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret.as_bytes());
    let tag = hmac::sign(&key, msg.as_bytes());
    let mut hex_sig = String::with_capacity(64);
    for byte in tag.as_ref() {
        let _ = write!(hex_sig, "{byte:02x}");
    }
    (canonical, format!("{now_unix}.{hex_sig}"))
}

/// Verifies `X-Raddy-Mesh-Client-Ip` + `X-Raddy-Mesh-Client-Sig` headers from an Entry node.
pub fn verify_forwarded_client_ip(
    ip_header: &str,
    sig_header: &str,
    shared_secret: &str,
    max_skew_secs: u64,
    now_unix: u64,
) -> Option<IpAddr> {
    if shared_secret.is_empty() {
        return None;
    }
    let ip: IpAddr = ip_header.trim().parse::<IpAddr>().ok()?.to_canonical();
    let (ts_str, hex_sig) = sig_header.trim().split_once('.')?;
    let ts: u64 = ts_str.parse().ok()?;
    let sig_bytes = decode_hex_32(hex_sig)?;
    let msg = format!("{ts}.{ip}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, shared_secret.as_bytes());
    hmac::verify(&key, msg.as_bytes(), &sig_bytes).ok()?;
    if now_unix.abs_diff(ts) > max_skew_secs {
        return None;
    }
    Some(ip)
}

/// Convenience helper extracting and verifying forwarded client IP directly from HTTP headers.
pub fn verify_forwarded_client_ip_from_headers(
    headers: &HeaderMap,
    shared_secret: &str,
    max_skew_secs: u64,
    now_unix: u64,
) -> Option<IpAddr> {
    let ip_val = headers.get(MESH_CLIENT_IP_HEADER)?.to_str().ok()?;
    let sig_val = headers.get(MESH_CLIENT_SIG_HEADER)?.to_str().ok()?;
    verify_forwarded_client_ip(ip_val, sig_val, shared_secret, max_skew_secs, now_unix)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalizes `(client_addr, local_addr)` so IPv4/IPv6 families match for PROXY protocol v2.
pub(crate) fn normalize_proxy_v2_addresses(
    client_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Addresses {
    let src = SocketAddr::new(client_addr.ip().to_canonical(), client_addr.port());
    let dst_ip = local_addr.ip().to_canonical();
    let dst = match (src.ip(), dst_ip) {
        (IpAddr::V4(_), IpAddr::V6(_)) => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_addr.port())
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_addr.port())
        }
        _ => SocketAddr::new(dst_ip, local_addr.port()),
    };
    Addresses {
        source: src,
        destination: dst,
    }
}

/// Encodes a PROXY protocol v2 binary header using `crate::proxy_protocol`.
pub fn encode_proxy_v2_header(client_addr: SocketAddr, local_addr: SocketAddr) -> Vec<u8> {
    let addresses = normalize_proxy_v2_addresses(client_addr, local_addr);
    proxy_protocol::encode(ProxyVersion::V2, Some(addresses))
        .as_slice()
        .to_vec()
}

/// Writes a PROXY protocol v2 binary header onto a freshly dialed `h2c` stream.
pub async fn write_proxy_v2_header<S>(
    stream: &mut S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let addresses = normalize_proxy_v2_addresses(client_addr, local_addr);
    proxy_protocol::write(stream, ProxyVersion::V2, Some(addresses)).await
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct MeshPairKey {
    entry: String,
    exit: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct MeshRequestKey {
    entry: String,
    exit: String,
    status: String,
}

#[derive(Default)]
struct MeshMetricsState {
    active_conns: HashMap<MeshPairKey, i64>,
    requests_total: HashMap<MeshRequestKey, u64>,
    bytes_total: HashMap<MeshPairKey, u64>,
}

/// Cardinality-bounded Prometheus metrics for `B10` front-mesh transit traffic.
#[derive(Default)]
pub struct MeshMetrics {
    state: Mutex<MeshMetricsState>,
}

static GLOBAL_MESH_METRICS: OnceLock<Arc<MeshMetrics>> = OnceLock::new();

impl MeshMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn global() -> &'static Arc<MeshMetrics> {
        GLOBAL_MESH_METRICS.get_or_init(|| Arc::new(MeshMetrics::new()))
    }

    fn pair_key(map_len: usize, entry: &str, exit: &str) -> MeshPairKey {
        if map_len >= MAX_TRACKED_MESH_PAIRS {
            MeshPairKey {
                entry: "other".to_owned(),
                exit: "other".to_owned(),
            }
        } else {
            MeshPairKey {
                entry: entry.to_owned(),
                exit: exit.to_owned(),
            }
        }
    }

    pub fn inc_active(&self, entry: &str, exit: &str) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let direct = MeshPairKey {
            entry: entry.to_owned(),
            exit: exit.to_owned(),
        };
        let key = if st.active_conns.contains_key(&direct) {
            direct
        } else {
            Self::pair_key(st.active_conns.len(), entry, exit)
        };
        *st.active_conns.entry(key).or_insert(0) += 1;
    }

    pub fn dec_active(&self, entry: &str, exit: &str) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let direct = MeshPairKey {
            entry: entry.to_owned(),
            exit: exit.to_owned(),
        };
        if let Some(val) = st.active_conns.get_mut(&direct) {
            *val = (*val - 1).max(0);
            return;
        }
        let overflow = MeshPairKey {
            entry: "other".to_owned(),
            exit: "other".to_owned(),
        };
        if let Some(val) = st.active_conns.get_mut(&overflow) {
            *val = (*val - 1).max(0);
        }
    }

    pub fn record_request(&self, entry: &str, exit: &str, status: &str) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let direct = MeshRequestKey {
            entry: entry.to_owned(),
            exit: exit.to_owned(),
            status: status.to_owned(),
        };
        let key = if st.requests_total.contains_key(&direct)
            || st.requests_total.len() < MAX_TRACKED_MESH_STATUS_SERIES
        {
            direct
        } else {
            MeshRequestKey {
                entry: "other".to_owned(),
                exit: "other".to_owned(),
                status: status.to_owned(),
            }
        };
        *st.requests_total.entry(key).or_insert(0) += 1;
    }

    pub fn record_bytes(&self, entry: &str, exit: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let direct = MeshPairKey {
            entry: entry.to_owned(),
            exit: exit.to_owned(),
        };
        let key = if st.bytes_total.contains_key(&direct) {
            direct
        } else {
            Self::pair_key(st.bytes_total.len(), entry, exit)
        };
        *st.bytes_total.entry(key).or_insert(0) += bytes;
    }

    pub fn render_prometheus(&self, out: &mut String) {
        let (active, requests, bytes) = {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let mut active: Vec<_> = st
                .active_conns
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            active.sort_by(|a, b| a.0.cmp(&b.0));

            let mut requests: Vec<_> = st
                .requests_total
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            requests.sort_by(|a, b| a.0.cmp(&b.0));

            let mut bytes: Vec<_> = st
                .bytes_total
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            bytes.sort_by(|a, b| a.0.cmp(&b.0));
            (active, requests, bytes)
        };

        let _ = writeln!(
            out,
            "# HELP raddy_mesh_transit_active_connections Currently active mesh transit connections by entry and exit node."
        );
        let _ = writeln!(out, "# TYPE raddy_mesh_transit_active_connections gauge");
        for (k, v) in active {
            let _ = writeln!(
                out,
                "raddy_mesh_transit_active_connections{{entry=\"{}\",exit=\"{}\"}} {v}",
                escape_prom_label(&k.entry),
                escape_prom_label(&k.exit)
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_mesh_transit_requests_total Total mesh transit requests by entry, exit, and status."
        );
        let _ = writeln!(out, "# TYPE raddy_mesh_transit_requests_total counter");
        for (k, v) in requests {
            let _ = writeln!(
                out,
                "raddy_mesh_transit_requests_total{{entry=\"{}\",exit=\"{}\",status=\"{}\"}} {v}",
                escape_prom_label(&k.entry),
                escape_prom_label(&k.exit),
                escape_prom_label(&k.status)
            );
        }

        let _ = writeln!(
            out,
            "# HELP raddy_mesh_transit_bytes_total Total mesh transit bytes forwarded by entry and exit node."
        );
        let _ = writeln!(out, "# TYPE raddy_mesh_transit_bytes_total counter");
        for (k, v) in bytes {
            let _ = writeln!(
                out,
                "raddy_mesh_transit_bytes_total{{entry=\"{}\",exit=\"{}\"}} {v}",
                escape_prom_label(&k.entry),
                escape_prom_label(&k.exit)
            );
        }
    }
}

fn escape_prom_label(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => {}
            _ => escaped.push(ch),
        }
    }
    escaped
}

struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Optional bit-per-second (`max_transit_bps`) token-bucket limiter for mesh transit forwarding.
pub struct TransitBandwidthLimiter {
    rate_bps: u64,
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    state: Mutex<TokenBucketState>,
}

impl TransitBandwidthLimiter {
    pub fn new(rate_bps: u64) -> Self {
        let rate_bytes_per_sec = (rate_bps as f64) / 8.0;
        let burst = if rate_bps == 0 {
            0.0
        } else {
            ((rate_bps / 8) / 4).clamp(TOKEN_BUCKET_MIN_BURST, TOKEN_BUCKET_MAX_BURST) as f64
        };
        Self {
            rate_bps,
            rate_bytes_per_sec,
            burst_bytes: burst,
            state: Mutex::new(TokenBucketState {
                tokens: burst,
                last_refill: Instant::now(),
            }),
        }
    }

    #[inline]
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    #[inline]
    pub fn rate_bytes_per_sec(&self) -> f64 {
        self.rate_bytes_per_sec
    }

    /// Non-blocking check/consume. Returns `false` if `rate_bps > 0` and insufficient tokens remain.
    pub fn try_consume(&self, bytes: u64) -> bool {
        if self.rate_bps == 0 || bytes == 0 {
            return true;
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        st.last_refill = now;
        st.tokens = (st.tokens + elapsed * self.rate_bytes_per_sec).min(self.burst_bytes);
        let needed = bytes as f64;
        if st.tokens >= needed {
            st.tokens -= needed;
            true
        } else {
            false
        }
    }

    /// Reserves `bytes`, returning any sleep duration required before forwarding.
    pub fn reserve_delay(&self, bytes: u64) -> Duration {
        if self.rate_bps == 0 || bytes == 0 || self.rate_bytes_per_sec <= 0.0 {
            return Duration::ZERO;
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        st.last_refill = now;
        st.tokens = (st.tokens + elapsed * self.rate_bytes_per_sec).min(self.burst_bytes);
        let max_debt = -(self.rate_bytes_per_sec * MAX_TRANSIT_QUEUE_WAIT_SECS);
        st.tokens = (st.tokens - bytes as f64).max(max_debt);
        if st.tokens >= 0.0 {
            Duration::ZERO
        } else {
            let deficit = -st.tokens;
            Duration::try_from_secs_f64(
                (deficit / self.rate_bytes_per_sec).min(MAX_TRANSIT_QUEUE_WAIT_SECS),
            )
            .unwrap_or(Duration::from_secs(60))
        }
    }

    /// Waits until `bytes` fit within the configured `max_transit_bps` token bucket.
    pub async fn acquire(&self, bytes: u64) {
        let delay = self.reserve_delay(bytes);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

/// RAII guard for an active mesh transit connection slot.
pub struct TransitGuard {
    active_conns: Arc<AtomicUsize>,
    metrics: Arc<MeshMetrics>,
    entry: String,
    exit: String,
}

impl Drop for TransitGuard {
    fn drop(&mut self) {
        self.active_conns.fetch_sub(1, Ordering::AcqRel);
        self.metrics.dec_active(&self.entry, &self.exit);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshRouteDecision {
    Local,
    Forward { target_node_id: String },
}

#[derive(Debug, thiserror::Error)]
pub enum MeshForwardError {
    #[error("mesh transit is disabled")]
    Disabled,
    #[error("unknown mesh target peer {0:?}")]
    UnknownPeer(String),
    #[error("mesh transit connection limit reached ({0})")]
    TransitConnLimitExceeded(usize),
    #[error("invalid mesh request authority: {0}")]
    InvalidAuthority(String),
    #[error("mesh upstream forwarding failed: {0}")]
    Upstream(String),
}

impl MeshForwardError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Disabled | Self::UnknownPeer(_) => StatusCode::BAD_GATEWAY,
            Self::TransitConnLimitExceeded(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::InvalidAuthority(_) => StatusCode::BAD_REQUEST,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

struct MeteredBody<B> {
    inner: B,
    metrics: Arc<MeshMetrics>,
    limiter: Arc<TransitBandwidthLimiter>,
    entry: String,
    exit: String,
    _permit: Option<Arc<H2StreamPermit>>,
    _transit_guard: Option<Arc<TransitGuard>>,
    pending_frame: Option<Frame<Bytes>>,
    pending_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<B> HttpBody for MeteredBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(sleep) = self.pending_sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.pending_sleep = None,
            }
        }
        if let Some(frame) = self.pending_frame.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    if len > 0 {
                        self.metrics.record_bytes(&self.entry, &self.exit, len);
                        let delay = self.limiter.reserve_delay(len);
                        if !delay.is_zero() {
                            let mut sleep = Box::pin(tokio::time::sleep(delay));
                            match sleep.as_mut().poll(cx) {
                                Poll::Pending => {
                                    self.pending_frame = Some(frame);
                                    self.pending_sleep = Some(sleep);
                                    return Poll::Pending;
                                }
                                Poll::Ready(()) => {}
                            }
                        }
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending_frame.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        if let Some(extra) = self
            .pending_frame
            .as_ref()
            .and_then(Frame::data_ref)
            .map(|d| d.len() as u64)
        {
            hint.set_lower(hint.lower().saturating_add(extra));
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(extra));
            }
        }
        hint
    }
}

/// Strips HTTP/1.1 hop-by-hop headers (RFC 9113 §8.2.2) before forwarding over `h2c`.
pub fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(http::header::CONNECTION) {
        for raw_token in value.as_bytes().split(|&b| b == b',') {
            let trimmed = trim_ascii_ows(raw_token);
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case(b"keep-alive")
                || trimmed.eq_ignore_ascii_case(b"content-length")
                || trimmed.eq_ignore_ascii_case(b"host")
                || trimmed.eq_ignore_ascii_case(b"te")
            {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(trimmed) {
                nominated.push(name);
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    headers.remove(http::header::CONNECTION);
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(HeaderName::from_static("proxy-connection"));
    headers.remove(http::header::TRAILER);
    headers.remove(http::header::TRANSFER_ENCODING);
    headers.remove(http::header::UPGRADE);

    if headers.contains_key(http::header::TE) {
        let keep_trailers = headers.get_all(http::header::TE).iter().any(|val| {
            val.as_bytes()
                .split(|&b| b == b',')
                .any(|item| trim_ascii_ows(item).eq_ignore_ascii_case(b"trailers"))
        });
        headers.remove(http::header::TE);
        if keep_trailers {
            headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
        }
    }
}

#[inline]
fn trim_ascii_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Front-mesh router handling signed marker verification, transit admission control,
/// bandwidth limiting, per-peer pooled / PROXYv2 `h2c` forwarding, and per-`(entry, exit)` metrics.
pub struct MeshRouter {
    config: MeshConfig,
    marker_header: HeaderName,
    peers: Vec<CompiledPeer>,
    connector: HttpConnector,
    h2_config: H2Config,
    active_conns: Arc<AtomicUsize>,
    bandwidth_limiter: Arc<TransitBandwidthLimiter>,
    metrics: Arc<MeshMetrics>,
}

impl MeshRouter {
    pub fn new(config: MeshConfig) -> Result<Self> {
        Self::with_metrics(config, Arc::new(MeshMetrics::new()))
    }

    pub fn with_global_metrics(config: MeshConfig) -> Result<Self> {
        Self::with_metrics(config, MeshMetrics::global().clone())
    }

    pub fn with_metrics(config: MeshConfig, metrics: Arc<MeshMetrics>) -> Result<Self> {
        config.validate()?;
        let marker_header = HeaderName::from_bytes(config.marker_header.trim().as_bytes())
            .unwrap_or_else(|_| HeaderName::from_static(DEFAULT_MARKER_HEADER));
        let mut peers = Vec::with_capacity(config.peers.len());
        for (node_id, raw_uri) in &config.peers {
            let (http_uri, dial_authority) = parse_peer_uri(raw_uri)?;
            peers.push(CompiledPeer {
                node_id: node_id.clone(),
                node_hash: hash_node_id(node_id),
                http_uri,
                dial_authority,
                pool: Arc::new(Pool::with_max_streams_per_conn(0)),
            });
        }
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(10)));

        let max_bps = config.max_transit_bps;
        Ok(Self {
            config,
            marker_header,
            peers,
            connector,
            h2_config: H2Config::default(),
            active_conns: Arc::new(AtomicUsize::new(0)),
            bandwidth_limiter: Arc::new(TransitBandwidthLimiter::new(max_bps)),
            metrics,
        })
    }

    #[inline]
    pub fn config(&self) -> &MeshConfig {
        &self.config
    }

    #[inline]
    pub fn metrics(&self) -> &Arc<MeshMetrics> {
        &self.metrics
    }

    #[inline]
    pub fn active_transit_conns(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bandwidth_limiter(&self) -> &Arc<TransitBandwidthLimiter> {
        &self.bandwidth_limiter
    }

    /// Inspects the configured `marker_header` and resolves whether this request stays local
    /// or forwards to a peer node. Never leaks an error oracle for random/invalid markers.
    pub fn resolve_route(&self, headers: &HeaderMap, now_unix: u64) -> MeshRouteDecision {
        if !self.config.enabled {
            return MeshRouteDecision::Local;
        }
        let Some(raw) = headers
            .get(&self.marker_header)
            .and_then(|v| v.to_str().ok())
        else {
            return MeshRouteDecision::Local;
        };
        let Some(peer) = decode_route_marker_compiled(
            raw,
            &self.config.shared_secret,
            &self.peers,
            self.config.marker_ttl_secs,
            now_unix,
        ) else {
            return MeshRouteDecision::Local;
        };
        if peer.node_id == self.config.node_id {
            return MeshRouteDecision::Local;
        }
        MeshRouteDecision::Forward {
            target_node_id: peer.node_id.clone(),
        }
    }

    /// Acquires a bounded transit slot up to `max_transit_conns`, returning an RAII guard.
    pub fn try_acquire_transit(
        &self,
        exit_node_id: &str,
    ) -> Result<TransitGuard, MeshForwardError> {
        let mut cur = self.active_conns.load(Ordering::Acquire);
        loop {
            if cur >= self.config.max_transit_conns {
                self.metrics
                    .record_request(&self.config.node_id, exit_node_id, "503");
                return Err(MeshForwardError::TransitConnLimitExceeded(
                    self.config.max_transit_conns,
                ));
            }
            match self.active_conns.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.metrics.inc_active(&self.config.node_id, exit_node_id);
                    return Ok(TransitGuard {
                        active_conns: self.active_conns.clone(),
                        metrics: self.metrics.clone(),
                        entry: self.config.node_id.clone(),
                        exit: exit_node_id.to_owned(),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Verifies incoming forwarded client-IP metadata headers using `shared_secret`.
    pub fn verify_client_ip(&self, headers: &HeaderMap, now_unix: u64) -> Option<IpAddr> {
        verify_forwarded_client_ip_from_headers(
            headers,
            &self.config.shared_secret,
            self.config.marker_ttl_secs,
            now_unix,
        )
    }

    /// Forwards an HTTP/XHTTP request over the NetBird mesh to `target_node_id`.
    ///
    /// - When `proxy_protocol == false`: uses the pooled `h2c` client (`crate::h2c_pool::Pool`)
    ///   and attaches HMAC-signed `X-Raddy-Mesh-Client-Ip` + `X-Raddy-Mesh-Client-Sig`.
    /// - When `proxy_protocol == true`: dials a dedicated per-client `h2c` connection with
    ///   a PROXY protocol v2 preamble (`crate::proxy_protocol`) carrying `client_addr`.
    pub async fn forward_request(
        &self,
        target_node_id: &str,
        mut req: Request<Body>,
        client_addr: SocketAddr,
        local_addr: SocketAddr,
        now_unix: u64,
    ) -> Result<Response<Body>, MeshForwardError> {
        if !self.config.enabled {
            return Err(MeshForwardError::Disabled);
        }
        let peer = self
            .peers
            .iter()
            .find(|p| p.node_id == target_node_id)
            .ok_or_else(|| MeshForwardError::UnknownPeer(target_node_id.to_owned()))?;

        let guard = Arc::new(self.try_acquire_transit(&peer.node_id)?);

        // Preserve request path/query while always normalizing outbound h2c URI to `http://`
        // and validated authority, and stripping `Host` so HTTP/2 carries only `:authority`.
        *req.version_mut() = Version::HTTP_2;
        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .to_owned();
        let raw_authority = if let Some(uri_auth) = req.uri().authority()
            && !uri_auth.as_str().is_empty()
        {
            uri_auth.as_str().to_owned()
        } else if let Some(hv) = req.headers().get(http::header::HOST) {
            let raw = hv.to_str().map_err(|_| {
                MeshForwardError::InvalidAuthority("non-ASCII Host header".to_owned())
            })?;
            if raw.is_empty() {
                peer.dial_authority.clone()
            } else {
                raw.to_owned()
            }
        } else {
            peer.dial_authority.clone()
        };
        if raw_authority.contains(['/', '?', '#', '@', '\\'])
            || raw_authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(MeshForwardError::InvalidAuthority(format!(
                "disallowed characters in authority {raw_authority:?}"
            )));
        }
        let authority = http::uri::Authority::from_str(&raw_authority).map_err(|e| {
            MeshForwardError::InvalidAuthority(format!("invalid authority {raw_authority:?}: {e}"))
        })?;
        if authority.as_str().contains('@') || authority.host().is_empty() {
            return Err(MeshForwardError::InvalidAuthority(format!(
                "invalid authority {raw_authority:?}"
            )));
        }
        let rebuilt = Uri::builder()
            .scheme("http")
            .authority(authority)
            .path_and_query(path_and_query.as_str())
            .build()
            .map_err(|e| MeshForwardError::InvalidAuthority(format!("failed to build URI: {e}")))?;
        *req.uri_mut() = rebuilt;
        // Strip Host, marker header, untrusted mesh client-IP headers, and HTTP/1.1 hop-by-hop headers
        // (RFC 9113 §8.2.2) before h2c forwarding.
        req.headers_mut().remove(http::header::HOST);
        req.headers_mut().remove(&self.marker_header);
        req.headers_mut().remove(MESH_CLIENT_IP_HEADER);
        req.headers_mut().remove(MESH_CLIENT_SIG_HEADER);
        strip_hop_by_hop_headers(req.headers_mut());

        // Meter & pace outbound request body frames; retain TransitGuard while upload body streams.
        let (parts, req_body) = req.into_parts();
        let metered_req_body: BoxBody<Bytes, BoxError> = MeteredBody {
            inner: req_body,
            metrics: self.metrics.clone(),
            limiter: self.bandwidth_limiter.clone(),
            entry: self.config.node_id.clone(),
            exit: peer.node_id.clone(),
            _permit: None,
            _transit_guard: Some(Arc::clone(&guard)),
            pending_frame: None,
            pending_sleep: None,
        }
        .boxed();
        let mut req = Request::from_parts(parts, Body::Boxed(metered_req_body));

        let result = if self.config.proxy_protocol {
            let mut tcp = tokio::time::timeout(
                PROXY_PROTOCOL_CONNECT_TIMEOUT,
                TcpStream::connect(&peer.dial_authority),
            )
            .await
            .map_err(|_| {
                self.metrics
                    .record_request(&self.config.node_id, &peer.node_id, "502");
                MeshForwardError::Upstream(format!("connect {} timed out", peer.dial_authority))
            })?
            .map_err(|e| {
                self.metrics
                    .record_request(&self.config.node_id, &peer.node_id, "502");
                MeshForwardError::Upstream(format!("connect {}: {e}", peer.dial_authority))
            })?;
            let _ = tcp.set_nodelay(true);
            tokio::time::timeout(
                crate::proxy_protocol::HEADER_TIMEOUT,
                write_proxy_v2_header(&mut tcp, client_addr, local_addr),
            )
            .await
            .map_err(|_| {
                self.metrics
                    .record_request(&self.config.node_id, &peer.node_id, "502");
                MeshForwardError::Upstream("write PROXY v2 timed out".to_owned())
            })?
            .map_err(|e| {
                self.metrics
                    .record_request(&self.config.node_id, &peer.node_id, "502");
                MeshForwardError::Upstream(format!("write PROXY v2: {e}"))
            })?;
            request_once(TokioIo::new(tcp), req, self.h2_config, false)
                .await
                .map(|resp| (resp, None))
        } else {
            let (ip_val, sig_val) =
                sign_forwarded_client_ip(client_addr.ip(), &self.config.shared_secret, now_unix);
            if let Ok(hv) = HeaderValue::from_str(&ip_val) {
                req.headers_mut().insert(MESH_CLIENT_IP_HEADER, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&sig_val) {
                req.headers_mut().insert(MESH_CLIENT_SIG_HEADER, hv);
            }
            peer.pool
                .request(
                    H2cTarget::Tcp(&self.connector, &peer.http_uri),
                    req,
                    self.h2_config,
                )
                .await
                .map(|(resp, permit)| (resp, Some(permit)))
        };

        let (resp, permit) = match result {
            Ok(pair) => pair,
            Err(err) => {
                self.metrics
                    .record_request(&self.config.node_id, &peer.node_id, "502");
                return Err(MeshForwardError::Upstream(err.to_string()));
            }
        };

        let status_str = resp.status().as_u16().to_string();
        self.metrics
            .record_request(&self.config.node_id, &peer.node_id, &status_str);

        let (resp_parts, resp_body) = resp.into_parts();
        let metered_resp_body: BoxBody<Bytes, BoxError> = MeteredBody {
            inner: resp_body,
            metrics: self.metrics.clone(),
            limiter: self.bandwidth_limiter.clone(),
            entry: self.config.node_id.clone(),
            exit: peer.node_id.clone(),
            _permit: permit,
            _transit_guard: Some(guard),
            pending_frame: None,
            pending_sleep: None,
        }
        .boxed();

        Ok(Response::from_parts(
            resp_parts,
            Body::Boxed(metered_resp_body),
        ))
    }
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, server::conn::http2 as h2_server, service::service_fn};
    use hyper_util::rt::TokioExecutor;
    use tokio::net::TcpListener;

    use super::*;

    fn sample_peers() -> BTreeMap<String, String> {
        let mut peers = BTreeMap::new();
        peers.insert("exit-a".to_owned(), "h2c://100.64.0.10:8080".to_owned());
        peers.insert("exit-b".to_owned(), "http://100.64.0.11:8080".to_owned());
        peers
    }

    #[test]
    fn route_marker_encodes_padded_value_and_verifies_silently() {
        let peers = sample_peers();
        let secret = "mesh-super-secret-key-0123456789";
        let now = 1_760_000_000;

        let marker = encode_route_marker("exit-a", secret, now);
        assert!(
            marker.len() >= MIN_PADDED_MARKER_LEN,
            "expected >= 100 chars, got {}",
            marker.len()
        );
        assert!(
            marker
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "marker must look like opaque X-Padding alphanumeric/base64url: {marker}"
        );

        // Decodes cleanly within TTL window.
        assert_eq!(
            decode_route_marker(&marker, secret, &peers, 300, now + 120).as_deref(),
            Some("exit-a")
        );

        // Expired marker returns None silently.
        assert_eq!(
            decode_route_marker(&marker, secret, &peers, 300, now + 301),
            None
        );

        // Wrong secret returns None silently.
        assert_eq!(
            decode_route_marker(&marker, "wrong-secret", &peers, 300, now),
            None
        );

        // Unknown node_id is rejected even with valid secret.
        let unknown_marker = encode_route_marker("exit-unknown", secret, now);
        assert_eq!(
            decode_route_marker(&unknown_marker, secret, &peers, 300, now),
            None
        );

        // Tampered marker prefix returns None.
        let mut tampered = marker.clone().into_bytes();
        tampered[5] = if tampered[5] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert_eq!(
            decode_route_marker(&tampered, secret, &peers, 300, now),
            None
        );

        // Random X-Padding probe values return None silently without panics.
        for probe in [
            "",
            "abc",
            "x".repeat(120).as_str(),
            "not-base64!@#$%^&*()_+",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert_eq!(
                decode_route_marker(probe, secret, &peers, 300, now),
                None,
                "probe {probe:?} unexpectedly matched"
            );
        }
    }

    #[test]
    fn forwarded_client_ip_round_trip_and_tamper_rejection() {
        let secret = "mesh-client-ip-secret";
        let now = 1_760_000_500;

        for raw_ip in ["198.51.100.42", "::ffff:198.51.100.42", "2001:db8::7"] {
            let ip: IpAddr = raw_ip.parse().unwrap();
            let (hdr_ip, hdr_sig) = sign_forwarded_client_ip(ip, secret, now);
            let verified = verify_forwarded_client_ip(&hdr_ip, &hdr_sig, secret, 300, now + 10);
            assert_eq!(verified, Some(ip.to_canonical()));

            // Expired signature rejected.
            assert_eq!(
                verify_forwarded_client_ip(&hdr_ip, &hdr_sig, secret, 300, now + 301),
                None
            );
            // Modified IP rejected.
            assert_eq!(
                verify_forwarded_client_ip("198.51.100.99", &hdr_sig, secret, 300, now),
                None
            );
            // Wrong secret rejected.
            assert_eq!(
                verify_forwarded_client_ip(&hdr_ip, &hdr_sig, "bad-secret", 300, now),
                None
            );
        }
    }

    #[test]
    fn transit_conn_limit_bps_bucket_and_prometheus_metrics() {
        let cfg = MeshConfig {
            enabled: true,
            node_id: "entry-1".to_owned(),
            shared_secret: "secret-123".to_owned(),
            peers: sample_peers(),
            max_transit_conns: 2,
            max_transit_bps: 100_000,
            ..MeshConfig::default()
        };
        let router = MeshRouter::new(cfg).unwrap();

        let g1 = router.try_acquire_transit("exit-a").unwrap();
        let g2 = router.try_acquire_transit("exit-a").unwrap();
        assert_eq!(router.active_transit_conns(), 2);

        // Third concurrent connection hits max_transit_conns and records 503 metric.
        let err = router.try_acquire_transit("exit-a").err().unwrap();
        assert!(matches!(err, MeshForwardError::TransitConnLimitExceeded(2)));

        drop(g1);
        assert_eq!(router.active_transit_conns(), 1);
        let g3 = router.try_acquire_transit("exit-b").unwrap();
        assert_eq!(router.active_transit_conns(), 2);

        // Token bucket converts max_transit_bps (bits/sec) to bytes/sec:
        // 800_000 bps = 100_000 bytes/sec, burst = (100_000 / 4) = 25_000 bytes.
        let limiter = TransitBandwidthLimiter::new(800_000);
        assert_eq!(limiter.rate_bytes_per_sec(), 100_000.0);
        assert!(limiter.try_consume(15_000));
        assert!(limiter.try_consume(10_000));
        assert!(!limiter.try_consume(1_000));
        assert!(limiter.reserve_delay(50_000) >= Duration::from_millis(450));

        router.metrics().record_request("entry-1", "exit-a", "200");
        router.metrics().record_bytes("entry-1", "exit-a", 16_384);

        drop(g2);
        drop(g3);

        let mut prom = String::new();
        router.metrics().render_prometheus(&mut prom);
        assert!(
            prom.contains(
                "raddy_mesh_transit_active_connections{entry=\"entry-1\",exit=\"exit-a\"} 0"
            ),
            "{prom}"
        );
        assert!(
            prom.contains("raddy_mesh_transit_requests_total{entry=\"entry-1\",exit=\"exit-a\",status=\"200\"} 1"),
            "{prom}"
        );
        assert!(
            prom.contains("raddy_mesh_transit_requests_total{entry=\"entry-1\",exit=\"exit-a\",status=\"503\"} 1"),
            "{prom}"
        );
        assert!(
            prom.contains(
                "raddy_mesh_transit_bytes_total{entry=\"entry-1\",exit=\"exit-a\"} 16384"
            ),
            "{prom}"
        );
    }

    #[tokio::test]
    async fn forwards_pooled_h2c_and_proxy_protocol_v2_end_to_end() {
        // 1) Pooled h2c mode (proxy_protocol = false): Exit verifies X-Raddy-Mesh-Client-Ip/Sig.
        let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_listener.local_addr().unwrap();
        let secret = "e2e-mesh-secret";
        let secret_srv = secret.to_owned();
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = exit_listener.accept().await else {
                    break;
                };
                let secret_req = secret_srv.clone();
                tokio::spawn(async move {
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |req: Request<Incoming>| {
                                let secret = secret_req.clone();
                                async move {
                                    let verified_ip = verify_forwarded_client_ip_from_headers(
                                        req.headers(),
                                        &secret,
                                        300,
                                        current_unix_secs(),
                                    );
                                    let resp_text = verified_ip
                                        .map(|ip| ip.to_string())
                                        .unwrap_or_else(|| "unverified".to_owned());
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                        resp_text,
                                    ))))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut peers = BTreeMap::new();
        peers.insert("exit-a".to_owned(), format!("h2c://{exit_addr}"));
        let cfg = MeshConfig {
            enabled: true,
            node_id: "entry-1".to_owned(),
            shared_secret: secret.to_owned(),
            peers,
            proxy_protocol: false,
            ..MeshConfig::default()
        };
        let router = MeshRouter::new(cfg).unwrap();
        let now = current_unix_secs();
        let marker = encode_route_marker("exit-a", secret, now);
        let req = Request::get("/xhttp/sess-1")
            .header(http::header::HOST, "cdn.example.com")
            .header("x-padding", marker)
            .body(crate::server::empty_body())
            .unwrap();
        assert_eq!(
            router.resolve_route(req.headers(), now),
            MeshRouteDecision::Forward {
                target_node_id: "exit-a".to_owned()
            }
        );

        let client_addr: SocketAddr = "198.51.100.77:51234".parse().unwrap();
        let local_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let resp = router
            .forward_request("exit-a", req, client_addr, local_addr, now)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"198.51.100.77");
        srv_task.abort();

        // 2) Dedicated PROXY protocol v2 mode (proxy_protocol = true).
        let pp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pp_addr = pp_listener.local_addr().unwrap();
        let pp_srv = tokio::spawn(async move {
            let (mut socket, _) = pp_listener.accept().await.unwrap();
            let pp = proxy_protocol::read(&mut socket).await.unwrap().unwrap();
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                            pp.source.to_string(),
                        ))))
                    }),
                )
                .await;
        });

        let mut pp_peers = BTreeMap::new();
        pp_peers.insert("exit-pp".to_owned(), format!("http://{pp_addr}"));
        let pp_cfg = MeshConfig {
            enabled: true,
            node_id: "entry-2".to_owned(),
            shared_secret: secret.to_owned(),
            peers: pp_peers,
            proxy_protocol: true,
            ..MeshConfig::default()
        };
        let pp_router = MeshRouter::new(pp_cfg).unwrap();
        let pp_req = Request::get("/xhttp/sess-2")
            .header(http::header::HOST, "cdn.example.com")
            .body(crate::server::empty_body())
            .unwrap();
        let pp_resp = pp_router
            .forward_request("exit-pp", pp_req, client_addr, local_addr, now)
            .await
            .unwrap();
        assert_eq!(pp_resp.status(), StatusCode::OK);
        let pp_body = pp_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(pp_body.as_ref(), b"198.51.100.77:51234");
        pp_srv.await.unwrap();
    }

    #[tokio::test]
    async fn multi_peer_pool_isolation_never_cross_routes_between_exits() {
        async fn spawn_tagged_exit(tag: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let _ = h2_server::Builder::new(TokioExecutor::new())
                            .serve_connection(
                                TokioIo::new(socket),
                                service_fn(move |_req: Request<Incoming>| async move {
                                    Ok::<_, Infallible>(Response::new(Full::new(
                                        Bytes::from_static(tag.as_bytes()),
                                    )))
                                }),
                            )
                            .await;
                    });
                }
            });
            (addr, handle)
        }

        let (addr_a, task_a) = spawn_tagged_exit("exit-a-ok").await;
        let (addr_b, task_b) = spawn_tagged_exit("exit-b-ok").await;

        let mut peers = BTreeMap::new();
        peers.insert("exit-a".to_owned(), format!("h2c://{addr_a}"));
        peers.insert("exit-b".to_owned(), format!("h2c://{addr_b}"));
        let router = MeshRouter::new(MeshConfig {
            enabled: true,
            node_id: "entry-1".to_owned(),
            shared_secret: "multi-peer-secret".to_owned(),
            peers,
            ..MeshConfig::default()
        })
        .unwrap();

        let client_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let local_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let now = current_unix_secs();

        for _ in 0..3 {
            let req_a = Request::get("/xhttp/s1")
                .header(http::header::HOST, "cdn.example.com")
                .body(crate::server::empty_body())
                .unwrap();
            let resp_a = router
                .forward_request("exit-a", req_a, client_addr, local_addr, now)
                .await
                .unwrap();
            assert_eq!(
                resp_a
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                b"exit-a-ok"
            );

            let req_b = Request::get("/xhttp/s2")
                .header(http::header::HOST, "cdn.example.com")
                .body(crate::server::empty_body())
                .unwrap();
            let resp_b = router
                .forward_request("exit-b", req_b, client_addr, local_addr, now)
                .await
                .unwrap();
            assert_eq!(
                resp_b
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                b"exit-b-ok"
            );
        }

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn strips_http1_hop_by_hop_headers_and_retains_upload_guard() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(|req: Request<Incoming>| async move {
                        assert!(!req.headers().contains_key(http::header::CONNECTION));
                        assert!(!req.headers().contains_key("keep-alive"));
                        assert!(!req.headers().contains_key("proxy-connection"));
                        assert!(!req.headers().contains_key(http::header::TRANSFER_ENCODING));
                        assert!(!req.headers().contains_key(http::header::UPGRADE));
                        assert!(!req.headers().contains_key("x-hop-secret"));
                        assert_eq!(
                            req.headers()
                                .get(http::header::TE)
                                .and_then(|v| v.to_str().ok()),
                            Some("trailers")
                        );
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, Infallible>(Response::new(Full::new(body)))
                    }),
                )
                .await;
        });

        let mut peers = BTreeMap::new();
        peers.insert("exit-a".to_owned(), format!("h2c://{addr}"));
        let router = MeshRouter::new(MeshConfig {
            enabled: true,
            node_id: "entry-1".to_owned(),
            shared_secret: "hop-secret".to_owned(),
            peers,
            ..MeshConfig::default()
        })
        .unwrap();

        let req = Request::post("/xhttp/upload")
            .version(Version::HTTP_11)
            .header(http::header::HOST, "cdn.example.com")
            .header(http::header::CONNECTION, "keep-alive, x-hop-secret")
            .header("keep-alive", "timeout=5")
            .header("proxy-connection", "keep-alive")
            .header(http::header::UPGRADE, "websocket")
            .header(http::header::TE, "gzip, trailers")
            .header("x-hop-secret", "should-be-stripped")
            .body(Body::from_bytes(Bytes::from_static(b"upload-payload")))
            .unwrap();

        let resp = router
            .forward_request(
                "exit-a",
                req,
                "198.51.100.50:12345".parse().unwrap(),
                "203.0.113.10:443".parse().unwrap(),
                current_unix_secs(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(router.active_transit_conns(), 1);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"upload-payload");
        for _ in 0..100 {
            if router.active_transit_conns() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(router.active_transit_conns(), 0);
        drop(router);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn bandwidth_limiter_throttles_honoring_bits_per_second() {
        // 800_000 bits/sec = 100_000 bytes/sec, burst = 25_000 bytes.
        // Consuming 75_000 bytes after draining the 25_000 burst must wait ~500 ms.
        let limiter = TransitBandwidthLimiter::new(800_000);
        assert!(limiter.try_consume(25_000));
        let started = Instant::now();
        limiter.acquire(50_000).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400),
            "expected >= 400ms pacing at 800 kbps (100 KB/s), got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn rejects_host_header_path_smuggling_and_bounds_bandwidth_debt() {
        let mut peers = BTreeMap::new();
        peers.insert("exit-a".to_owned(), "h2c://127.0.0.1:1".to_owned());
        let router = MeshRouter::new(MeshConfig {
            enabled: true,
            node_id: "entry-1".to_owned(),
            shared_secret: "smuggle-secret".to_owned(),
            peers,
            ..MeshConfig::default()
        })
        .unwrap();

        for bad_host in [
            "exit.example.com/admin?orig=",
            "user@exit.example.com",
            "exit.example.com?q=1",
            "exit.example.com#frag",
            "bad host",
        ] {
            let req = Request::get("/xhttp/session-valid-0001")
                .version(Version::HTTP_11)
                .header(http::header::HOST, bad_host)
                .body(Body::from_bytes(Bytes::new()))
                .unwrap();
            let err = match router
                .forward_request(
                    "exit-a",
                    req,
                    "198.51.100.50:12345".parse().unwrap(),
                    "203.0.113.10:443".parse().unwrap(),
                    current_unix_secs(),
                )
                .await
            {
                Ok(resp) => panic!(
                    "host {bad_host:?} must fail with InvalidAuthority, got status {}",
                    resp.status()
                ),
                Err(err) => err,
            };
            assert!(
                matches!(err, MeshForwardError::InvalidAuthority(_)),
                "host {bad_host:?} must fail with InvalidAuthority, got {err:?}"
            );
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }

        // M-40: Negative token debt accumulates linearly across N concurrent streams (staggering
        // consecutive waits at exact max_transit_bps) up to the 60s ceiling.
        let limiter = TransitBandwidthLimiter::new(800_000); // 100 KB/s, burst 25 KB
        assert_eq!(limiter.reserve_delay(25_000), Duration::ZERO);
        let d1 = limiter.reserve_delay(25_000);
        let d2 = limiter.reserve_delay(25_000);
        let d3 = limiter.reserve_delay(25_000);
        assert!(
            d1 >= Duration::from_millis(240) && d1 <= Duration::from_millis(260),
            "expected ~250ms first staggered delay, got {d1:?}"
        );
        assert!(
            d2 >= Duration::from_millis(490) && d2 <= Duration::from_millis(520),
            "expected ~500ms second staggered delay, got {d2:?}"
        );
        assert!(
            d3 >= Duration::from_millis(740) && d3 <= Duration::from_millis(780),
            "expected ~750ms third staggered delay, got {d3:?}"
        );
        for _ in 0..500 {
            let delay = limiter.reserve_delay(65_536);
            assert!(
                delay <= Duration::from_secs(60),
                "linear debt delay exceeded 60s ceiling: {delay:?}"
            );
        }
    }

    #[tokio::test]
    async fn metered_body_paces_single_frame_before_yielding_and_normalizes_h2_https_uri() {
        // 1. M-40(a): Single-frame XHTTP packet-up body exceeding burst sleeps BEFORE yielding frame,
        //    and is_end_stream() stays false while pending_frame is buffered.
        let limiter = Arc::new(TransitBandwidthLimiter::new(800_000)); // 100 KB/s, burst 25 KB
        let metrics = Arc::new(MeshMetrics::new());
        let mut body = MeteredBody {
            inner: Full::new(Bytes::from(vec![b'x'; 45_000])),
            metrics,
            limiter,
            entry: "entry-1".to_owned(),
            exit: "exit-a".to_owned(),
            _permit: None,
            _transit_guard: None,
            pending_frame: None,
            pending_sleep: None,
        };
        assert!(!body.is_end_stream());
        let start = Instant::now();
        let collected = (&mut body).collect().await.unwrap().to_bytes();
        let elapsed = start.elapsed();
        assert_eq!(collected.len(), 45_000);
        assert!(body.is_end_stream());
        assert!(
            elapsed >= Duration::from_millis(170),
            "single-frame 45 KB body (20 KB over 25 KB burst at 100 KB/s) must sleep ~200ms before yielding, got {elapsed:?}"
        );

        // 2. L-14: Forwarding an HTTP/2 request with `https://` URI and `Host` header normalizes
        //    scheme to `http` and strips `Host` so outbound h2c carries only `:authority`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = h2_server::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(|req: Request<Incoming>| async move {
                        assert_eq!(req.uri().scheme_str(), Some("http"));
                        assert_eq!(
                            req.uri().authority().map(|a| a.as_str()),
                            Some("cdn.example.com")
                        );
                        assert!(
                            !req.headers().contains_key(http::header::HOST),
                            "outbound h2c request must not carry duplicate Host header"
                        );
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await;
        });

        let mut peers = BTreeMap::new();
        peers.insert("exit-a".to_owned(), format!("h2c://{addr}"));
        let router = MeshRouter::new(MeshConfig {
            enabled: true,
            node_id: "entry-1".to_owned(),
            shared_secret: "h2-norm-secret".to_owned(),
            peers,
            ..MeshConfig::default()
        })
        .unwrap();

        let req = Request::post("https://cdn.example.com/xhttp/packet-up?seq=1")
            .version(Version::HTTP_2)
            .header(http::header::HOST, "cdn.example.com")
            .body(Body::from_bytes(Bytes::from_static(b"pkt")))
            .unwrap();
        let resp = router
            .forward_request(
                "exit-a",
                req,
                "198.51.100.50:12345".parse().unwrap(),
                "203.0.113.10:443".parse().unwrap(),
                current_unix_secs(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"ok"
        );
        drop(router);
        srv.await.unwrap();
    }
}
