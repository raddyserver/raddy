//! High-performance Layer 4 UDP proxy (`udp://`) and QUIC SNI passthrough router (`quic://`)
//! with `IP_PKTINFO` / `IPV6_RECVPKTINFO` multi-homed source-IP preservation, bounded session
//! tables, embryonic session protection, non-blocking cold-DNS resolution, load-balancing policies,
//! passive circuit breaking, and Prometheus/JSON telemetry.

use std::{
    collections::HashMap,
    io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc, watch},
    time::MissedTickBehavior,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{debug, warn};

use crate::{
    config::{
        DEFAULT_UDP_MAX_SESSIONS, MAX_UDP_MAX_SESSIONS, StreamConfig, StreamLbPolicy, StreamMode,
    },
    ip_set::IpSet,
    metrics::{
        self, ActiveGaugeGuard, L4BackendMetricsSnapshot, OwnedStreamRouteConnGuard,
        StreamRouteMetrics,
    },
    quic::{
        MAX_QUIC_CRYPTO_BYTES, MAX_QUIC_INITIAL_PACKETS, QuicCryptoReassembler, QuicInspectResult,
        is_quic_long_header_non_initial, is_quic_zero_rtt_datagram,
    },
    rate_limit::{PerIpGuard, PerIpLimit},
    runtime::{Admission, ConnectionLimit},
    stream::{DnsCache, UpstreamState, UpstreamTarget, hash_ip, sni_matches},
};

const MAX_UDP_DATAGRAM_BYTES: usize = 65_536;
const MAX_RETURN_BATCH_PACKETS: usize = 16;
const UDP_DNS_LOOKUP_BUDGET: Duration = Duration::from_secs(3);
const MAX_CONCURRENT_UDP_DNS_LOOKUPS: usize = 32;
const DNS_READY_QUEUE_CAP: usize = 256;
const MAX_PENDING_ZERO_RTT_PACKETS: usize = 4;
const MAX_PENDING_DNS_PACKETS: usize = 16;
const PENDING_DNS_TTL_MS: u64 = 4_000;

/// Process-wide cap on concurrent per-session connected upstream UDP sockets across all listeners
/// and port ranges, preventing Linux `ip_local_port_range` (~28k ports) and `RLIMIT_NOFILE`
/// exhaustion from starving HTTPS/TCP listeners.
pub const GLOBAL_MAX_UDP_SESSIONS: usize = 32_768;

/// Maximum TTL in milliseconds for an unreplied ("embryonic") UDP session before a backend sends
/// at least one return packet, preventing spoofed-source floods from holding slots for 60s+.
const EMBRYONIC_UDP_TIMEOUT_MS: u64 = 10_000;
/// Minimum age in milliseconds before an unreplied session is eligible for eviction under load.
const EMBRYONIC_EVICT_MIN_AGE_MS: u64 = 500;

static GLOBAL_ACTIVE_UDP_SESSIONS: AtomicUsize = AtomicUsize::new(0);

struct GlobalUdpSessionGuard;

impl GlobalUdpSessionGuard {
    fn try_acquire() -> Option<Self> {
        let mut cur = GLOBAL_ACTIVE_UDP_SESSIONS.load(Ordering::Relaxed);
        loop {
            if cur >= GLOBAL_MAX_UDP_SESSIONS {
                return None;
            }
            match GLOBAL_ACTIVE_UDP_SESSIONS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for GlobalUdpSessionGuard {
    fn drop(&mut self) {
        GLOBAL_ACTIVE_UDP_SESSIONS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn udp_monotonic_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Maximum concurrent clients tracked in the pending multi-packet QUIC Initial reassembly table.
pub const MAX_PENDING_QUIC_CLIENTS: usize = 512;
/// Maximum raw datagram bytes buffered per pending multi-packet QUIC Initial client.
pub const MAX_PENDING_QUIC_BUFFERED_BYTES: usize = MAX_QUIC_CRYPTO_BYTES;
/// Time-to-live in milliseconds for incomplete multi-packet QUIC Initial handshakes.
pub const PENDING_QUIC_TTL_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug)]
enum UdpPktOrigin {
    #[cfg(target_os = "linux")]
    V4 { addr: libc::in_addr },
    #[cfg(target_os = "linux")]
    V6 {
        addr: libc::in6_addr,
        ifindex: libc::c_uint,
    },
    #[cfg(not(target_os = "linux"))]
    _Unused,
}

impl UdpPktOrigin {
    #[inline]
    fn canonical_local_ip(self) -> Option<IpAddr> {
        match self {
            #[cfg(target_os = "linux")]
            Self::V4 { addr } => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.s_addr)))),
            #[cfg(target_os = "linux")]
            Self::V6 { addr, .. } => Some(IpAddr::V6(Ipv6Addr::from(addr.s6_addr)).to_canonical()),
            #[cfg(not(target_os = "linux"))]
            Self::_Unused => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SessionKey {
    client_addr: SocketAddr,
    local_ip: Option<IpAddr>,
}

impl SessionKey {
    #[inline]
    fn new(client_addr: SocketAddr, origin: Option<UdpPktOrigin>) -> Self {
        Self {
            client_addr,
            local_ip: origin.and_then(UdpPktOrigin::canonical_local_ip),
        }
    }
}

/// Binds a non-blocking UDP listener socket with `SO_REUSEADDR`, explicit dual-stack `IPV6_V6ONLY`
/// on `[::]`, Linux `IP_PKTINFO` / `IPV6_RECVPKTINFO` on wildcard binds, optional Linux
/// `IP_FREEBIND` / `IPV6_FREEBIND`, and best-effort 4 MiB kernel receive/send buffers.
pub async fn bind_udp_socket_with_freebind(
    address: SocketAddr,
    freebind: bool,
) -> Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if address.is_ipv6() && address.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true)?;

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let enable: libc::c_int = 1;
        if address.ip().is_unspecified() {
            // Enable IP_PKTINFO on wildcard IPv4 and dual-stack IPv6 sockets so replies always
            // originate from the exact local IP address the client targeted.
            let _ = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    (&raw const enable).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if address.is_ipv6() {
                let _ = unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IPV6,
                        libc::IPV6_RECVPKTINFO,
                        (&raw const enable).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
            }
        }
        if freebind {
            let (level, optname) = if address.is_ipv6() {
                (libc::IPPROTO_IPV6, libc::IPV6_FREEBIND)
            } else {
                (libc::IPPROTO_IP, libc::IP_FREEBIND)
            };
            // SAFETY: valid open socket FD and stack `c_int` passed to `setsockopt`.
            let rc = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    optname,
                    (&raw const enable).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("failed to enable freebind socket option for UDP listener {address}")
                });
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = freebind;

    best_effort_tune_udp_buffers(&socket);
    socket.set_nonblocking(true)?;
    socket
        .bind(&socket2::SockAddr::from(address))
        .with_context(|| format!("could not bind UDP listener on {address}"))?;
    UdpSocket::from_std(socket.into()).map_err(Into::into)
}

fn best_effort_tune_udp_buffers(socket: &socket2::Socket) {
    for size in [4 * 1024 * 1024, 1024 * 1024, 256 * 1024] {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [4 * 1024 * 1024, 1024 * 1024, 256 * 1024] {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Binds a non-blocking connected ephemeral upstream UDP socket using default kernel socket buffers
/// (avoiding `4 MiB * N_sessions` kernel `udp_mem` reservation across thousands of sessions).
fn bind_connected_upstream_udp(target_addr: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(target_addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::from(bind_addr))?;
    socket.connect(&socket2::SockAddr::from(target_addr))?;
    UdpSocket::from_std(socket.into())
}

fn is_local_udp_resource_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(
            libc::EMFILE
                | libc::ENFILE
                | libc::EADDRINUSE
                | libc::EADDRNOTAVAIL
                | libc::ENOBUFS
                | libc::ENOMEM
        )
    ) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable | io::ErrorKind::OutOfMemory
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn recvmsg_with_pktinfo(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<UdpPktOrigin>)> {
    use std::net::{SocketAddrV4, SocketAddrV6};

    let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_space = [0u64; 16];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut addr_storage).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_space.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&cmsg_space) as _;

    let rc = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = rc as usize;

    let peer = match libc::c_int::from(addr_storage.ss_family) {
        libc::AF_INET => {
            let sin: &libc::sockaddr_in =
                unsafe { &*(&raw const addr_storage).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sin.sin_port)))
        }
        libc::AF_INET6 => {
            let sin6: &libc::sockaddr_in6 =
                unsafe { &*(&raw const addr_storage).cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            ))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported peer address family on UDP socket",
            ));
        }
    };

    let mut origin = None;
    if (msg.msg_flags & libc::MSG_CTRUNC) == 0 && (msg.msg_controllen as usize) > 0 {
        let mut cmsg_ptr = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !cmsg_ptr.is_null() {
            let cmsg = unsafe { &*cmsg_ptr };
            let cmsg_len = cmsg.cmsg_len as usize;
            if cmsg.cmsg_level == libc::IPPROTO_IP && cmsg.cmsg_type == libc::IP_PKTINFO {
                let min_len =
                    unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as _) }
                        as usize;
                if cmsg_len >= min_len {
                    let info: libc::in_pktinfo = unsafe {
                        std::ptr::read_unaligned(
                            libc::CMSG_DATA(cmsg_ptr).cast::<libc::in_pktinfo>(),
                        )
                    };
                    let chosen = if info.ipi_addr.s_addr != 0 {
                        info.ipi_addr
                    } else {
                        info.ipi_spec_dst
                    };
                    if chosen.s_addr != 0 {
                        origin = Some(UdpPktOrigin::V4 { addr: chosen });
                        break;
                    }
                }
            } else if cmsg.cmsg_level == libc::IPPROTO_IPV6 && cmsg.cmsg_type == libc::IPV6_PKTINFO
            {
                let min_len =
                    unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as _) }
                        as usize;
                if cmsg_len >= min_len {
                    let info: libc::in6_pktinfo = unsafe {
                        std::ptr::read_unaligned(
                            libc::CMSG_DATA(cmsg_ptr).cast::<libc::in6_pktinfo>(),
                        )
                    };
                    if info.ipi6_addr.s6_addr != [0u8; 16] {
                        origin = Some(UdpPktOrigin::V6 {
                            addr: info.ipi6_addr,
                            ifindex: info.ipi6_ifindex,
                        });
                        break;
                    }
                }
            }
            cmsg_ptr = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg_ptr) };
        }
    }

    Ok((n, peer, origin))
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn sendmsg_with_pktinfo(
    fd: std::os::unix::io::RawFd,
    listener_is_ipv6: bool,
    pkt: &[u8],
    peer: SocketAddr,
    origin: UdpPktOrigin,
) -> io::Result<usize> {
    use std::net::SocketAddrV6;

    let effective_peer = match (listener_is_ipv6, peer) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => peer,
    };
    let sock_addr = socket2::SockAddr::from(effective_peer);
    let mut iov = libc::iovec {
        iov_base: pkt.as_ptr().cast_mut().cast(),
        iov_len: pkt.len(),
    };
    let mut cmsg_space = [0u64; 16];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = sock_addr.as_ptr().cast_mut().cast();
    msg.msg_namelen = sock_addr.len();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_space.as_mut_ptr().cast();

    match origin {
        UdpPktOrigin::V4 { addr } => {
            let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as _) };
            msg.msg_controllen = space as _;
            let cmsg_ptr = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            if !cmsg_ptr.is_null() {
                unsafe {
                    (*cmsg_ptr).cmsg_level = libc::IPPROTO_IP;
                    (*cmsg_ptr).cmsg_type = libc::IP_PKTINFO;
                    (*cmsg_ptr).cmsg_len =
                        libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as _) as _;
                    let info = libc::in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: addr,
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    std::ptr::write_unaligned(
                        libc::CMSG_DATA(cmsg_ptr).cast::<libc::in_pktinfo>(),
                        info,
                    );
                }
            }
        }
        UdpPktOrigin::V6 { addr, ifindex } => {
            let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as _) };
            msg.msg_controllen = space as _;
            let cmsg_ptr = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            if !cmsg_ptr.is_null() {
                let v6 = Ipv6Addr::from(addr.s6_addr);
                let out_ifindex = if v6.is_unicast_link_local() {
                    ifindex
                } else {
                    0
                };
                unsafe {
                    (*cmsg_ptr).cmsg_level = libc::IPPROTO_IPV6;
                    (*cmsg_ptr).cmsg_type = libc::IPV6_PKTINFO;
                    (*cmsg_ptr).cmsg_len =
                        libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as _) as _;
                    let info = libc::in6_pktinfo {
                        ipi6_addr: addr,
                        ipi6_ifindex: out_ifindex,
                    };
                    std::ptr::write_unaligned(
                        libc::CMSG_DATA(cmsg_ptr).cast::<libc::in6_pktinfo>(),
                        info,
                    );
                }
            }
        }
    }

    let rc = unsafe { libc::sendmsg(fd, &raw const msg, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as usize)
}

async fn recv_udp_datagram(
    sock: &UdpSocket,
    use_pktinfo: bool,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<UdpPktOrigin>)> {
    #[cfg(target_os = "linux")]
    if use_pktinfo {
        use std::os::unix::io::AsRawFd;
        loop {
            sock.readable().await?;
            match sock.try_io(tokio::io::Interest::READABLE, || {
                recvmsg_with_pktinfo(sock.as_raw_fd(), buf)
            }) {
                Ok(res) => return Ok(res),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = use_pktinfo;
    let (n, peer) = sock.recv_from(buf).await?;
    Ok((n, peer, None))
}

fn try_send_connected_udp(sock: &UdpSocket, pkt: &[u8]) -> io::Result<usize> {
    socket2::SockRef::from(sock).send(pkt)
}

fn try_send_udp_datagram(
    sock: &UdpSocket,
    listener_is_ipv6: bool,
    pkt: &[u8],
    peer: SocketAddr,
    origin: Option<UdpPktOrigin>,
) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    if let Some(orig) = origin {
        use std::os::unix::io::AsRawFd;
        return sendmsg_with_pktinfo(sock.as_raw_fd(), listener_is_ipv6, pkt, peer, orig);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = origin;
    let is_ipv6_sock = listener_is_ipv6 || sock.local_addr().is_ok_and(|a| a.is_ipv6());
    let target = match (is_ipv6_sock, peer) {
        (true, SocketAddr::V4(v4)) => SocketAddr::V6(std::net::SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        )),
        _ => peer,
    };
    socket2::SockRef::from(sock).send_to(pkt, &socket2::SockAddr::from(target))
}

async fn send_udp_datagram(
    sock: &UdpSocket,
    listener_is_ipv6: bool,
    pkt: &[u8],
    peer: SocketAddr,
    origin: Option<UdpPktOrigin>,
) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    if let Some(orig) = origin {
        use std::os::unix::io::AsRawFd;
        loop {
            sock.writable().await?;
            match sock.try_io(tokio::io::Interest::WRITABLE, || {
                sendmsg_with_pktinfo(sock.as_raw_fd(), listener_is_ipv6, pkt, peer, orig)
            }) {
                Ok(sent) => return Ok(sent),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = origin;
    let is_ipv6_sock = listener_is_ipv6 || sock.local_addr().is_ok_and(|a| a.is_ipv6());
    let target = match (is_ipv6_sock, peer) {
        (true, SocketAddr::V4(v4)) => SocketAddr::V6(std::net::SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        )),
        _ => peer,
    };
    sock.send_to(pkt, target).await
}

pub struct UdpRoute {
    pub(crate) sni: Option<String>,
    pub(crate) remote_ip: Option<IpSet>,
    pub(crate) upstreams: Vec<Arc<UpstreamState>>,
    pub(crate) next_upstream: AtomicUsize,
    pub(crate) lb_policy: StreamLbPolicy,
    pub(crate) fail_duration: Option<Duration>,
    pub(crate) max_fails: u32,
    pub(crate) metrics: Arc<StreamRouteMetrics>,
}

/// Compiled routing table for either a `StreamMode::Udp` or `StreamMode::QuicPassthrough` stream.
pub struct UdpRouteTable {
    listen: SocketAddr,
    mode: StreamMode,
    idle_timeout: Duration,
    max_sessions: usize,
    routes: Vec<Arc<UdpRoute>>,
}

impl UdpRouteTable {
    pub fn try_new(config: StreamConfig) -> Result<Self> {
        let mode_label = match config.mode {
            StreamMode::Udp => "udp",
            StreamMode::QuicPassthrough => "quic_passthrough",
            _ => bail!("UdpRouteTable requires StreamMode::Udp or StreamMode::QuicPassthrough"),
        };
        if config.idle_timeout_secs == 0 {
            bail!("UDP and QUIC streams require a positive idle_timeout_secs");
        }
        let listener_label = config.listen.to_string();
        let mut seen_route_metrics: Vec<Arc<StreamRouteMetrics>> = Vec::new();
        let mut routes = Vec::with_capacity(config.routes.len());
        for route in &config.routes {
            let remote_ip = route.compile_remote_ip()?;
            let sni = route
                .sni
                .as_deref()
                .map(|name| name.trim_end_matches('.').to_ascii_lowercase());
            let sni_label = sni
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("*")
                .to_owned();
            let route_metrics = if let Some(existing) = seen_route_metrics.iter().find(|m| {
                m.listener == listener_label && m.sni == sni_label && m.mode == mode_label
            }) {
                Arc::clone(existing)
            } else {
                let created = metrics::global().adopt_or_create_stream_route_metrics(
                    listener_label.clone(),
                    sni_label,
                    mode_label.to_owned(),
                );
                seen_route_metrics.push(Arc::clone(&created));
                created
            };
            let upstreams = route
                .upstreams
                .iter()
                .map(|raw| Arc::new(UpstreamState::new(UpstreamTarget::parse(raw))))
                .collect();
            routes.push(Arc::new(UdpRoute {
                sni,
                remote_ip,
                upstreams,
                next_upstream: AtomicUsize::new(0),
                lb_policy: route.lb_policy,
                fail_duration: route.effective_fail_duration(),
                max_fails: route.max_fails.max(1),
                metrics: route_metrics,
            }));
        }
        Ok(Self {
            listen: config.listen,
            mode: config.mode,
            idle_timeout: Duration::from_secs(config.idle_timeout_secs),
            max_sessions: config.max_sessions.clamp(1, MAX_UDP_MAX_SESSIONS),
            routes,
        })
    }

    #[inline]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    #[inline]
    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    pub fn may_match_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.routes
            .iter()
            .any(|route| route.remote_ip.as_ref().is_none_or(|set| set.contains(ip)))
    }

    fn find_route<F>(&self, client_ip: IpAddr, pred: F) -> Option<&Arc<UdpRoute>>
    where
        F: Fn(&UdpRoute) -> bool,
    {
        if let Some(matched) = self.routes.iter().find(|route| {
            pred(route)
                && route
                    .remote_ip
                    .as_ref()
                    .is_some_and(|set| set.contains(client_ip))
        }) {
            return Some(matched);
        }
        self.routes
            .iter()
            .find(|route| pred(route) && route.remote_ip.is_none())
    }

    pub fn match_route(&self, sni: Option<&str>, client_ip: IpAddr) -> Option<&Arc<UdpRoute>> {
        let client_ip = client_ip.to_canonical();
        match self.mode {
            StreamMode::Udp => self.find_route(client_ip, |_| true),
            StreamMode::QuicPassthrough => {
                let fallback = || {
                    self.find_route(client_ip, |route| {
                        matches!(route.sni.as_deref(), None | Some("*"))
                    })
                };
                let Some(sni) = sni.map(|s| s.trim_end_matches('.').to_ascii_lowercase()) else {
                    return fallback();
                };
                self.find_route(client_ip, |route| {
                    route.sni.as_deref() == Some(sni.as_str())
                })
                .or_else(|| {
                    self.find_route(client_ip, |route| {
                        route
                            .sni
                            .as_deref()
                            .is_some_and(|pat| pat != "*" && sni_matches(pat, &sni))
                    })
                })
                .or_else(fallback)
            }
            _ => None,
        }
    }

    pub fn stream_route_metrics(&self) -> Vec<Arc<StreamRouteMetrics>> {
        self.routes.iter().map(|r| Arc::clone(&r.metrics)).collect()
    }

    pub fn metrics_snapshots(&self) -> Vec<L4BackendMetricsSnapshot> {
        let now_ms = udp_monotonic_ms();
        let listener = self.listen.to_string();
        let mut out = Vec::new();
        for route in &self.routes {
            for u in &route.upstreams {
                out.push(L4BackendMetricsSnapshot {
                    listener: listener.clone(),
                    upstream: u.target.to_string(),
                    healthy: u.is_healthy(now_ms),
                    active_conns: u.active_conns.load(Ordering::Relaxed),
                    total_conns: u.total_conns.load(Ordering::Relaxed),
                    dial_errors: u.dial_errors.load(Ordering::Relaxed),
                    latency_ms: u.ewma_latency_us.load(Ordering::Relaxed) as f64 / 1000.0,
                });
            }
        }
        out
    }
}

/// Combined per-UDP-port endpoint supporting simultaneous `quic://` SNI routing and `udp://`
/// non-QUIC / unmatched fallback on a single shared UDP socket.
#[derive(Default)]
pub struct UdpPortEndpoint {
    pub quic: Option<Arc<UdpRouteTable>>,
    pub udp: Option<Arc<UdpRouteTable>>,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
}

impl UdpPortEndpoint {
    pub fn max_sessions(&self) -> usize {
        match (&self.quic, &self.udp) {
            (Some(q), Some(u)) => {
                let qm = q.max_sessions();
                let um = u.max_sessions();
                // Prefer an explicitly customized `max_sessions` over an untouched default (`4096`).
                if qm != DEFAULT_UDP_MAX_SESSIONS && um == DEFAULT_UDP_MAX_SESSIONS {
                    qm
                } else if um != DEFAULT_UDP_MAX_SESSIONS && qm == DEFAULT_UDP_MAX_SESSIONS {
                    um
                } else {
                    qm.max(um)
                }
            }
            (Some(q), None) => q.max_sessions(),
            (None, Some(u)) => u.max_sessions(),
            (None, None) => DEFAULT_UDP_MAX_SESSIONS,
        }
    }

    pub fn min_idle_timeout(&self) -> Duration {
        match (&self.quic, &self.udp) {
            (Some(q), Some(u)) => q.idle_timeout().min(u.idle_timeout()),
            (Some(q), None) => q.idle_timeout(),
            (None, Some(u)) => u.idle_timeout(),
            (None, None) => Duration::from_secs(60),
        }
    }

    pub fn stream_route_metrics(&self) -> Vec<Arc<StreamRouteMetrics>> {
        let mut out = Vec::new();
        if let Some(q) = &self.quic {
            out.extend(q.stream_route_metrics());
        }
        if let Some(u) = &self.udp {
            out.extend(u.stream_route_metrics());
        }
        out
    }

    pub fn metrics_snapshots(&self) -> Vec<L4BackendMetricsSnapshot> {
        let mut out = Vec::new();
        if let Some(q) = &self.quic {
            out.extend(q.metrics_snapshots());
        }
        if let Some(u) = &self.udp {
            out.extend(u.metrics_snapshots());
        }
        out
    }
}

struct OwnedUpstreamConnGuard(Arc<UpstreamState>);

impl OwnedUpstreamConnGuard {
    #[inline]
    fn acquire(state: Arc<UpstreamState>) -> Self {
        state.active_conns.fetch_add(1, Ordering::Relaxed);
        state.total_conns.fetch_add(1, Ordering::Relaxed);
        Self(state)
    }

    #[inline]
    fn rebind(state: Arc<UpstreamState>) -> Self {
        state.active_conns.fetch_add(1, Ordering::Relaxed);
        Self(state)
    }
}

impl Drop for OwnedUpstreamConnGuard {
    #[inline]
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

struct SharedSessionHandles {
    upstream_state: Arc<UpstreamState>,
    route_metrics: Arc<StreamRouteMetrics>,
    max_fails: u32,
    fail_duration: Option<Duration>,
    multi_upstreams: bool,
}

struct UdpSession {
    upstream_sock: Arc<UdpSocket>,
    upstream_target_str: String,
    was_quic: bool,
    matched_sni: Option<String>,
    route_metrics: Arc<StreamRouteMetrics>,
    shared: Arc<RwLock<SharedSessionHandles>>,
    created_ms: u64,
    last_seen_ms: Arc<AtomicU64>,
    idle_timeout_ms: u64,
    replied: Arc<AtomicBool>,
    dead: Arc<AtomicBool>,
    stop: CancellationToken,
    _global_udp: GlobalUdpSessionGuard,
    _admission: Option<Admission>,
    _per_ip: Option<PerIpGuard>,
    _global_active: ActiveGaugeGuard,
    _route_active: OwnedStreamRouteConnGuard,
    _backend_active: OwnedUpstreamConnGuard,
}

impl UdpSession {
    #[inline]
    fn is_expired(&self, now_ms: u64) -> bool {
        let last = self.last_seen_ms.load(Ordering::Relaxed);
        let effective_idle = if self.replied.load(Ordering::Relaxed) {
            self.idle_timeout_ms
        } else {
            self.idle_timeout_ms.min(EMBRYONIC_UDP_TIMEOUT_MS)
        };
        now_ms.saturating_sub(last) >= effective_idle
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct PendingQuic {
    reassembler: QuicCryptoReassembler,
    packets: Vec<Vec<u8>>,
    zero_rtt_count: usize,
    total_buffered_bytes: usize,
    created_ms: u64,
}

struct PendingDns {
    packets: Vec<Vec<u8>>,
    total_buffered_bytes: usize,
    created_ms: u64,
}

struct DeferredDnsOpen {
    key: SessionKey,
    origin: Option<UdpPktOrigin>,
    was_quic: bool,
    matched_sni: Option<String>,
    datagrams: Vec<Vec<u8>>,
    resolved: bool,
}

enum ReturnBatchOutcome {
    Drained,
    PendingSend(Vec<u8>),
    ConnectionRefused,
    FatalError,
}

/// Drains up to `MAX_RETURN_BATCH_PACKETS` datagrams from `upstream_sock` and forwards them back
/// to `client_addr` via `listener_sock` using a stack-only uninitialized 64 KiB buffer so the
/// surrounding per-session async task retains a tiny (< 256-byte) `Future` state machine.
#[allow(clippy::too_many_arguments)]
fn drain_upstream_return_batch(
    upstream_sock: &UdpSocket,
    listener_sock: &UdpSocket,
    listener_is_ipv6: bool,
    ready: tokio::io::Ready,
    client_addr: SocketAddr,
    origin: Option<UdpPktOrigin>,
    started_at: Instant,
    now_ms: u64,
    replied: &AtomicBool,
    last_seen_ms: &AtomicU64,
    upstream_state: &UpstreamState,
    route_metrics: &StreamRouteMetrics,
) -> ReturnBatchOutcome {
    let mut uninit_buf = [MaybeUninit::<u8>::uninit(); MAX_UDP_DATAGRAM_BYTES];
    // Note: Tokio's `UdpSocket::try_io` requires a single-flag `Interest` (`Interest::ERROR` or
    // `Interest::READABLE`), because `Interest::mask()` returns `Ready::EMPTY` for combined flags.
    if ready.is_error() {
        match upstream_sock.try_io(tokio::io::Interest::ERROR, || {
            let sock = socket2::SockRef::from(upstream_sock);
            sock.recv(&mut uninit_buf)
        }) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                return ReturnBatchOutcome::ConnectionRefused;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return ReturnBatchOutcome::FatalError,
            Ok(n) => {
                // SAFETY: `socket2::SockRef::recv` initialized the first `n` bytes of `uninit_buf`.
                let pkt =
                    unsafe { std::slice::from_raw_parts(uninit_buf.as_ptr().cast::<u8>(), n) };
                if !replied.swap(true, Ordering::Relaxed) {
                    upstream_state.record_latency(started_at.elapsed());
                }
                upstream_state.record_success(false);
                last_seen_ms.store(now_ms, Ordering::Relaxed);
                match try_send_udp_datagram(
                    listener_sock,
                    listener_is_ipv6,
                    pkt,
                    client_addr,
                    origin,
                ) {
                    Ok(sent) => {
                        let bytes = sent as u64;
                        route_metrics.bytes_out.fetch_add(bytes, Ordering::Relaxed);
                        metrics::global()
                            .total_stream_bytes_out
                            .fetch_add(bytes, Ordering::Relaxed);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        return ReturnBatchOutcome::PendingSend(pkt.to_vec());
                    }
                    Err(_) => {}
                }
            }
        }
    }
    if !ready.is_readable() {
        return ReturnBatchOutcome::Drained;
    }
    for _ in 0..MAX_RETURN_BATCH_PACKETS {
        let recv_res = upstream_sock.try_io(tokio::io::Interest::READABLE, || {
            let sock = socket2::SockRef::from(upstream_sock);
            sock.recv(&mut uninit_buf)
        });
        let n = match recv_res {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                return ReturnBatchOutcome::Drained;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                return ReturnBatchOutcome::ConnectionRefused;
            }
            Err(_) => return ReturnBatchOutcome::FatalError,
        };
        // SAFETY: `socket2::SockRef::recv` initialized the first `n` bytes of `uninit_buf`.
        let pkt = unsafe { std::slice::from_raw_parts(uninit_buf.as_ptr().cast::<u8>(), n) };

        if !replied.swap(true, Ordering::Relaxed) {
            upstream_state.record_latency(started_at.elapsed());
        }
        upstream_state.record_success(false);
        last_seen_ms.store(now_ms, Ordering::Relaxed);

        match try_send_udp_datagram(listener_sock, listener_is_ipv6, pkt, client_addr, origin) {
            Ok(sent) => {
                let bytes = sent as u64;
                route_metrics.bytes_out.fetch_add(bytes, Ordering::Relaxed);
                metrics::global()
                    .total_stream_bytes_out
                    .fetch_add(bytes, Ordering::Relaxed);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                return ReturnBatchOutcome::PendingSend(pkt.to_vec());
            }
            Err(_) => {
                // Client unreachable or transient local send error; continue reading upstream socket.
            }
        }
    }
    ReturnBatchOutcome::Drained
}

fn compute_reap_interval(endpoint: &UdpPortEndpoint) -> Duration {
    let half = endpoint.min_idle_timeout() / 2;
    let clamped = half.clamp(Duration::from_millis(200), Duration::from_secs(5));
    if endpoint.quic.is_some() {
        clamped.min(Duration::from_secs(1))
    } else {
        clamped
    }
}

fn insert_pending_quic_lru(
    pending_quic: &mut HashMap<SessionKey, PendingQuic>,
    key: SessionKey,
    entry: PendingQuic,
    now_ms: u64,
) {
    if pending_quic.len() >= MAX_PENDING_QUIC_CLIENTS {
        pending_quic.retain(|_, p| now_ms.saturating_sub(p.created_ms) < PENDING_QUIC_TTL_MS);
        if pending_quic.len() >= MAX_PENDING_QUIC_CLIENTS
            && let Some(oldest_key) = pending_quic
                .iter()
                .min_by_key(|(_, p)| p.created_ms)
                .map(|(&k, _)| k)
        {
            pending_quic.remove(&oldest_key);
        }
    }
    pending_quic.insert(key, entry);
}

fn insert_pending_dns_lru(
    pending_dns: &mut HashMap<SessionKey, PendingDns>,
    key: SessionKey,
    entry: PendingDns,
    now_ms: u64,
) {
    if pending_dns.len() >= MAX_PENDING_QUIC_CLIENTS {
        pending_dns.retain(|_, p| now_ms.saturating_sub(p.created_ms) < PENDING_DNS_TTL_MS);
        if pending_dns.len() >= MAX_PENDING_QUIC_CLIENTS
            && let Some(oldest_key) = pending_dns
                .iter()
                .min_by_key(|(_, p)| p.created_ms)
                .map(|(&k, _)| k)
        {
            pending_dns.remove(&oldest_key);
        }
    }
    pending_dns.insert(key, entry);
}

/// Runs the main shared-port UDP / QUIC SNI passthrough event loop until `stop` is cancelled.
pub async fn serve_udp_listener(
    address: SocketAddr,
    listener_sock: Arc<UdpSocket>,
    endpoint_rx: watch::Receiver<Arc<UdpPortEndpoint>>,
    stop: CancellationToken,
) -> Result<()> {
    serve_udp_listener_with_runtime(
        address,
        listener_sock,
        endpoint_rx,
        Arc::default(),
        Arc::default(),
        Arc::new(PerIpLimit::new()),
        stop,
    )
    .await
}

/// Runs the main shared-port UDP / QUIC SNI passthrough event loop sharing `Runtime`'s global
/// `DnsCache`, `ConnectionLimit`, and `PerIpLimit`.
pub(crate) async fn serve_udp_listener_with_runtime(
    address: SocketAddr,
    listener_sock: Arc<UdpSocket>,
    mut endpoint_rx: watch::Receiver<Arc<UdpPortEndpoint>>,
    dns_cache: Arc<DnsCache>,
    conn_limit: Arc<ConnectionLimit>,
    per_ip_limit: Arc<PerIpLimit>,
    stop: CancellationToken,
) -> Result<()> {
    let mut endpoint = endpoint_rx.borrow_and_update().clone();
    let use_pktinfo = address.ip().is_unspecified();
    let listener_is_ipv6 = address.is_ipv6();
    let mut sessions: HashMap<SessionKey, UdpSession> = HashMap::new();
    let mut pending_quic: HashMap<SessionKey, PendingQuic> = HashMap::new();
    let mut pending_dns: HashMap<SessionKey, PendingDns> = HashMap::new();
    let return_tracker = TaskTracker::new();
    let dns_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_DNS_LOOKUPS));
    let (dns_tx, mut dns_rx) = mpsc::channel::<DeferredDnsOpen>(DNS_READY_QUEUE_CAP);
    let mut recv_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut last_drop_warn: Option<Instant> = None;

    let mut reap_ticker = tokio::time::interval(compute_reap_interval(&endpoint));
    reap_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            changed = endpoint_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                endpoint = endpoint_rx.borrow_and_update().clone();
                reap_ticker = tokio::time::interval(compute_reap_interval(&endpoint));
                reap_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
                if endpoint.quic.is_none() {
                    pending_quic.clear();
                }
                // Reconcile existing sessions against the reloaded routes: keep uninterrupted any
                // session whose route & selected upstream still exist, re-binding active gauges and
                // route metrics cleanly across generations.
                let now_ms = udp_monotonic_ms();
                sessions.retain(|key, session| {
                    if session.is_expired(now_ms) || session.dead.load(Ordering::Relaxed) {
                        return false;
                    }
                    let client_ip = key.client_addr.ip().to_canonical();
                    let matched = if session.was_quic {
                        endpoint
                            .quic
                            .as_ref()
                            .and_then(|q| {
                                q.match_route(session.matched_sni.as_deref(), client_ip)
                                    .map(|r| (r, q.idle_timeout()))
                            })
                    } else {
                        endpoint
                            .udp
                            .as_ref()
                            .and_then(|u| u.match_route(None, client_ip).map(|r| (r, u.idle_timeout())))
                    };
                    let Some((new_route, new_idle)) = matched else {
                        return false;
                    };
                    let Some(new_upstream) = new_route
                        .upstreams
                        .iter()
                        .find(|u| u.target.to_string() == session.upstream_target_str)
                    else {
                        return false;
                    };
                    session.idle_timeout_ms =
                        (new_idle.as_millis().min(u64::MAX as u128) as u64).max(1);
                    if !Arc::ptr_eq(&session.route_metrics, &new_route.metrics) {
                        session._route_active = new_route.metrics.track_active_conn_owned();
                        session.route_metrics = Arc::clone(&new_route.metrics);
                    }
                    session._backend_active =
                        OwnedUpstreamConnGuard::rebind(Arc::clone(new_upstream));
                    if let Ok(mut shared) = session.shared.write() {
                        shared.upstream_state = Arc::clone(new_upstream);
                        shared.route_metrics = Arc::clone(&new_route.metrics);
                        shared.max_fails = new_route.max_fails;
                        shared.fail_duration = new_route.fail_duration;
                        shared.multi_upstreams = new_route.upstreams.len() > 1;
                    }
                    true
                });
            }
            _ = reap_ticker.tick() => {
                let now_ms = udp_monotonic_ms();
                sessions.retain(|_, s| !s.is_expired(now_ms) && !s.dead.load(Ordering::Relaxed));
                if !pending_quic.is_empty() {
                    pending_quic.retain(|_, p| now_ms.saturating_sub(p.created_ms) < PENDING_QUIC_TTL_MS);
                }
                if !pending_dns.is_empty() {
                    pending_dns.retain(|_, p| now_ms.saturating_sub(p.created_ms) < PENDING_DNS_TTL_MS);
                }
            }
            Some(deferred) = dns_rx.recv() => {
                let now_ms = udp_monotonic_ms();
                let dns_extra = pending_dns
                    .remove(&deferred.key)
                    .filter(|p| now_ms.saturating_sub(p.created_ms) < PENDING_DNS_TTL_MS)
                    .map(|p| p.packets)
                    .unwrap_or_default();
                let quic_extra = pending_quic
                    .remove(&deferred.key)
                    .filter(|p| now_ms.saturating_sub(p.created_ms) < PENDING_QUIC_TTL_MS)
                    .map(|p| p.packets)
                    .unwrap_or_default();
                if !deferred.resolved {
                    continue;
                }
                let mut all_datagrams = deferred.datagrams;
                all_datagrams.extend(dns_extra);
                all_datagrams.extend(quic_extra);

                let client_ip = deferred.key.client_addr.ip().to_canonical();
                // If another packet already opened the session while DNS resolved, forward onto it.
                if let Some(session) = sessions.get(&deferred.key)
                    && !session.is_expired(now_ms)
                    && !session.dead.load(Ordering::Relaxed)
                {
                    session.last_seen_ms.store(now_ms, Ordering::Relaxed);
                    for dgram in &all_datagrams {
                        if let Ok(sent) = try_send_connected_udp(&session.upstream_sock, dgram) {
                            let bytes = sent as u64;
                            session.route_metrics.bytes_in.fetch_add(bytes, Ordering::Relaxed);
                            metrics::global()
                                .total_stream_bytes_in
                                .fetch_add(bytes, Ordering::Relaxed);
                        }
                    }
                    continue;
                }
                let matched = if deferred.was_quic {
                    endpoint.quic.as_ref().and_then(|q| {
                        q.match_route(deferred.matched_sni.as_deref(), client_ip)
                            .map(|r| (r, q.idle_timeout(), true))
                    })
                } else {
                    endpoint
                        .udp
                        .as_ref()
                        .and_then(|u| u.match_route(None, client_ip).map(|r| (r, u.idle_timeout(), false)))
                };
                if let Some((route, idle, was_quic)) = matched {
                    let slices: Vec<&[u8]> =
                        all_datagrams.iter().map(Vec::as_slice).collect();
                    open_session_and_forward(
                        &address,
                        &listener_sock,
                        listener_is_ipv6,
                        &dns_cache,
                        &dns_semaphore,
                        &dns_tx,
                        &conn_limit,
                        &per_ip_limit,
                        &mut sessions,
                        &mut pending_dns,
                        &return_tracker,
                        &endpoint,
                        route,
                        idle,
                        was_quic,
                        deferred.matched_sni,
                        deferred.key,
                        deferred.origin,
                        &slices,
                        now_ms,
                        false,
                        &mut last_drop_warn,
                    );
                }
            }
            recv_res = recv_udp_datagram(&listener_sock, use_pktinfo, &mut recv_buf) => {
                let (len, client_addr, origin) = match recv_res {
                    Ok(triple) => triple,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        // Transient ICMP / EAGAIN errors on UDP recv must never crash the listener.
                        debug!(%address, %err, "transient error on UDP listener recv");
                        continue;
                    }
                };
                let pkt = &recv_buf[..len];
                let now_ms = udp_monotonic_ms();
                let key = SessionKey::new(client_addr, origin);

                // 1. Existing session fast path (strictly non-blocking so a congested client
                //    cannot stall packet reception for other sessions on the shared UDP port).
                let mut reuse_handled = false;
                let mut remove_stale = false;
                if let Some(session) = sessions.get(&key) {
                    if session.is_expired(now_ms) || session.dead.load(Ordering::Relaxed) {
                        remove_stale = true;
                    } else {
                        session.last_seen_ms.store(now_ms, Ordering::Relaxed);
                        match try_send_connected_udp(&session.upstream_sock, pkt) {
                            Ok(sent) => {
                                let bytes = sent as u64;
                                session.route_metrics.bytes_in.fetch_add(bytes, Ordering::Relaxed);
                                metrics::global()
                                    .total_stream_bytes_in
                                    .fetch_add(bytes, Ordering::Relaxed);
                                reuse_handled = true;
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                // Drop excess datagram under kernel send-queue saturation without
                                // blocking the shared listener socket.
                                reuse_handled = true;
                            }
                            Err(err) => {
                                session.route_metrics.dial_errors.fetch_add(1, Ordering::Relaxed);
                                if err.kind() == io::ErrorKind::ConnectionRefused
                                    && let Ok(shared) = session.shared.read()
                                {
                                    shared.upstream_state.target.invalidate_dns(&dns_cache);
                                    if shared.multi_upstreams {
                                        shared.upstream_state.record_failure(
                                            shared.max_fails,
                                            shared.fail_duration,
                                            now_ms,
                                        );
                                    } else {
                                        shared
                                            .upstream_state
                                            .dial_errors
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                remove_stale = true;
                                reuse_handled = true;
                            }
                        }
                    }
                }
                if remove_stale {
                    sessions.remove(&key);
                }
                if reuse_handled {
                    continue;
                }

                // 1b. Buffer early 0-RTT / follow-up datagrams arriving while async cold-DNS
                //     resolution is in flight so they flush in order once DNS completes.
                if let Some(pd) = pending_dns.get_mut(&key) {
                    if now_ms.saturating_sub(pd.created_ms) >= PENDING_DNS_TTL_MS {
                        pending_dns.remove(&key);
                    } else {
                        if pd.packets.len() < MAX_PENDING_DNS_PACKETS
                            && pd.total_buffered_bytes.saturating_add(pkt.len())
                                <= MAX_PENDING_QUIC_BUFFERED_BYTES
                        {
                            pd.total_buffered_bytes += pkt.len();
                            pd.packets.push(pkt.to_vec());
                        }
                        continue;
                    }
                }

                let client_ip = client_addr.ip().to_canonical();

                // 2. Check pending multi-packet QUIC ClientHello reassembly table
                if let Some(quic_table) = &endpoint.quic
                    && pending_quic.contains_key(&key)
                {
                    let expired = pending_quic
                        .get(&key)
                        .is_some_and(|p| now_ms.saturating_sub(p.created_ms) >= PENDING_QUIC_TTL_MS);
                    if expired {
                        pending_quic.remove(&key);
                    } else if let Some(mut entry) = pending_quic.remove(&key) {
                        if is_quic_zero_rtt_datagram(pkt) {
                            // Drop only excess 0-RTT early-data datagrams without aborting the
                            // pending fragmented Initial handshake.
                            if entry.zero_rtt_count < MAX_PENDING_ZERO_RTT_PACKETS
                                && entry.total_buffered_bytes.saturating_add(pkt.len())
                                    <= MAX_PENDING_QUIC_BUFFERED_BYTES
                            {
                                entry.zero_rtt_count += 1;
                                entry.total_buffered_bytes += pkt.len();
                                entry.packets.push(pkt.to_vec());
                            }
                            pending_quic.insert(key, entry);
                            continue;
                        }
                        if entry.reassembler.packets_seen() >= MAX_QUIC_INITIAL_PACKETS
                            || entry.total_buffered_bytes.saturating_add(pkt.len())
                                > MAX_PENDING_QUIC_BUFFERED_BYTES
                        {
                            // Exceeded per-client pending cap without completing ClientHello; drop.
                            continue;
                        }
                        match entry.reassembler.push_datagram(pkt) {
                            QuicInspectResult::Sni(host) => {
                                let target_route = quic_table
                                    .match_route(Some(&host), client_ip)
                                    .map(|r| (r, quic_table.idle_timeout(), true, Some(host)))
                                    .or_else(|| {
                                        endpoint.udp.as_ref().and_then(|u| {
                                            u.match_route(None, client_ip)
                                                .map(|r| (r, u.idle_timeout(), false, None))
                                        })
                                    });
                                if let Some((route, idle, was_quic, matched_sni)) = target_route {
                                    let mut slices: Vec<&[u8]> =
                                        Vec::with_capacity(entry.packets.len() + 1);
                                    for buffered in &entry.packets {
                                        slices.push(buffered.as_slice());
                                    }
                                    slices.push(pkt);
                                    open_session_and_forward(
                                        &address,
                                        &listener_sock,
                                        listener_is_ipv6,
                                        &dns_cache,
                                        &dns_semaphore,
                                        &dns_tx,
                                        &conn_limit,
                                        &per_ip_limit,
                                        &mut sessions,
                                        &mut pending_dns,
                                        &return_tracker,
                                        &endpoint,
                                        route,
                                        idle,
                                        was_quic,
                                        matched_sni,
                                        key,
                                        origin,
                                        &slices,
                                        now_ms,
                                        true,
                                        &mut last_drop_warn,
                                    );
                                }
                            }
                            QuicInspectResult::NoSni => {
                                let target_route = quic_table
                                    .match_route(None, client_ip)
                                    .map(|r| (r, quic_table.idle_timeout(), true, None))
                                    .or_else(|| {
                                        endpoint.udp.as_ref().and_then(|u| {
                                            u.match_route(None, client_ip)
                                                .map(|r| (r, u.idle_timeout(), false, None))
                                        })
                                    });
                                if let Some((route, idle, was_quic, matched_sni)) = target_route {
                                    let mut slices: Vec<&[u8]> =
                                        Vec::with_capacity(entry.packets.len() + 1);
                                    for buffered in &entry.packets {
                                        slices.push(buffered.as_slice());
                                    }
                                    slices.push(pkt);
                                    open_session_and_forward(
                                        &address,
                                        &listener_sock,
                                        listener_is_ipv6,
                                        &dns_cache,
                                        &dns_semaphore,
                                        &dns_tx,
                                        &conn_limit,
                                        &per_ip_limit,
                                        &mut sessions,
                                        &mut pending_dns,
                                        &return_tracker,
                                        &endpoint,
                                        route,
                                        idle,
                                        was_quic,
                                        matched_sni,
                                        key,
                                        origin,
                                        &slices,
                                        now_ms,
                                        true,
                                        &mut last_drop_warn,
                                    );
                                }
                            }
                            QuicInspectResult::Incomplete => {
                                entry.total_buffered_bytes += pkt.len();
                                entry.packets.push(pkt.to_vec());
                                pending_quic.insert(key, entry);
                            }
                            QuicInspectResult::NotQuicInitial => {
                                // Corrupt continuation on a pending QUIC handshake; drop pending state.
                            }
                        }
                        continue;
                    }
                }

                // 3. New client_addr dispatch
                if let Some(quic_table) = &endpoint.quic {
                    // Protect co-located `udp://` fallback from reordered QUIC 0-RTT packets
                    // arriving 1 ms ahead of Initial #1, or stray QUIC Handshake/Retry packets.
                    if is_quic_zero_rtt_datagram(pkt) {
                        let ip_allowed = quic_table.may_match_ip(client_ip)
                            || endpoint
                                .udp
                                .as_ref()
                                .is_some_and(|u| u.may_match_ip(client_ip));
                        if ip_allowed && pkt.len() <= MAX_PENDING_QUIC_BUFFERED_BYTES {
                            insert_pending_quic_lru(
                                &mut pending_quic,
                                key,
                                PendingQuic {
                                    reassembler: QuicCryptoReassembler::new(),
                                    packets: vec![pkt.to_vec()],
                                    zero_rtt_count: 1,
                                    total_buffered_bytes: pkt.len(),
                                    created_ms: now_ms,
                                },
                                now_ms,
                            );
                        }
                        continue;
                    }
                    if is_quic_long_header_non_initial(pkt) {
                        continue;
                    }

                    let mut reassembler = QuicCryptoReassembler::new();
                    match reassembler.push_datagram(pkt) {
                        QuicInspectResult::Sni(host) => {
                            let target_route = quic_table
                                .match_route(Some(&host), client_ip)
                                .map(|r| (r, quic_table.idle_timeout(), true, Some(host)))
                                .or_else(|| {
                                    endpoint.udp.as_ref().and_then(|u| {
                                        u.match_route(None, client_ip)
                                            .map(|r| (r, u.idle_timeout(), false, None))
                                    })
                                });
                            if let Some((route, idle, was_quic, matched_sni)) = target_route {
                                open_session_and_forward(
                                    &address,
                                    &listener_sock,
                                    listener_is_ipv6,
                                    &dns_cache,
                                    &dns_semaphore,
                                    &dns_tx,
                                    &conn_limit,
                                    &per_ip_limit,
                                    &mut sessions,
                                    &mut pending_dns,
                                    &return_tracker,
                                    &endpoint,
                                    route,
                                    idle,
                                    was_quic,
                                    matched_sni,
                                    key,
                                    origin,
                                    &[pkt],
                                    now_ms,
                                    true,
                                    &mut last_drop_warn,
                                );
                            }
                        }
                        QuicInspectResult::NoSni => {
                            let target_route = quic_table
                                .match_route(None, client_ip)
                                .map(|r| (r, quic_table.idle_timeout(), true, None))
                                .or_else(|| {
                                    endpoint.udp.as_ref().and_then(|u| {
                                        u.match_route(None, client_ip)
                                            .map(|r| (r, u.idle_timeout(), false, None))
                                    })
                                });
                            if let Some((route, idle, was_quic, matched_sni)) = target_route {
                                open_session_and_forward(
                                    &address,
                                    &listener_sock,
                                    listener_is_ipv6,
                                    &dns_cache,
                                    &dns_semaphore,
                                    &dns_tx,
                                    &conn_limit,
                                    &per_ip_limit,
                                    &mut sessions,
                                    &mut pending_dns,
                                    &return_tracker,
                                    &endpoint,
                                    route,
                                    idle,
                                    was_quic,
                                    matched_sni,
                                    key,
                                    origin,
                                    &[pkt],
                                    now_ms,
                                    true,
                                    &mut last_drop_warn,
                                );
                            }
                        }
                        QuicInspectResult::Incomplete => {
                            let ip_allowed = quic_table.may_match_ip(client_ip)
                                || endpoint
                                    .udp
                                    .as_ref()
                                    .is_some_and(|u| u.may_match_ip(client_ip));
                            if ip_allowed && pkt.len() <= MAX_PENDING_QUIC_BUFFERED_BYTES {
                                insert_pending_quic_lru(
                                    &mut pending_quic,
                                    key,
                                    PendingQuic {
                                        reassembler,
                                        packets: vec![pkt.to_vec()],
                                        zero_rtt_count: 0,
                                        total_buffered_bytes: pkt.len(),
                                        created_ms: now_ms,
                                    },
                                    now_ms,
                                );
                            }
                        }
                        QuicInspectResult::NotQuicInitial => {
                            if let Some(udp_table) = &endpoint.udp
                                && let Some(route) = udp_table.match_route(None, client_ip)
                            {
                                open_session_and_forward(
                                    &address,
                                    &listener_sock,
                                    listener_is_ipv6,
                                    &dns_cache,
                                    &dns_semaphore,
                                    &dns_tx,
                                    &conn_limit,
                                    &per_ip_limit,
                                    &mut sessions,
                                    &mut pending_dns,
                                    &return_tracker,
                                    &endpoint,
                                    route,
                                    udp_table.idle_timeout(),
                                    false,
                                    None,
                                    key,
                                    origin,
                                    &[pkt],
                                    now_ms,
                                    true,
                                    &mut last_drop_warn,
                                );
                            }
                        }
                    }
                } else if let Some(udp_table) = &endpoint.udp
                    && let Some(route) = udp_table.match_route(None, client_ip)
                {
                    open_session_and_forward(
                        &address,
                        &listener_sock,
                        listener_is_ipv6,
                        &dns_cache,
                        &dns_semaphore,
                        &dns_tx,
                        &conn_limit,
                        &per_ip_limit,
                        &mut sessions,
                        &mut pending_dns,
                        &return_tracker,
                        &endpoint,
                        route,
                        udp_table.idle_timeout(),
                        false,
                        None,
                        key,
                        origin,
                        &[pkt],
                        now_ms,
                        true,
                        &mut last_drop_warn,
                    );
                }
            }
        }
    }

    // Cancel all active session return tasks and await deterministic socket/task teardown.
    sessions.clear();
    pending_quic.clear();
    pending_dns.clear();
    drop(dns_rx);
    return_tracker.close();
    return_tracker.wait().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn open_session_and_forward(
    listener_addr: &SocketAddr,
    listener_sock: &Arc<UdpSocket>,
    listener_is_ipv6: bool,
    dns_cache: &Arc<DnsCache>,
    dns_semaphore: &Arc<Semaphore>,
    dns_tx: &mpsc::Sender<DeferredDnsOpen>,
    conn_limit: &Arc<ConnectionLimit>,
    per_ip_limit: &Arc<PerIpLimit>,
    sessions: &mut HashMap<SessionKey, UdpSession>,
    pending_dns: &mut HashMap<SessionKey, PendingDns>,
    return_tracker: &TaskTracker,
    endpoint: &UdpPortEndpoint,
    route: &Arc<UdpRoute>,
    idle_timeout: Duration,
    was_quic: bool,
    matched_sni: Option<String>,
    key: SessionKey,
    origin: Option<UdpPktOrigin>,
    datagrams: &[&[u8]],
    now_ms: u64,
    allow_async_dns: bool,
    last_drop_warn: &mut Option<Instant>,
) {
    let max_sessions = endpoint.max_sessions();
    if sessions.len() >= max_sessions {
        sessions.retain(|_, s| !s.is_expired(now_ms) && !s.dead.load(Ordering::Relaxed));
        if sessions.len() >= max_sessions {
            // Reclaim stale unreplied ("embryonic") slot older than 500ms if one exists;
            // never evict an established bidirectional session.
            let evict_key = sessions
                .iter()
                .filter(|(_, s)| {
                    !s.replied.load(Ordering::Relaxed)
                        && now_ms.saturating_sub(s.created_ms) >= EMBRYONIC_EVICT_MIN_AGE_MS
                })
                .min_by_key(|(_, s)| s.created_ms)
                .map(|(&k, _)| k);
            if let Some(ek) = evict_key {
                sessions.remove(&ek);
            }
        }
        if sessions.len() >= max_sessions {
            metrics::global()
                .total_udp_sessions_dropped
                .fetch_add(1, Ordering::Relaxed);
            if last_drop_warn.is_none_or(|prev| prev.elapsed() >= Duration::from_secs(5)) {
                warn!(
                    listener = %listener_addr,
                    max_sessions,
                    "UDP session table full; dropping new session"
                );
                *last_drop_warn = Some(Instant::now());
            }
            return;
        }
    }

    let count = route.upstreams.len();
    if count == 0 {
        return;
    }

    let client_ip = key.client_addr.ip().to_canonical();
    let per_ip_guard = if endpoint.max_connections_per_ip > 0 {
        let Some(g) = per_ip_limit.try_acquire(client_ip, endpoint.max_connections_per_ip) else {
            metrics::global()
                .total_per_ip_rejected
                .fetch_add(1, Ordering::Relaxed);
            metrics::global()
                .total_udp_sessions_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        Some(g)
    } else {
        None
    };

    let admission_guard = if endpoint.max_connections > 0 {
        let Some(g) = conn_limit.admit(endpoint.max_connections) else {
            metrics::global()
                .total_udp_sessions_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        Some(g)
    } else {
        None
    };

    let global_udp_guard = match GlobalUdpSessionGuard::try_acquire() {
        Some(g) => g,
        None => {
            sessions.retain(|_, s| !s.is_expired(now_ms) && !s.dead.load(Ordering::Relaxed));
            let Some(g) = GlobalUdpSessionGuard::try_acquire() else {
                metrics::global()
                    .total_udp_sessions_dropped
                    .fetch_add(1, Ordering::Relaxed);
                if last_drop_warn.is_none_or(|prev| prev.elapsed() >= Duration::from_secs(5)) {
                    warn!(
                        listener = %listener_addr,
                        global_max = GLOBAL_MAX_UDP_SESSIONS,
                        "global UDP session ceiling reached; dropping new session"
                    );
                    *last_drop_warn = Some(Instant::now());
                }
                return;
            };
            g
        }
    };

    let rr_raw = route.next_upstream.fetch_add(1, Ordering::Relaxed);
    let order: Vec<usize> = if count == 1 {
        vec![0]
    } else {
        let rr = rr_raw % count;
        let mut ord: Vec<usize> = (0..count).map(|off| (rr + off) % count).collect();
        match route.lb_policy {
            StreamLbPolicy::RoundRobin => {}
            StreamLbPolicy::IpHash => {
                let start = hash_ip(client_ip) as usize % count;
                ord = (0..count).map(|off| (start + off) % count).collect();
            }
            StreamLbPolicy::LeastConn => {
                ord.sort_by_key(|&idx| {
                    let u = &route.upstreams[idx];
                    (
                        u.active_conns.load(Ordering::Relaxed),
                        u.ewma_latency_us.load(Ordering::Relaxed),
                    )
                });
            }
            StreamLbPolicy::LowestLatency => {
                ord.sort_by_key(|&idx| {
                    let u = &route.upstreams[idx];
                    let lat = u.ewma_latency_us.load(Ordering::Relaxed);
                    let active = u.active_conns.load(Ordering::Relaxed);
                    let base = if lat == 0 { 50_000 } else { lat };
                    let penalized = base.saturating_add(active.saturating_mul(10_000));
                    (penalized / 5_000, active)
                });
            }
        }
        ord
    };

    let any_healthy = count > 1 && route.upstreams.iter().any(|u| u.is_healthy(now_ms));
    let mut selected: Option<(UdpSocket, Arc<UpstreamState>, u64)> = None;

    for pass_only_healthy in [any_healthy, false] {
        for &idx in &order {
            let upstream = &route.upstreams[idx];
            if pass_only_healthy && !upstream.is_healthy(now_ms) {
                continue;
            }
            let target_addr = match upstream
                .target
                .try_resolve_udp_addr_cached(dns_cache, rr_raw)
            {
                Some(Ok(addr)) => addr,
                Some(Err(err)) => {
                    route.metrics.dial_errors.fetch_add(1, Ordering::Relaxed);
                    debug!(upstream = %upstream.target, %err, "UDP upstream target invalid");
                    continue;
                }
                None => {
                    if allow_async_dns
                        && let Ok(permit) = Arc::clone(dns_semaphore).try_acquire_owned()
                    {
                        let initial_bytes: usize = datagrams.iter().map(|d| d.len()).sum();
                        insert_pending_dns_lru(
                            pending_dns,
                            key,
                            PendingDns {
                                packets: Vec::new(),
                                total_buffered_bytes: initial_bytes,
                                created_ms: now_ms,
                            },
                            now_ms,
                        );
                        let cache = Arc::clone(dns_cache);
                        let route_clone = Arc::clone(route);
                        let tx = dns_tx.clone();
                        let owned_dgrams: Vec<Vec<u8>> =
                            datagrams.iter().map(|d| d.to_vec()).collect();
                        let deferred_sni = matched_sni.clone();
                        let order_copy = order.clone();
                        return_tracker.spawn(async move {
                            let _permit = permit;
                            let mut any_ok = false;
                            for &u_idx in &order_copy {
                                let u = &route_clone.upstreams[u_idx];
                                match u
                                    .target
                                    .resolve_udp_addr_with_hint(
                                        &cache,
                                        UDP_DNS_LOOKUP_BUDGET,
                                        rr_raw,
                                    )
                                    .await
                                {
                                    Ok(_) => {
                                        any_ok = true;
                                        break;
                                    }
                                    Err(err) => {
                                        route_clone
                                            .metrics
                                            .dial_errors
                                            .fetch_add(1, Ordering::Relaxed);
                                        let ts = udp_monotonic_ms();
                                        if route_clone.upstreams.len() > 1 {
                                            u.record_failure(
                                                route_clone.max_fails,
                                                route_clone.fail_duration,
                                                ts,
                                            );
                                        } else {
                                            u.dial_errors.fetch_add(1, Ordering::Relaxed);
                                        }
                                        debug!(upstream = %u.target, %err, "async UDP upstream DNS lookup failed");
                                    }
                                }
                            }
                            let _ = tx
                                .send(DeferredDnsOpen {
                                    key,
                                    origin,
                                    was_quic,
                                    matched_sni: deferred_sni,
                                    datagrams: owned_dgrams,
                                    resolved: any_ok,
                                })
                                .await;
                        });
                        return;
                    }
                    continue;
                }
            };
            let sock = match bind_connected_upstream_udp(target_addr) {
                Ok(s) => s,
                Err(err) if is_local_udp_resource_error(&err) => {
                    // Local FD / ephemeral-port / kernel memory exhaustion must NOT trip upstream
                    // circuit breakers or wipe DNS cache entries!
                    metrics::global()
                        .total_udp_sessions_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    if last_drop_warn.is_none_or(|prev| prev.elapsed() >= Duration::from_secs(5)) {
                        warn!(
                            listener = %listener_addr,
                            %err,
                            "local socket resource limit binding upstream UDP socket; dropping session"
                        );
                        *last_drop_warn = Some(Instant::now());
                    }
                    return;
                }
                Err(err) => {
                    upstream.target.invalidate_dns(dns_cache);
                    route.metrics.dial_errors.fetch_add(1, Ordering::Relaxed);
                    if count > 1 {
                        upstream.record_failure(route.max_fails, route.fail_duration, now_ms);
                    } else {
                        upstream.dial_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    debug!(upstream = %upstream.target, %err, "UDP upstream socket connect failed");
                    continue;
                }
            };
            let mut total_sent = 0u64;
            let mut send_failed = false;
            for &dgram in datagrams {
                match try_send_connected_udp(&sock, dgram) {
                    Ok(n) => total_sent += n as u64,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        // Kernel send queue saturated immediately; drop excess initial datagram.
                    }
                    Err(err) if is_local_udp_resource_error(&err) => {
                        metrics::global()
                            .total_udp_sessions_dropped
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Err(err) => {
                        upstream.target.invalidate_dns(dns_cache);
                        route.metrics.dial_errors.fetch_add(1, Ordering::Relaxed);
                        if count > 1 {
                            upstream.record_failure(route.max_fails, route.fail_duration, now_ms);
                        } else {
                            upstream.dial_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        debug!(upstream = %upstream.target, %err, "initial UDP datagram send failed");
                        send_failed = true;
                        break;
                    }
                }
            }
            if !send_failed {
                selected = Some((sock, Arc::clone(upstream), total_sent));
                break;
            }
        }
        if selected.is_some() || !any_healthy {
            break;
        }
    }

    let Some((upstream_sock, upstream_state, total_sent)) = selected else {
        return;
    };

    let global_metrics = metrics::global();
    global_metrics
        .total_stream_conns
        .fetch_add(1, Ordering::Relaxed);
    let global_active = global_metrics.track_stream_conn();
    route.metrics.total_conns.fetch_add(1, Ordering::Relaxed);
    let route_active = route.metrics.track_active_conn_owned();
    let backend_active = OwnedUpstreamConnGuard::acquire(Arc::clone(&upstream_state));

    if total_sent > 0 {
        route
            .metrics
            .bytes_in
            .fetch_add(total_sent, Ordering::Relaxed);
        global_metrics
            .total_stream_bytes_in
            .fetch_add(total_sent, Ordering::Relaxed);
    }

    let upstream_sock = Arc::new(upstream_sock);
    let last_seen_ms = Arc::new(AtomicU64::new(now_ms));
    let replied = Arc::new(AtomicBool::new(false));
    let dead = Arc::new(AtomicBool::new(false));
    let session_stop = CancellationToken::new();
    let idle_timeout_ms = (idle_timeout.as_millis().min(u64::MAX as u128) as u64).max(1);
    let upstream_target_str = upstream_state.target.to_string();
    let shared = Arc::new(RwLock::new(SharedSessionHandles {
        upstream_state: Arc::clone(&upstream_state),
        route_metrics: Arc::clone(&route.metrics),
        max_fails: route.max_fails,
        fail_duration: route.fail_duration,
        multi_upstreams: count > 1,
    }));

    // Spawn lightweight return task (upstream -> client).
    {
        let task_upstream_sock = Arc::clone(&upstream_sock);
        let task_listener_sock = Arc::clone(listener_sock);
        let task_dns_cache = Arc::clone(dns_cache);
        let task_last_seen = Arc::clone(&last_seen_ms);
        let task_replied = Arc::clone(&replied);
        let task_dead = Arc::clone(&dead);
        let task_stop = session_stop.clone();
        let task_shared = Arc::clone(&shared);
        let client_addr = key.client_addr;
        let session_started = Instant::now();

        return_tracker.spawn(async move {
            let interest = tokio::io::Interest::READABLE.add(tokio::io::Interest::ERROR);
            loop {
                let ready = tokio::select! {
                    biased;
                    _ = task_stop.cancelled() => break,
                    res = task_upstream_sock.ready(interest) => {
                        match res {
                            Ok(r) => r,
                            Err(_) => break,
                        }
                    }
                };
                let cur_ms = udp_monotonic_ms();
                let (cur_upstream, cur_metrics, max_fails, fail_duration, multi_upstreams) = {
                    let guard = task_shared
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    (
                        Arc::clone(&guard.upstream_state),
                        Arc::clone(&guard.route_metrics),
                        guard.max_fails,
                        guard.fail_duration,
                        guard.multi_upstreams,
                    )
                };
                match drain_upstream_return_batch(
                    &task_upstream_sock,
                    &task_listener_sock,
                    listener_is_ipv6,
                    ready,
                    client_addr,
                    origin,
                    session_started,
                    cur_ms,
                    &task_replied,
                    &task_last_seen,
                    &cur_upstream,
                    &cur_metrics,
                ) {
                    ReturnBatchOutcome::Drained => {}
                    ReturnBatchOutcome::PendingSend(pkt) => {
                        let send_res = tokio::select! {
                            biased;
                            _ = task_stop.cancelled() => break,
                            res = send_udp_datagram(
                                &task_listener_sock,
                                listener_is_ipv6,
                                &pkt,
                                client_addr,
                                origin,
                            ) => res,
                        };
                        if let Ok(sent) = send_res {
                            let bytes = sent as u64;
                            cur_metrics.bytes_out.fetch_add(bytes, Ordering::Relaxed);
                            metrics::global()
                                .total_stream_bytes_out
                                .fetch_add(bytes, Ordering::Relaxed);
                        }
                    }
                    ReturnBatchOutcome::ConnectionRefused => {
                        cur_upstream.target.invalidate_dns(&task_dns_cache);
                        cur_metrics.dial_errors.fetch_add(1, Ordering::Relaxed);
                        if multi_upstreams {
                            cur_upstream.record_failure(max_fails, fail_duration, cur_ms);
                        } else {
                            cur_upstream.dial_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        task_dead.store(true, Ordering::Release);
                        break;
                    }
                    ReturnBatchOutcome::FatalError => {
                        task_dead.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });
    }

    sessions.insert(
        key,
        UdpSession {
            upstream_sock,
            upstream_target_str,
            was_quic,
            matched_sni,
            route_metrics: Arc::clone(&route.metrics),
            shared,
            created_ms: now_ms,
            last_seen_ms,
            idle_timeout_ms,
            replied,
            dead,
            stop: session_stop,
            _global_udp: global_udp_guard,
            _admission: admission_guard,
            _per_ip: per_ip_guard,
            _global_active: global_active,
            _route_active: route_active,
            _backend_active: backend_active,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, StreamRouteConfig};
    use crate::runtime::Runtime;
    use tokio::time::{sleep, timeout};

    async fn spawn_tagged_udp_echo(tag: &'static str) -> (SocketAddr, CancellationToken) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { break };
                        let mut reply = format!("{tag}:").into_bytes();
                        reply.extend_from_slice(&buf[..n.min(32)]);
                        let _ = sock.send_to(&reply, peer).await;
                    }
                }
            }
        });
        (addr, cancel)
    }

    fn rfc9001_a2_initial_bytes() -> Vec<u8> {
        // RFC 9001 Appendix A.2 official QUIC v1 Client Initial for SNI "example.com" (1200 bytes)
        let rfc9001_a2_hex = "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
             d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
             1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
             8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
             30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
             457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
             4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
             4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
             485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
             059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
             7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
             9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
             be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
             68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
             c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
             f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
             291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
             25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
             14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
             ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
             e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
             c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
             203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
             cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
             fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
             a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
             90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
             162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
             40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
             6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
             8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
             be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
             54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
             760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
             f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
             056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
             7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
             e221af44860018ab0856972e194cd934";
        let cleaned: Vec<u8> = rfc9001_a2_hex
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        cleaned
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn runtime_udp_and_quic_coexist_with_tcp_reap_idle_and_cap_sessions() {
        let (udp_echo, stop_u) = spawn_tagged_udp_echo("UDP").await;
        let (quic_echo, stop_q) = spawn_tagged_udp_echo("QUIC_EXACT").await;

        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let shared_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let listen_addr: SocketAddr = format!("127.0.0.1:{shared_port}").parse().unwrap();
        let quic_initial = {
            let mut hex_str = "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
             d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
             1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
             8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
             30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
             457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
             4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
             4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
             485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
             059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
             7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
             9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
             be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
             68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
             c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
             f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
             291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
             25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
             14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
             ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
             e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
             c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
             203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
             cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
             fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
             a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
             90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
             162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
             40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
             6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
             8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
             be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
             54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
             760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
             f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
             056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
             7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
             e221af44860018ab0856972e194cd934"
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<u8>>();
            let _ = &mut hex_str;
            hex_str
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect::<Vec<u8>>()
        };

        let cfg = Config {
            streams: vec![
                // TCP stream on the exact same port number!
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::Tcp,
                    routes: vec![StreamRouteConfig {
                        upstreams: vec![udp_echo.to_string()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::QuicPassthrough,
                    idle_timeout_secs: 1,
                    max_sessions: 2,
                    routes: vec![StreamRouteConfig {
                        sni: Some("example.com".to_owned()),
                        upstreams: vec![quic_echo.to_string()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::Udp,
                    idle_timeout_secs: 1,
                    max_sessions: 2,
                    routes: vec![StreamRouteConfig {
                        upstreams: vec![udp_echo.to_string()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut rt = Runtime::new();
        rt.apply(cfg).await.unwrap();

        // 1. QUIC Initial for example.com routes to QUIC_EXACT backend with untouched bytes
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.send_to(&quic_initial, listen_addr).await.unwrap();
        let mut resp = [0u8; 256];
        let (n1, _) = timeout(Duration::from_secs(2), c1.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp[..n1].starts_with(b"QUIC_EXACT:\xc0\x00\x00\x00\x01"));

        // Subsequent short-header QUIC data packet on the established session also hits QUIC_EXACT!
        c1.send_to(b"\x43short-header-data", listen_addr)
            .await
            .unwrap();
        let (n1b, _) = timeout(Duration::from_secs(2), c1.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[..n1b], b"QUIC_EXACT:\x43short-header-data");

        // 2. Non-QUIC UDP packet on the SAME UDP port routes to UDP fallback backend
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c2.send_to(b"wireguard-hello", listen_addr).await.unwrap();
        let (n2, _) = timeout(Duration::from_secs(2), c2.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[..n2], b"UDP:wireguard-hello");

        // 3. Session cap (`max_sessions = 2`) drops 3rd concurrent client and increments drop metric
        let drops_before = metrics::global()
            .total_udp_sessions_dropped
            .load(Ordering::Relaxed);
        let c3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c3.send_to(b"overflow-client", listen_addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(250), c3.recv_from(&mut resp))
                .await
                .is_err(),
            "3rd session must be dropped while 2 sessions are active"
        );
        assert!(
            metrics::global()
                .total_udp_sessions_dropped
                .load(Ordering::Relaxed)
                > drops_before
        );

        // 4. After idle_timeout (1s) + reaper tick, active_conns drops to 0 and c3 succeeds!
        sleep(Duration::from_millis(1600)).await;
        let route_snaps = metrics::global().stream_route_snapshots();
        for r in &route_snaps {
            if r.listener == listen_addr.to_string() {
                assert_eq!(
                    r.active_conns.load(Ordering::Relaxed),
                    0,
                    "active_conns for {} ({}) must return to 0 after idle_timeout",
                    r.sni,
                    r.mode
                );
            }
        }
        c3.send_to(b"after-reap", listen_addr).await.unwrap();
        let (n3, _) = timeout(Duration::from_secs(2), c3.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[..n3], b"UDP:after-reap");

        rt.shutdown(Duration::from_secs(1)).await;
        stop_u.cancel();
        stop_q.cancel();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wildcard_udp_preserves_secondary_source_ip_and_early_0rtt_does_not_misroute() {
        let _ = &rfc9001_a2_initial_bytes;
        let (udp_echo, stop_u) = spawn_tagged_udp_echo("UDP_FB").await;
        let (quic_echo, stop_q) = spawn_tagged_udp_echo("QUIC_OK").await;

        let probe_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let listen_addr: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
        let cfg = Config {
            streams: vec![
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::QuicPassthrough,
                    idle_timeout_secs: 2,
                    // Explicit lower cap (5) coexisting with default (4096) on `udp://`
                    max_sessions: 5,
                    routes: vec![StreamRouteConfig {
                        sni: Some("example.com".to_owned()),
                        upstreams: vec![format!("localhost:{qport}", qport = quic_echo.port())],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                StreamConfig {
                    listen: listen_addr,
                    mode: StreamMode::Udp,
                    idle_timeout_secs: 2,
                    max_sessions: DEFAULT_UDP_MAX_SESSIONS,
                    routes: vec![StreamRouteConfig {
                        upstreams: vec![udp_echo.to_string()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let ep_check = UdpPortEndpoint {
            quic: Some(Arc::new(
                UdpRouteTable::try_new(cfg.streams[0].clone()).unwrap(),
            )),
            udp: Some(Arc::new(
                UdpRouteTable::try_new(cfg.streams[1].clone()).unwrap(),
            )),
            max_connections: 0,
            max_connections_per_ip: 0,
        };
        assert_eq!(ep_check.max_sessions(), 5);

        let mut rt = Runtime::new();
        rt.apply(cfg).await.unwrap();

        // Send a reordered QUIC v1 0-RTT packet BEFORE Initial #1 to secondary loopback IP 127.0.0.2!
        // Must buffer in `pending_quic` (NOT route to `UDP_FB`), then flush both to `QUIC_OK`
        // (via non-blocking `localhost` async DNS resolution) and reply strictly from `127.0.0.2`!
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_vip: SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();

        let mut early_0rtt = vec![0xd3, 0x00, 0x00, 0x00, 0x01, 0x08];
        early_0rtt.extend_from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        early_0rtt.resize(32, 0x55);
        client.send_to(&early_0rtt, target_vip).await.unwrap();

        let mut resp = [0u8; 256];
        assert!(
            timeout(Duration::from_millis(100), client.recv_from(&mut resp))
                .await
                .is_err(),
            "early 0-RTT packet must not fall through to UDP fallback"
        );

        let mut hex_str = "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
             d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
             1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
             8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
             30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
             457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
             4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
             4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
             485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
             059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
             7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
             9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
             be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
             68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
             c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
             f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
             291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
             25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
             14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
             ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
             e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
             c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
             203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
             cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
             fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
             a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
             90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
             162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
             40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
             6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
             8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
             be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
             54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
             760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
             f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
             056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
             7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
             e221af44860018ab0856972e194cd934"
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<u8>>();
        let _ = &mut hex_str;
        let quic_initial: Vec<u8> = hex_str
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();

        client.send_to(&quic_initial, target_vip).await.unwrap();

        let (r1_len, r1_from) = timeout(Duration::from_secs(2), client.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r1_from, target_vip,
            "reply source IP must match secondary VIP 127.0.0.2 via IP_PKTINFO"
        );
        assert!(resp[..r1_len].starts_with(b"QUIC_OK:"));

        let (r2_len, r2_from) = timeout(Duration::from_secs(2), client.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r2_from, target_vip);
        assert!(resp[..r2_len].starts_with(b"QUIC_OK:"));

        rt.shutdown(Duration::from_secs(1)).await;
        stop_u.cancel();
        stop_q.cancel();
    }

    #[tokio::test]
    async fn send_udp_datagram_normalizes_ipv4_peer_on_dual_stack_ipv6_and_uses_try_io_pktinfo() {
        let v4_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4_peer = v4_rx.local_addr().unwrap();

        if let Ok(v6_dual) = bind_udp_socket_with_freebind("[::]:0".parse().unwrap(), false).await {
            // Pass listener_is_ipv6 = false and origin = None to exercise the fallback
            // `sock.local_addr().is_ok_and(|a| a.is_ipv6())` IPv4-mapped normalization.
            let sent = send_udp_datagram(&v6_dual, false, b"dual-stack-v4-peer", v4_peer, None)
                .await
                .expect("dual-stack IPv6 fallback send_to IPv4 peer must not fail with EINVAL");
            assert_eq!(sent, b"dual-stack-v4-peer".len());
            let mut buf = [0u8; 64];
            let (n, _) = timeout(Duration::from_secs(2), v4_rx.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"dual-stack-v4-peer");
        }

        #[cfg(target_os = "linux")]
        {
            let wild_v4 = bind_udp_socket_with_freebind("0.0.0.0:0".parse().unwrap(), false)
                .await
                .unwrap();
            let wild_port = wild_v4.local_addr().unwrap().port();
            let origin = UdpPktOrigin::V4 {
                addr: libc::in_addr {
                    s_addr: u32::from(Ipv4Addr::new(127, 0, 0, 2)).to_be(),
                },
            };
            let sent = send_udp_datagram(&wild_v4, false, b"pktinfo-try-io", v4_peer, Some(origin))
                .await
                .unwrap();
            assert_eq!(sent, b"pktinfo-try-io".len());
            let mut buf = [0u8; 64];
            let (n, from) = timeout(Duration::from_secs(2), v4_rx.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"pktinfo-try-io");
            assert_eq!(
                from,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), wild_port)
            );
        }
    }

    #[tokio::test]
    async fn cold_dns_quic_session_flushes_in_flight_0rtt_and_subsequent_packets_in_order() {
        let upstream_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream_v4.local_addr().unwrap().port();
        let upstream_v6 =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), up_port))
                .await
                .ok();
        let (rx_tx, mut rx_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let up_stop = CancellationToken::new();
        for upstream_sock in std::iter::once(upstream_v4).chain(upstream_v6) {
            let up_stop_task = up_stop.clone();
            let rx_tx_task = rx_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        biased;
                        _ = up_stop_task.cancelled() => break,
                        res = upstream_sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = res else { break };
                            let _ = rx_tx_task.send(buf[..n].to_vec());
                            let _ = upstream_sock.send_to(b"ACK", peer).await;
                        }
                    }
                }
            });
        }

        let listener_sock = Arc::new(
            bind_udp_socket_with_freebind("127.0.0.1:0".parse().unwrap(), false)
                .await
                .unwrap(),
        );
        let listen_addr = listener_sock.local_addr().unwrap();
        let quic_cfg = StreamConfig {
            listen: listen_addr,
            mode: StreamMode::QuicPassthrough,
            idle_timeout_secs: 5,
            max_sessions: 32,
            routes: vec![StreamRouteConfig {
                sni: Some("example.com".to_owned()),
                upstreams: vec![format!("localhost:{up_port}")],
                ..Default::default()
            }],
            ..Default::default()
        };
        let endpoint = Arc::new(UdpPortEndpoint {
            quic: Some(Arc::new(UdpRouteTable::try_new(quic_cfg).unwrap())),
            udp: None,
            max_connections: 0,
            max_connections_per_ip: 0,
        });
        let (_ep_tx, ep_rx) = watch::channel(endpoint);
        let stop = CancellationToken::new();
        let srv_stop = stop.clone();
        let srv_sock = Arc::clone(&listener_sock);
        let srv_task = tokio::spawn(async move {
            serve_udp_listener_with_runtime(
                listen_addr,
                srv_sock,
                ep_rx,
                Arc::new(DnsCache::default()),
                Arc::default(),
                Arc::new(PerIpLimit::new()),
                srv_stop,
            )
            .await
            .unwrap();
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let initial = rfc9001_a2_initial_bytes();
        let mut zero_rtt_1 = vec![0xd3, 0x00, 0x00, 0x00, 0x01, 0x08];
        zero_rtt_1.extend_from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        zero_rtt_1.resize(31, 0x11);
        zero_rtt_1.push(0x01);

        let mut zero_rtt_2 = zero_rtt_1.clone();
        *zero_rtt_2.last_mut().unwrap() = 0x02;

        // Send Initial #1 (triggering cold-DNS resolution for `localhost`) immediately followed
        // by two 0-RTT packets before DNS can finish resolving.
        client.send_to(&initial, listen_addr).await.unwrap();
        client.send_to(&zero_rtt_1, listen_addr).await.unwrap();
        client.send_to(&zero_rtt_2, listen_addr).await.unwrap();

        let p0 = timeout(Duration::from_secs(3), rx_rx.recv())
            .await
            .expect("timed out waiting for Initial #1")
            .unwrap();
        let p1 = timeout(Duration::from_secs(3), rx_rx.recv())
            .await
            .expect("M-30 regression: first in-flight 0-RTT packet stranded during cold DNS")
            .unwrap();
        let p2 = timeout(Duration::from_secs(3), rx_rx.recv())
            .await
            .expect("M-30 regression: second in-flight 0-RTT packet stranded during cold DNS")
            .unwrap();
        assert_eq!(p0, initial);
        assert_eq!(p1, zero_rtt_1);
        assert_eq!(p2, zero_rtt_2);

        stop.cancel();
        srv_task.await.unwrap();
        up_stop.cancel();
    }
}
