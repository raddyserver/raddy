use std::{
    io::{self, Write as _},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const V1_MAX: usize = 107;
const V2_FIXED_LEN: usize = 16;
const V2_MAX_PAYLOAD: usize = 4096;
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    V1,
    V2,
}

impl FromStr for Version {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "v1" => Ok(Self::V1),
            "v2" => Ok(Self::V2),
            _ => Err("proxy_protocol expects v1 or v2"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Addresses {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

impl Addresses {
    fn canonical(self) -> Self {
        Self {
            source: SocketAddr::new(self.source.ip().to_canonical(), self.source.port()),
            destination: SocketAddr::new(
                self.destination.ip().to_canonical(),
                self.destination.port(),
            ),
        }
    }
}

pub(crate) struct EncodedHeader {
    buf: [u8; V1_MAX],
    len: usize,
}

impl EncodedHeader {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

pub(crate) async fn read(stream: &mut TcpStream) -> io::Result<Option<Addresses>> {
    let mut buf = [0u8; V1_MAX];
    let n = stream.peek(&mut buf).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before PROXY protocol header",
        ));
    }
    match buf[0] {
        b'P' => read_v1(stream, &mut buf, n).await,
        b'\r' => read_v2(stream, &mut buf, n).await,
        _ => Err(invalid("missing PROXY protocol header")),
    }
}

/// Reads a PROXY protocol v1 or v2 header from any `AsyncRead` stream without `peek()`,
/// returning the parsed addresses (or `None` for `UNKNOWN` / `LOCAL`) alongside any
/// trailing payload bytes that arrived in the same read buffer.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn read_from_stream<S>(
    stream: &mut S,
) -> io::Result<(Option<Addresses>, bytes::Bytes)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before PROXY protocol header",
        ));
    }
    match buf[0] {
        b'P' => {
            let mut filled = n;
            loop {
                let search_end = filled.min(V1_MAX);
                if let Some(rel) = buf[..search_end].iter().position(|&b| b == b'\n') {
                    let header_len = rel + 1;
                    let parsed = parse_v1(&buf[..header_len])?;
                    let trailing = bytes::Bytes::copy_from_slice(&buf[header_len..filled]);
                    return Ok((parsed, trailing));
                }
                if filled >= V1_MAX {
                    return Err(invalid("PROXY v1 header too long"));
                }
                if filled >= 6 && &buf[..6] != b"PROXY " {
                    return Err(invalid("invalid PROXY v1 signature"));
                }
                let more = stream.read(&mut buf[filled..]).await?;
                if more == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed during PROXY v1 header",
                    ));
                }
                filled += more;
            }
        }
        b'\r' => {
            let mut filled = n;
            while filled < V2_FIXED_LEN {
                let more = stream.read(&mut buf[filled..]).await?;
                if more == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed during PROXY v2 header",
                    ));
                }
                filled += more;
            }
            let (ver_cmd, fam_proto, length) = parse_v2_fixed(&buf[..V2_FIXED_LEN])?;
            let total = V2_FIXED_LEN + length;
            if total <= filled {
                let parsed = parse_v2_payload(ver_cmd, fam_proto, &buf[V2_FIXED_LEN..total])?;
                let trailing = bytes::Bytes::copy_from_slice(&buf[total..filled]);
                Ok((parsed, trailing))
            } else if total <= buf.len() {
                stream.read_exact(&mut buf[filled..total]).await?;
                let parsed = parse_v2_payload(ver_cmd, fam_proto, &buf[V2_FIXED_LEN..total])?;
                Ok((parsed, bytes::Bytes::new()))
            } else {
                let mut full = vec![0u8; total];
                full[..filled].copy_from_slice(&buf[..filled]);
                stream.read_exact(&mut full[filled..total]).await?;
                let parsed = parse_v2_payload(ver_cmd, fam_proto, &full[V2_FIXED_LEN..total])?;
                Ok((parsed, bytes::Bytes::new()))
            }
        }
        _ => Err(invalid("missing PROXY protocol header")),
    }
}

async fn read_v1(
    stream: &mut TcpStream,
    buf: &mut [u8; V1_MAX],
    mut peeked: usize,
) -> io::Result<Option<Addresses>> {
    let mut len = 0;
    loop {
        if let Some(rel) = buf[len..len + peeked].iter().position(|&b| b == b'\n') {
            let consume = rel + 1;
            stream.read_exact(&mut buf[len..len + consume]).await?;
            return parse_v1(&buf[..len + consume]);
        }
        if len + peeked == V1_MAX {
            return Err(invalid("PROXY v1 header too long"));
        }
        // Drain the bytes already visible in the kernel buffer so the next peek blocks cleanly.
        stream.read_exact(&mut buf[len..len + peeked]).await?;
        len += peeked;
        if len >= 6 && &buf[..6] != b"PROXY " {
            return Err(invalid("invalid PROXY v1 signature"));
        }
        peeked = stream.peek(&mut buf[len..]).await?;
        if peeked == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during PROXY v1 header",
            ));
        }
    }
}

fn parse_v1(raw: &[u8]) -> io::Result<Option<Addresses>> {
    let line = raw
        .strip_suffix(b"\r\n")
        .ok_or_else(|| invalid("invalid PROXY v1 line ending"))?;
    if !line.iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return Err(invalid("invalid PROXY v1 characters"));
    }
    let line = std::str::from_utf8(line).map_err(|_| invalid("invalid PROXY v1 characters"))?;
    let body = line
        .strip_prefix("PROXY ")
        .ok_or_else(|| invalid("invalid PROXY v1 signature"))?;
    let mut fields = body.split(' ');
    let family = fields.next().unwrap_or_default();
    if family == "UNKNOWN" {
        return Ok(None);
    }
    let mut address = || {
        let addr = fields
            .next()
            .and_then(|addr| addr.parse().ok())
            .ok_or_else(|| invalid("invalid PROXY v1 address"))?;
        Ok::<_, io::Error>(addr)
    };
    let src = address()?;
    let dst = address()?;
    if !matches!(
        (family, src, dst),
        ("TCP4", std::net::IpAddr::V4(_), std::net::IpAddr::V4(_))
            | ("TCP6", std::net::IpAddr::V6(_), std::net::IpAddr::V6(_))
    ) {
        return Err(invalid("invalid PROXY v1 address family"));
    }
    let mut port = || {
        fields
            .next()
            .filter(|port| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && (port.len() == 1 || !port.starts_with('0'))
            })
            .and_then(|port| port.parse().ok())
            .ok_or_else(|| invalid("invalid PROXY v1 port"))
    };
    let source = SocketAddr::new(src, port()?);
    let destination = SocketAddr::new(dst, port()?);
    if fields.next().is_some() {
        return Err(invalid("extra PROXY v1 fields"));
    }
    Ok(Some(
        Addresses {
            source,
            destination,
        }
        .canonical(),
    ))
}

async fn read_v2(
    stream: &mut TcpStream,
    buf: &mut [u8; V1_MAX],
    peeked: usize,
) -> io::Result<Option<Addresses>> {
    if peeked >= V2_FIXED_LEN {
        let (ver_cmd, fam_proto, length) = parse_v2_fixed(&buf[..V2_FIXED_LEN])?;
        let total = V2_FIXED_LEN + length;
        if total <= buf.len() {
            stream.read_exact(&mut buf[..total]).await?;
            return parse_v2_payload(ver_cmd, fam_proto, &buf[V2_FIXED_LEN..total]);
        }
        let mut full = vec![0u8; total];
        stream.read_exact(&mut full).await?;
        return parse_v2_payload(ver_cmd, fam_proto, &full[V2_FIXED_LEN..]);
    }
    let mut fixed = [0u8; V2_FIXED_LEN];
    stream.read_exact(&mut fixed).await?;
    let (ver_cmd, fam_proto, length) = parse_v2_fixed(&fixed)?;
    if length <= buf.len() {
        stream.read_exact(&mut buf[..length]).await?;
        parse_v2_payload(ver_cmd, fam_proto, &buf[..length])
    } else {
        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload).await?;
        parse_v2_payload(ver_cmd, fam_proto, &payload)
    }
}

fn parse_v2_fixed(fixed: &[u8]) -> io::Result<(u8, u8, usize)> {
    if fixed[..12] != *V2_SIGNATURE || !matches!(fixed[12], 0x20 | 0x21) {
        return Err(invalid("invalid PROXY v2 signature or command"));
    }
    let length = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
    if length > V2_MAX_PAYLOAD {
        return Err(invalid("PROXY v2 header too long"));
    }
    Ok((fixed[12], fixed[13], length))
}

fn parse_v2_payload(ver_cmd: u8, fam_proto: u8, payload: &[u8]) -> io::Result<Option<Addresses>> {
    if ver_cmd == 0x20 || (fam_proto & 0xf0) == 0x00 {
        return Ok(None);
    }
    let port = |i| u16::from_be_bytes([payload[i], payload[i + 1]]);
    let (source, destination) = match fam_proto {
        0x11 | 0x12 if payload.len() >= 12 => (
            SocketAddr::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[..4]).unwrap()).into(),
                port(8),
            ),
            SocketAddr::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[4..8]).unwrap()).into(),
                port(10),
            ),
        ),
        0x21 | 0x22 if payload.len() >= 36 => (
            SocketAddr::new(
                Ipv6Addr::from(<[u8; 16]>::try_from(&payload[..16]).unwrap()).into(),
                port(32),
            ),
            SocketAddr::new(
                Ipv6Addr::from(<[u8; 16]>::try_from(&payload[16..32]).unwrap()).into(),
                port(34),
            ),
        ),
        0x31 | 0x32 if payload.len() >= 216 => return Ok(None),
        _ => return Err(invalid("unsupported or truncated PROXY v2 address")),
    };
    Ok(Some(
        Addresses {
            source,
            destination,
        }
        .canonical(),
    ))
}

pub(crate) fn encode(version: Version, addresses: Option<Addresses>) -> EncodedHeader {
    let addresses = addresses.map(|addr| {
        let addr = addr.canonical();
        match (addr.source.ip(), addr.destination.ip()) {
            (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_))
            | (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => addr,
            (std::net::IpAddr::V4(src_v4), std::net::IpAddr::V6(dst_v6)) => Addresses {
                source: SocketAddr::new(
                    std::net::IpAddr::V6(src_v4.to_ipv6_mapped()),
                    addr.source.port(),
                ),
                destination: SocketAddr::new(std::net::IpAddr::V6(dst_v6), addr.destination.port()),
            },
            (std::net::IpAddr::V6(src_v6), std::net::IpAddr::V4(dst_v4)) => Addresses {
                source: SocketAddr::new(std::net::IpAddr::V6(src_v6), addr.source.port()),
                destination: SocketAddr::new(
                    std::net::IpAddr::V6(dst_v4.to_ipv6_mapped()),
                    addr.destination.port(),
                ),
            },
        }
    });
    let mut buf = [0u8; V1_MAX];
    let len = match (version, addresses) {
        (Version::V1, Some(addr)) => {
            let family = if addr.source.is_ipv4() {
                "TCP4"
            } else {
                "TCP6"
            };
            let mut cursor = io::Cursor::new(&mut buf[..]);
            write!(
                cursor,
                "PROXY {family} {} {} {} {}\r\n",
                addr.source.ip(),
                addr.destination.ip(),
                addr.source.port(),
                addr.destination.port()
            )
            .expect("PROXY v1 header fits in 107 bytes");
            cursor.position() as usize
        }
        (Version::V1, None) => {
            let unknown = b"PROXY UNKNOWN\r\n";
            buf[..unknown.len()].copy_from_slice(unknown);
            unknown.len()
        }
        (Version::V2, Some(addr)) => {
            buf[..12].copy_from_slice(V2_SIGNATURE);
            buf[12] = 0x21;
            match (addr.source.ip(), addr.destination.ip()) {
                (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
                    buf[13..16].copy_from_slice(&[0x11, 0, 12]);
                    buf[16..20].copy_from_slice(&src.octets());
                    buf[20..24].copy_from_slice(&dst.octets());
                    buf[24..26].copy_from_slice(&addr.source.port().to_be_bytes());
                    buf[26..28].copy_from_slice(&addr.destination.port().to_be_bytes());
                    28
                }
                (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
                    buf[13..16].copy_from_slice(&[0x21, 0, 36]);
                    buf[16..32].copy_from_slice(&src.octets());
                    buf[32..48].copy_from_slice(&dst.octets());
                    buf[48..50].copy_from_slice(&addr.source.port().to_be_bytes());
                    buf[50..52].copy_from_slice(&addr.destination.port().to_be_bytes());
                    52
                }
                _ => unreachable!("mixed IP families are promoted to IPv6 above"),
            }
        }
        (Version::V2, None) => {
            buf[..12].copy_from_slice(V2_SIGNATURE);
            buf[12] = 0x20;
            buf[13..16].copy_from_slice(&[0x00, 0x00, 0x00]);
            16
        }
    };
    EncodedHeader { buf, len }
}

pub(crate) async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    version: Version,
    addresses: Option<Addresses>,
) -> io::Result<()> {
    let header = encode(version, addresses);
    stream.write_all(header.as_slice()).await
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn v1_fast_path_preserves_following_payload() {
        let (mut client, mut server) = socket_pair().await;
        client
            .write_all(b"PROXY TCP4 198.51.100.1 203.0.113.2 12345 443\r\nGET / HTTP/1.1\r\n")
            .await
            .unwrap();
        let parsed = read(&mut server).await.unwrap().unwrap();
        assert_eq!(parsed.source, "198.51.100.1:12345".parse().unwrap());
        assert_eq!(parsed.destination, "203.0.113.2:443".parse().unwrap());
        let mut rest = [0u8; 16];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"GET / HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn v1_fragmented_header_parses_without_overreading() {
        let (mut client, mut server) = socket_pair().await;
        let writer = tokio::spawn(async move {
            let data = b"PROXY TCP6 2001:db8::1 2001:db8::2 5000 8443\r\npayload";
            for chunk in data.chunks(3) {
                client.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let parsed = read(&mut server).await.unwrap().unwrap();
        assert_eq!(parsed.source, "[2001:db8::1]:5000".parse().unwrap());
        assert_eq!(parsed.destination, "[2001:db8::2]:8443".parse().unwrap());
        let mut tail = [0u8; 7];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"payload");
        writer.await.unwrap();
    }

    #[test]
    fn v1_rejects_leading_zero_ports_and_accepts_zero() {
        assert!(parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 0 443\r\n").is_ok());
        assert!(parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 00 443\r\n").is_err());
        assert!(parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 080 443\r\n").is_err());
        assert!(parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 1234 0443\r\n").is_err());
        assert!(parse_v1(b"PROXY UNKNOWN\r\n").unwrap().is_none());
        assert!(parse_v1(b"PROXY UNKNOWN extra data\r\n").unwrap().is_none());
    }

    #[tokio::test]
    async fn v2_round_trip_and_large_tlv_payload() {
        let (mut client, mut server) = socket_pair().await;
        let addresses = Addresses {
            source: "[::ffff:198.51.100.7]:5555".parse().unwrap(),
            destination: "[::ffff:203.0.113.8]:443".parse().unwrap(),
        };
        write(&mut client, Version::V2, Some(addresses))
            .await
            .unwrap();
        client.write_all(b"hi").await.unwrap();
        let parsed = read(&mut server).await.unwrap().unwrap();
        assert_eq!(parsed.source, "198.51.100.7:5555".parse().unwrap());
        assert_eq!(parsed.destination, "203.0.113.8:443".parse().unwrap());
        let mut tail = [0u8; 2];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"hi");

        // Test > 107-byte v2 payload (with TLVs) using heap path
        let (mut client, mut server) = socket_pair().await;
        let mut msg = Vec::new();
        msg.extend_from_slice(V2_SIGNATURE);
        msg.push(0x21);
        msg.push(0x11);
        let tlv_len: u16 = 256;
        msg.extend_from_slice(&(12 + tlv_len).to_be_bytes());
        msg.extend_from_slice(&[198, 51, 100, 9, 203, 0, 113, 10]);
        msg.extend_from_slice(&1234u16.to_be_bytes());
        msg.extend_from_slice(&443u16.to_be_bytes());
        msg.extend(std::iter::repeat_n(0xAA, usize::from(tlv_len)));
        msg.extend_from_slice(b"after");
        client.write_all(&msg).await.unwrap();
        let parsed = read(&mut server).await.unwrap().unwrap();
        assert_eq!(parsed.source, "198.51.100.9:1234".parse().unwrap());
        assert_eq!(parsed.destination, "203.0.113.10:443".parse().unwrap());
        let mut tail = [0u8; 5];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"after");
    }

    #[tokio::test]
    async fn v2_fragmented_header_and_local_command() {
        let (mut client, mut server) = socket_pair().await;
        let writer = tokio::spawn(async move {
            let mut local = Vec::new();
            local.extend_from_slice(V2_SIGNATURE);
            local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
            local.extend_from_slice(b"ok");
            for chunk in local.chunks(4) {
                client.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(read(&mut server).await.unwrap().is_none());
        let mut tail = [0u8; 2];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"ok");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn read_future_is_small() {
        let (_, mut server) = socket_pair().await;
        let fut = read(&mut server);
        assert!(
            std::mem::size_of_val(&fut) < 512,
            "proxy_protocol::read future too large: {} bytes",
            std::mem::size_of_val(&fut)
        );
    }

    #[tokio::test]
    async fn adversarial_proxy_protocol_corpus_never_panics() {
        // Deterministic xorshift64 PRNG for reproducible fuzz-style testing.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        // 1) Pure parser fuzzing of `parse_v1` across 600 malformed/boundary inputs.
        let fixed_v1: &[&[u8]] = &[
            b"",
            b"\r\n",
            b"PROXY\r\n",
            b"PROXY \r\n",
            b"PROXY TCP4\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 65536 443\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 -1 443\r\n",
            b"PROXY TCP4 ::1 ::2 80 443\r\n",
            b"PROXY TCP6 1.2.3.4 5.6.7.8 80 443\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443 extra\r\n",
            b"PROXY TCP4 1.2.3.4\0 5.6.7.8 80 443\r\n",
            b"PROXY UNKNOWN\x7f\r\n",
            &[b'P'; 200],
        ];
        for sample in fixed_v1 {
            let _ = parse_v1(sample);
        }
        for i in 0..600 {
            let len = (next_u64() as usize) % 140;
            let mut buf = Vec::with_capacity(len + 8);
            match i % 4 {
                0 => buf.extend_from_slice(b"PROXY TCP4 "),
                1 => buf.extend_from_slice(b"PROXY TCP6 "),
                2 => buf.extend_from_slice(b"PROXY UNKNOWN"),
                _ => {}
            }
            for _ in 0..len {
                buf.push((next_u64() & 0xFF) as u8);
            }
            if i % 2 == 0 {
                buf.extend_from_slice(b"\r\n");
            }
            let _ = parse_v1(&buf);
        }

        // 2) Full async `read()` over TCP sockets with truncated, malformed, and 1-byte fragmented v1/v2 inputs.
        let mut wire_cases: Vec<Vec<u8>> = vec![
            vec![],
            b"P".to_vec(),
            b"PROXY ".to_vec(),
            b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443\r".to_vec(),
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            V2_SIGNATURE[..6].to_vec(),
            V2_SIGNATURE.to_vec(),
            // Invalid v2 version nibble
            [&V2_SIGNATURE[..], &[0x31, 0x11, 0x00, 0x0C]].concat(),
            // Invalid v2 command nibble
            [&V2_SIGNATURE[..], &[0x22, 0x11, 0x00, 0x0C]].concat(),
            // Oversized v2 payload length (> V2_MAX_PAYLOAD)
            [&V2_SIGNATURE[..], &[0x21, 0x11, 0xFF, 0xFF]].concat(),
            // Truncated TCP4 payload (claims 11 bytes instead of >= 12)
            [&V2_SIGNATURE[..], &[0x21, 0x11, 0x00, 0x0B], &[0u8; 11]].concat(),
            // Truncated TCP6 payload (claims 35 bytes instead of >= 36)
            [&V2_SIGNATURE[..], &[0x21, 0x21, 0x00, 0x23], &[0u8; 35]].concat(),
            // Unsupported address family 0x31 (AF_UNIX)
            [&V2_SIGNATURE[..], &[0x21, 0x31, 0x00, 0x04, 1, 2, 3, 4]].concat(),
        ];
        // Add 40 pseudo-random v1/v2 wire payloads.
        for i in 0..40 {
            let mut payload = Vec::new();
            if i % 2 == 0 {
                payload.extend_from_slice(V2_SIGNATURE);
                payload.push((next_u64() & 0xFF) as u8);
                payload.push((next_u64() & 0xFF) as u8);
                let declared_len = ((next_u64() % 64) as u16).to_be_bytes();
                payload.extend_from_slice(&declared_len);
                let actual = (next_u64() as usize) % 64;
                for _ in 0..actual {
                    payload.push((next_u64() & 0xFF) as u8);
                }
            } else {
                payload.extend_from_slice(b"PROXY ");
                let len = (next_u64() as usize) % 120;
                for _ in 0..len {
                    payload.push((next_u64() & 0xFF) as u8);
                }
            }
            wire_cases.push(payload);
        }

        for (idx, payload) in wire_cases.into_iter().enumerate() {
            let (mut client, mut server) = socket_pair().await;
            let writer = tokio::spawn(async move {
                if idx < 4 {
                    for b in &payload {
                        if client.write_all(&[*b]).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = client.write_all(&payload).await;
                }
                let _ = client.shutdown().await;
            });
            let _ = read(&mut server).await;
            let _ = writer.await;
        }
    }

    #[tokio::test]
    async fn read_from_stream_handles_coalesced_fragmented_and_large_tlv() {
        // 1) Coalesced PROXY v1 + trailing HTTP bytes
        let (mut client, mut server) = tokio::io::duplex(1024);
        client
            .write_all(
                b"PROXY TCP4 198.51.100.11 203.0.113.12 43210 443\r\nGET /hello HTTP/1.1\r\n",
            )
            .await
            .unwrap();
        let (parsed, trailing) = read_from_stream(&mut server).await.unwrap();
        let addrs = parsed.unwrap();
        assert_eq!(addrs.source, "198.51.100.11:43210".parse().unwrap());
        assert_eq!(addrs.destination, "203.0.113.12:443".parse().unwrap());
        assert_eq!(&trailing[..], b"GET /hello HTTP/1.1\r\n");

        // 2) 1-byte fragmented PROXY v1 + trailing payload
        let (mut client, mut server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            for &b in b"PROXY TCP6 2001:db8::9 2001:db8::10 5555 8443\r\nXYZ" {
                client.write_all(&[b]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let (parsed, trailing) = read_from_stream(&mut server).await.unwrap();
        let addrs = parsed.unwrap();
        assert_eq!(addrs.source, "[2001:db8::9]:5555".parse().unwrap());
        assert_eq!(addrs.destination, "[2001:db8::10]:8443".parse().unwrap());
        let mut rest = trailing.to_vec();
        while rest.len() < 3 {
            let mut tmp = [0u8; 8];
            let n = server.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            rest.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&rest, b"XYZ");
        writer.await.unwrap();

        // 3) Coalesced PROXY v2 + trailing payload
        let (mut client, mut server) = tokio::io::duplex(1024);
        write(
            &mut client,
            Version::V2,
            Some(Addresses {
                source: "198.51.100.55:12345".parse().unwrap(),
                destination: "203.0.113.99:443".parse().unwrap(),
            }),
        )
        .await
        .unwrap();
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        let (parsed, trailing) = read_from_stream(&mut server).await.unwrap();
        let addrs = parsed.unwrap();
        assert_eq!(addrs.source, "198.51.100.55:12345".parse().unwrap());
        assert_eq!(addrs.destination, "203.0.113.99:443".parse().unwrap());
        assert_eq!(&trailing[..], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // 4) Large (>256-byte) PROXY v2 TLV payload + trailing bytes
        let (mut client, mut server) = tokio::io::duplex(2048);
        let mut msg = Vec::new();
        msg.extend_from_slice(V2_SIGNATURE);
        msg.push(0x21);
        msg.push(0x11);
        let tlv_len: u16 = 400;
        msg.extend_from_slice(&(12 + tlv_len).to_be_bytes());
        msg.extend_from_slice(&[198, 51, 100, 9, 203, 0, 113, 10]);
        msg.extend_from_slice(&2222u16.to_be_bytes());
        msg.extend_from_slice(&443u16.to_be_bytes());
        msg.extend(std::iter::repeat_n(0xBB, usize::from(tlv_len)));
        msg.extend_from_slice(b"tail-ok");
        client.write_all(&msg).await.unwrap();
        let (parsed, trailing) = read_from_stream(&mut server).await.unwrap();
        assert_eq!(parsed.unwrap().source, "198.51.100.9:2222".parse().unwrap());
        let mut rest = trailing.to_vec();
        while rest.len() < 7 {
            let mut tmp = [0u8; 8];
            let n = server.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            rest.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&rest, b"tail-ok");
    }

    #[tokio::test]
    async fn v2_accepts_dgram_af_unspec_and_af_unix_and_rejects_truncated_unix() {
        // AF_UNSPEC with non-zero protocol nibble (e.g. 0x01, 0x02) -> Ok(None)
        assert!(
            parse_v2_payload(0x21, 0x01, &[1, 2, 3, 4])
                .unwrap()
                .is_none()
        );
        assert!(parse_v2_payload(0x21, 0x02, &[]).unwrap().is_none());

        // AF_INET + DGRAM (0x12)
        let mut v4_dgram = Vec::new();
        v4_dgram.extend_from_slice(&[198, 51, 100, 3, 203, 0, 113, 4]);
        v4_dgram.extend_from_slice(&5353u16.to_be_bytes());
        v4_dgram.extend_from_slice(&443u16.to_be_bytes());
        let parsed_v4 = parse_v2_payload(0x21, 0x12, &v4_dgram).unwrap().unwrap();
        assert_eq!(parsed_v4.source, "198.51.100.3:5353".parse().unwrap());
        assert_eq!(parsed_v4.destination, "203.0.113.4:443".parse().unwrap());

        // AF_INET6 + DGRAM (0x22)
        let mut v6_dgram = Vec::new();
        v6_dgram.extend_from_slice(&"2001:db8::3".parse::<Ipv6Addr>().unwrap().octets());
        v6_dgram.extend_from_slice(&"2001:db8::4".parse::<Ipv6Addr>().unwrap().octets());
        v6_dgram.extend_from_slice(&5353u16.to_be_bytes());
        v6_dgram.extend_from_slice(&8443u16.to_be_bytes());
        let parsed_v6 = parse_v2_payload(0x21, 0x22, &v6_dgram).unwrap().unwrap();
        assert_eq!(parsed_v6.source, "[2001:db8::3]:5353".parse().unwrap());
        assert_eq!(parsed_v6.destination, "[2001:db8::4]:8443".parse().unwrap());

        // AF_UNIX STREAM (0x31) and DGRAM (0x32): >= 216 bytes succeeds as Ok(None), < 216 fails
        assert!(parse_v2_payload(0x21, 0x31, &[0u8; 215]).is_err());
        assert!(parse_v2_payload(0x21, 0x32, &[0u8; 215]).is_err());
        assert!(parse_v2_payload(0x21, 0x31, &[0u8; 216]).unwrap().is_none());
        assert!(parse_v2_payload(0x21, 0x32, &[0u8; 240]).unwrap().is_none());

        // Full wire round-trip over read_from_stream with 216-byte AF_UNIX + TLVs + trailing HTTP
        let (mut client, mut server) = tokio::io::duplex(1024);
        let mut unix_msg = Vec::new();
        unix_msg.extend_from_slice(V2_SIGNATURE);
        unix_msg.extend_from_slice(&[0x21, 0x31]);
        let payload_len: u16 = 216 + 8;
        unix_msg.extend_from_slice(&payload_len.to_be_bytes());
        let mut unix_addrs = [0u8; 216];
        unix_addrs[..15].copy_from_slice(b"/tmp/client.sck");
        unix_addrs[108..123].copy_from_slice(b"/tmp/server.sck");
        unix_msg.extend_from_slice(&unix_addrs);
        unix_msg.extend_from_slice(&[0x01, 0x00, 0x05, b'h', b'2', 0, 0, 0]);
        unix_msg.extend_from_slice(b"PING");
        client.write_all(&unix_msg).await.unwrap();

        let (parsed, trailing) = read_from_stream(&mut server).await.unwrap();
        assert!(parsed.is_none());
        let mut rest = trailing.to_vec();
        while rest.len() < 4 {
            let mut tmp = [0u8; 4];
            let n = server.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            rest.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&rest, b"PING");
    }

    #[tokio::test]
    async fn encode_preserves_mixed_v4_v6_families_and_emits_v2_local_for_none() {
        // 1) Version::V2 with None must emit LOCAL (0x20, fam_proto 0x00, len 0) per spec §2.2
        let local_v2 = encode(Version::V2, None);
        assert_eq!(local_v2.as_slice().len(), 16);
        assert_eq!(&local_v2.as_slice()[..12], V2_SIGNATURE);
        assert_eq!(&local_v2.as_slice()[12..16], &[0x20, 0x00, 0x00, 0x00]);

        let (mut c_loc, mut s_loc) = socket_pair().await;
        write(&mut c_loc, Version::V2, None).await.unwrap();
        c_loc.write_all(b"OK").await.unwrap();
        assert!(read(&mut s_loc).await.unwrap().is_none());
        let mut tail = [0u8; 2];
        s_loc.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"OK");

        // 2) Mixed IPv4 client on IPv6 listener preserves client IP via IPv4-mapped IPv6
        let mixed_v4_src = Addresses {
            source: "198.51.100.5:12345".parse().unwrap(),
            destination: "[2001:db8::1]:443".parse().unwrap(),
        };
        let enc_v1 = encode(Version::V1, Some(mixed_v4_src));
        assert_eq!(
            enc_v1.as_slice(),
            b"PROXY TCP6 ::ffff:198.51.100.5 2001:db8::1 12345 443\r\n"
        );
        let parsed_v1 = parse_v1(enc_v1.as_slice()).unwrap().unwrap();
        assert_eq!(parsed_v1.source, "198.51.100.5:12345".parse().unwrap());
        assert_eq!(parsed_v1.destination, "[2001:db8::1]:443".parse().unwrap());

        let (mut c1, mut s1) = socket_pair().await;
        write(&mut c1, Version::V2, Some(mixed_v4_src))
            .await
            .unwrap();
        let parsed_v2 = read(&mut s1).await.unwrap().unwrap();
        assert_eq!(parsed_v2.source, "198.51.100.5:12345".parse().unwrap());
        assert_eq!(parsed_v2.destination, "[2001:db8::1]:443".parse().unwrap());

        // 3) Mixed IPv6 client with IPv4 destination also preserves both sides
        let mixed_v6_src = Addresses {
            source: "[2001:db8::9]:54321".parse().unwrap(),
            destination: "203.0.113.10:8443".parse().unwrap(),
        };
        let enc_v1_rev = encode(Version::V1, Some(mixed_v6_src));
        assert_eq!(
            enc_v1_rev.as_slice(),
            b"PROXY TCP6 2001:db8::9 ::ffff:203.0.113.10 54321 8443\r\n"
        );
        let (mut c2, mut s2) = socket_pair().await;
        write(&mut c2, Version::V2, Some(mixed_v6_src))
            .await
            .unwrap();
        let parsed_v2_rev = read(&mut s2).await.unwrap().unwrap();
        assert_eq!(parsed_v2_rev.source, "[2001:db8::9]:54321".parse().unwrap());
        assert_eq!(
            parsed_v2_rev.destination,
            "203.0.113.10:8443".parse().unwrap()
        );
    }
}
