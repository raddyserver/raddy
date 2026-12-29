//! RFC 9000 / RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2) Initial packet decryption,
//! bounded multi-packet `CRYPTO` frame reassembly, and TLS 1.3 `ClientHello` SNI extraction.

use ring::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey, quic as ring_quic},
    hkdf,
};

pub const QUIC_V1_VERSION: u32 = 0x0000_0001;
pub const QUIC_V2_VERSION: u32 = 0x6b33_43cf;

/// Minimum UDP datagram payload size required by RFC 9000 §14.1 for QUIC Client Initial datagrams.
pub const MIN_CLIENT_INITIAL_DATAGRAM_BYTES: usize = 1200;

/// Maximum Connection ID length permitted in QUIC v1 / v2 (RFC 9000 §17.2).
pub const MAX_CID_LEN: usize = 20;

/// Maximum reassembled `CRYPTO` stream offset buffered while inspecting a QUIC `ClientHello`.
pub const MAX_QUIC_CRYPTO_BYTES: usize = 16 * 1024;

/// Maximum number of QUIC Initial packets accepted per connection during `ClientHello` reassembly.
pub const MAX_QUIC_INITIAL_PACKETS: usize = 8;

const AES_GCM_TAG_LEN: usize = 16;
const HP_SAMPLE_LEN: usize = 16;

/// RFC 9001 §5.2 QUIC v1 Initial salt (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.3.1 QUIC v2 Initial salt (`0x0dede3def700a6db819381be6e269dcbf9bd2ed9`).
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Outcome of inspecting a UDP datagram (or sequence of Initial datagrams) for QUIC SNI routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicInspectResult {
    /// Complete TLS `ClientHello` parsed with a normalized lowercase SNI hostname.
    Sni(String),
    /// Complete TLS `ClientHello` parsed with no `server_name` extension.
    NoSni,
    /// Valid QUIC Initial packet(s) decrypted, but more `CRYPTO` fragments are needed to complete
    /// the `ClientHello`.
    Incomplete,
    /// Datagram is not a valid QUIC v1/v2 Initial packet (e.g. plain UDP, WireGuard, DNS,
    /// Salamander, corrupt header/AEAD tag, or malformed `ClientHello`).
    NotQuicInitial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuicVersion {
    V1,
    V2,
}

impl QuicVersion {
    fn from_wire(version: u32, long_packet_type: u8) -> Option<Self> {
        match (version, long_packet_type) {
            // RFC 9000 §17.2.2: Initial packet type in QUIC v1 is 0b00.
            (QUIC_V1_VERSION, 0x00) => Some(Self::V1),
            // RFC 9369 §3.2: Initial packet type in QUIC v2 is 0b01.
            (QUIC_V2_VERSION, 0x01) => Some(Self::V2),
            _ => None,
        }
    }

    fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &QUIC_V1_INITIAL_SALT,
            Self::V2 => &QUIC_V2_INITIAL_SALT,
        }
    }

    fn labels(self) -> (&'static [u8], &'static [u8], &'static [u8]) {
        match self {
            Self::V1 => (b"quic key", b"quic iv", b"quic hp"),
            Self::V2 => (b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        }
    }
}

struct HkdfOutputLen(usize);

impl hkdf::KeyType for HkdfOutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) struct ClientInitialKeys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: ring_quic::HeaderProtectionKey,
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_label_len = 6usize.checked_add(label.len())?;
    let out_len_u16 = u16::try_from(out.len()).ok()?;
    let full_label_len_u8 = u8::try_from(full_label_len).ok()?;

    // TLS 1.3 HkdfLabel with empty context (max 32 bytes on stack).
    let mut info = [0u8; 32];
    let total_info_len = 2 + 1 + full_label_len + 1;
    if total_info_len > info.len() {
        return None;
    }
    let len_be = out_len_u16.to_be_bytes();
    info[0] = len_be[0];
    info[1] = len_be[1];
    info[2] = full_label_len_u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0; // empty context

    let info_slice = [&info[..total_info_len]];
    let okm = prk.expand(&info_slice, HkdfOutputLen(out.len())).ok()?;
    okm.fill(out).ok()
}

fn derive_client_initial_keys(version: QuicVersion, dcid: &[u8]) -> Option<ClientInitialKeys> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, version.initial_salt());
    let initial_secret = salt.extract(dcid);

    let mut client_secret_bytes = [0u8; 32];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_secret_bytes)?;
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret_bytes);

    let (key_label, iv_label, hp_label) = version.labels();
    let mut key_bytes = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_bytes = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key_bytes)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp_bytes)?;

    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).ok()?;
    let hp = ring_quic::HeaderProtectionKey::new(&ring_quic::AES_128, &hp_bytes).ok()?;
    Some(ClientInitialKeys {
        aead: LessSafeKey::new(unbound),
        iv,
        hp,
    })
}

/// Returns `true` if `datagram` begins with a QUIC v1 or v2 Long Header `0-RTT` packet, which a
/// client may interleave (including with RFC 9287 `grease_quic_bit` clearing `0x40`) while sending
/// a multi-packet fragmented Initial `ClientHello`.
pub fn is_quic_zero_rtt_datagram(datagram: &[u8]) -> bool {
    if datagram.len() < 21 || (datagram[0] & 0x80) == 0 {
        return false;
    }
    let long_type = (datagram[0] & 0x30) >> 4;
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    matches!(
        (version, long_type),
        (QUIC_V1_VERSION, 0x01) | (QUIC_V2_VERSION, 0x02)
    )
}

/// Returns `true` if `datagram` is a non-Initial QUIC v1 or v2 Long Header packet (`0-RTT`,
/// `Handshake`, or `Retry`), which must never fall through to a non-QUIC `udp://` backend when
/// `quic://` is active on the same UDP port.
pub fn is_quic_long_header_non_initial(datagram: &[u8]) -> bool {
    if datagram.len() < 21 || (datagram[0] & 0x80) == 0 {
        return false;
    }
    let long_type = (datagram[0] & 0x30) >> 4;
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    matches!(
        (version, long_type),
        (QUIC_V1_VERSION, 0x01..=0x03) | (QUIC_V2_VERSION, 0x00 | 0x02 | 0x03)
    )
}

/// Inspects a single UDP datagram for a QUIC v1/v2 Initial `ClientHello` SNI.
pub fn inspect_initial(datagram: &[u8]) -> QuicInspectResult {
    let mut reassembler = QuicCryptoReassembler::new();
    reassembler.push_datagram(datagram)
}

/// Bounded `CRYPTO` stream reassembler (max 16 KiB, max 8 Initial packets) supporting out-of-order
/// and overlapping `CRYPTO` frames, coalesced datagrams, and fragmented Post-Quantum `ClientHello`s.
#[derive(Default)]
pub struct QuicCryptoReassembler {
    /// Contiguous reassembled `CRYPTO` prefix starting strictly at offset `0`.
    buf: Vec<u8>,
    /// Out-of-order `CRYPTO` chunks (`offset > buf.len()`), sorted by `offset` so high-offset
    /// frames never pre-allocate 16 KiB before earlier bytes arrive.
    ooo_chunks: Vec<(usize, Vec<u8>)>,
    ooo_bytes: usize,
    packets_seen: usize,
    largest_pn: Option<u64>,
    pinned_target: Option<(QuicVersion, Vec<u8>)>,
    cached_keys: Option<ClientInitialKeys>,
    failed: bool,
}

impl QuicCryptoReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn packets_seen(&self) -> usize {
        self.packets_seen
    }

    /// Processes a UDP datagram containing one or more coalesced QUIC packets and returns the
    /// current inspection state.
    pub fn push_datagram(&mut self, datagram: &[u8]) -> QuicInspectResult {
        if self.failed
            || self.packets_seen >= MAX_QUIC_INITIAL_PACKETS
            || datagram.len() < MIN_CLIENT_INITIAL_DATAGRAM_BYTES
        {
            self.failed = true;
            return QuicInspectResult::NotQuicInitial;
        }

        let mut cursor = 0usize;
        let mut decrypted_any_initial = false;

        while cursor < datagram.len() {
            let slice = &datagram[cursor..];
            // Trailing UDP zero-padding.
            if slice.iter().all(|&b| b == 0) {
                break;
            }
            // 1-RTT Short Header ((slice[0] & 0x80) == 0) has no Length field and per
            // RFC 9000 §12.2 is always the final packet in a coalesced datagram.
            if (slice[0] & 0x80) == 0 {
                if !decrypted_any_initial && self.packets_seen == 0 {
                    self.failed = true;
                    return QuicInspectResult::NotQuicInitial;
                }
                break;
            }

            // Long Header requires at least 7 bytes (1 flags + 4 version + 1 dcid_len + 1 scid_len).
            // Per RFC 9287 §3 (`grease_quic_bit`), a client remembering `grease_quic_bit` from a
            // prior session may clear the Fixed Bit (`0x40 == 0`) on coalesced `0-RTT` packets,
            // whereas `Initial` and initial-flight `Handshake` packets require `(slice[0] & 0x40) != 0`.
            if slice.len() < 7 {
                self.failed = true;
                return QuicInspectResult::NotQuicInitial;
            }
            let wire_version = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
            let qv = match wire_version {
                QUIC_V1_VERSION => QuicVersion::V1,
                QUIC_V2_VERSION => QuicVersion::V2,
                _ => {
                    self.failed = true;
                    return QuicInspectResult::NotQuicInitial;
                }
            };
            let long_type = (slice[0] & 0x30) >> 4;
            let is_zero_rtt = matches!(
                (qv, long_type),
                (QuicVersion::V1, 0x01) | (QuicVersion::V2, 0x02)
            );
            if !is_zero_rtt && (slice[0] & 0x40) == 0 {
                self.failed = true;
                return QuicInspectResult::NotQuicInitial;
            }

            match (qv, long_type) {
                // Initial (0b00 for QUIC v1, 0b01 for QUIC v2)
                (QuicVersion::V1, 0x00) | (QuicVersion::V2, 0x01) => {
                    let Some(parsed_hdr) = parse_initial_header(slice) else {
                        self.failed = true;
                        return QuicInspectResult::NotQuicInitial;
                    };
                    if self.packets_seen >= MAX_QUIC_INITIAL_PACKETS {
                        self.failed = true;
                        return QuicInspectResult::NotQuicInitial;
                    }
                    let Some(plaintext) = self.decrypt_initial_packet(slice, &parsed_hdr) else {
                        self.failed = true;
                        return QuicInspectResult::NotQuicInitial;
                    };
                    decrypted_any_initial = true;
                    self.packets_seen += 1;
                    if !self.extract_crypto_frames(&plaintext) {
                        self.failed = true;
                        return QuicInspectResult::NotQuicInitial;
                    }
                    cursor = cursor.saturating_add(parsed_hdr.packet_len);
                }
                // 0-RTT or Handshake (0b01/0b10 for QUIC v1; 0b10/0b11 for QUIC v2):
                // Validate header bounds, varint Length, and pinned (version, DCID), then advance
                // cursor to inspect any subsequent coalesced packets in the datagram.
                (QuicVersion::V1, 0x01 | 0x02) | (QuicVersion::V2, 0x02 | 0x03) => {
                    let Some((dcid, packet_total_len)) = parse_zero_rtt_or_handshake_header(slice)
                    else {
                        self.failed = true;
                        return QuicInspectResult::NotQuicInitial;
                    };
                    if !self.check_or_pin_target(qv, dcid) {
                        self.failed = true;
                        return QuicInspectResult::NotQuicInitial;
                    }
                    cursor = cursor.saturating_add(packet_total_len);
                }
                // Retry (0b11 for QUIC v1, 0b00 for QUIC v2): clients never send Retry.
                _ => {
                    self.failed = true;
                    return QuicInspectResult::NotQuicInitial;
                }
            }
        }

        if !decrypted_any_initial {
            self.failed = true;
            return QuicInspectResult::NotQuicInitial;
        }

        match self.try_parse_assembled_hello() {
            Some(done) => {
                if matches!(done, QuicInspectResult::NotQuicInitial) {
                    self.failed = true;
                }
                done
            }
            None => {
                if self.packets_seen >= MAX_QUIC_INITIAL_PACKETS {
                    self.failed = true;
                    QuicInspectResult::NotQuicInitial
                } else {
                    QuicInspectResult::Incomplete
                }
            }
        }
    }

    fn check_or_pin_target(&mut self, version: QuicVersion, dcid: &[u8]) -> bool {
        if dcid.len() > MAX_CID_LEN {
            return false;
        }
        if let Some((pinned_ver, ref pinned_dcid)) = self.pinned_target {
            pinned_ver == version && pinned_dcid.as_slice() == dcid
        } else {
            self.pinned_target = Some((version, dcid.to_vec()));
            true
        }
    }

    fn keys_for(&mut self, version: QuicVersion, dcid: &[u8]) -> Option<&ClientInitialKeys> {
        if !self.check_or_pin_target(version, dcid) {
            return None;
        }
        if self.cached_keys.is_none() {
            let keys = derive_client_initial_keys(version, dcid)?;
            self.cached_keys = Some(keys);
        }
        self.cached_keys.as_ref()
    }

    fn decrypt_initial_packet(
        &mut self,
        packet: &[u8],
        hdr: &ParsedInitialHeader<'_>,
    ) -> Option<Vec<u8>> {
        let sample_offset = hdr.pn_offset.checked_add(4)?;
        let sample_end = sample_offset.checked_add(HP_SAMPLE_LEN)?;
        if sample_end > hdr.packet_len {
            return None;
        }
        let sample = &packet[sample_offset..sample_end];

        let prev_largest_pn = self.largest_pn;
        let keys = self.keys_for(hdr.version, hdr.dcid)?;
        let mask = keys.hp.new_mask(sample).ok()?;

        let unprotected_first = packet[0] ^ (mask[0] & 0x0f);
        // Reserved bits (0x0c) in Long Header must be 00 after removing header protection
        // (RFC 9000 §17.2), though greased peers might only grease if negotiated later (never in Initial).
        if (unprotected_first & 0x0c) != 0 {
            return None;
        }
        let pn_len = usize::from(unprotected_first & 0x03) + 1;
        let payload_offset = hdr.pn_offset.checked_add(pn_len)?;
        let min_end = payload_offset.checked_add(AES_GCM_TAG_LEN)?;
        if min_end > hdr.packet_len {
            return None;
        }

        let mut unprotected_pn = [0u8; 4];
        let mut truncated_pn = 0u64;
        for i in 0..pn_len {
            let b = packet[hdr.pn_offset + i] ^ mask[1 + i];
            unprotected_pn[i] = b;
            truncated_pn = (truncated_pn << 8) | u64::from(b);
        }
        let full_pn = decode_packet_number(prev_largest_pn, truncated_pn, pn_len * 8);

        let mut nonce_bytes = keys.iv;
        let pn_be = full_pn.to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn_be[i];
        }

        let mut aad = Vec::with_capacity(payload_offset);
        aad.push(unprotected_first);
        aad.extend_from_slice(&packet[1..hdr.pn_offset]);
        aad.extend_from_slice(&unprotected_pn[..pn_len]);

        let mut ciphertext = packet[payload_offset..hdr.packet_len].to_vec();
        let plaintext_len = keys
            .aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad),
                &mut ciphertext,
            )
            .ok()?
            .len();
        ciphertext.truncate(plaintext_len);

        self.largest_pn = Some(prev_largest_pn.map_or(full_pn, |prev| prev.max(full_pn)));
        Some(ciphertext)
    }

    fn extract_crypto_frames(&mut self, payload: &[u8]) -> bool {
        let mut cursor = 0usize;
        while cursor < payload.len() {
            // Fast-skip contiguous PADDING (0x00) bytes.
            if payload[cursor] == 0x00 {
                cursor += 1;
                while cursor < payload.len() && payload[cursor] == 0x00 {
                    cursor += 1;
                }
                continue;
            }
            let Some((frame_type, next)) = read_varint(&payload[cursor..]) else {
                return false;
            };
            cursor += next;
            match frame_type {
                // PADDING (varint-encoded 0x00) or PING (0x01)
                0x00 | 0x01 => {}
                // ACK (0x02) or ACK_ECN (0x03) — RFC 9000 §19.3
                0x02 | 0x03 => {
                    let Some((_largest_ack, n1)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n1;
                    let Some((_ack_delay, n2)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n2;
                    let Some((range_count, n3)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n3;
                    let Some((_first_range, n4)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n4;
                    // Each ACK range takes at least 2 bytes, bounding the loop strictly by payload.len().
                    if range_count > (payload.len() - cursor) as u64 {
                        return false;
                    }
                    for _ in 0..range_count {
                        let Some((_gap, ng)) = read_varint(&payload[cursor..]) else {
                            return false;
                        };
                        cursor += ng;
                        let Some((_ack_len, nl)) = read_varint(&payload[cursor..]) else {
                            return false;
                        };
                        cursor += nl;
                    }
                    if frame_type == 0x03 {
                        for _ in 0..3 {
                            let Some((_ecn, ne)) = read_varint(&payload[cursor..]) else {
                                return false;
                            };
                            cursor += ne;
                        }
                    }
                }
                // CRYPTO (0x06) — RFC 9000 §19.6
                0x06 => {
                    let Some((offset_u64, n1)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n1;
                    let Some((len_u64, n2)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n2;
                    let Ok(data_len) = usize::try_from(len_u64) else {
                        return false;
                    };
                    let Some(frame_end) = cursor.checked_add(data_len) else {
                        return false;
                    };
                    if frame_end > payload.len() {
                        return false;
                    }
                    let data = &payload[cursor..frame_end];
                    cursor = frame_end;
                    if !self.insert_crypto_segment(offset_u64, data) {
                        return false;
                    }
                }
                // CONNECTION_CLOSE (transport 0x1c, application 0x1d) — RFC 9000 §19.19
                0x1c | 0x1d => {
                    let Some((_err_code, n1)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n1;
                    if frame_type == 0x1c {
                        let Some((_trig_frame, nt)) = read_varint(&payload[cursor..]) else {
                            return false;
                        };
                        cursor += nt;
                    }
                    let Some((reason_len_u64, n2)) = read_varint(&payload[cursor..]) else {
                        return false;
                    };
                    cursor += n2;
                    let Ok(reason_len) = usize::try_from(reason_len_u64) else {
                        return false;
                    };
                    let Some(end) = cursor.checked_add(reason_len) else {
                        return false;
                    };
                    if end > payload.len() {
                        return false;
                    }
                    cursor = end;
                }
                // Any other frame type is prohibited in QUIC Initial packets (RFC 9000 §12.4 Table 3).
                _ => return false,
            }
        }
        true
    }

    fn insert_crypto_segment(&mut self, offset_u64: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let Ok(offset) = usize::try_from(offset_u64) else {
            self.failed = true;
            return false;
        };
        let Some(end) = offset.checked_add(data.len()) else {
            self.failed = true;
            return false;
        };
        if end > MAX_QUIC_CRYPTO_BYTES {
            self.failed = true;
            return false;
        }

        // RFC 9000 §2.2: Any overlapping CRYPTO stream range must match byte-for-byte
        // against both the already-assembled contiguous prefix and buffered out-of-order chunks.
        let contig_len = self.buf.len();
        if offset < contig_len {
            let ov_end = end.min(contig_len);
            if self.buf[offset..ov_end] != data[..ov_end - offset] {
                self.failed = true;
                return false;
            }
        }
        for (c_off, c_data) in &self.ooo_chunks {
            let c_end = *c_off + c_data.len();
            let ov_start = offset.max(*c_off);
            let ov_end = end.min(c_end);
            if ov_start < ov_end
                && data[ov_start - offset..ov_end - offset]
                    != c_data[ov_start - *c_off..ov_end - *c_off]
            {
                self.failed = true;
                return false;
            }
        }

        if offset <= contig_len {
            if end > contig_len {
                self.buf.extend_from_slice(&data[contig_len - offset..]);
            }
            // Promote any out-of-order chunks that now overlap or adjoin the contiguous prefix.
            while self
                .ooo_chunks
                .first()
                .is_some_and(|(c_off, _)| *c_off <= self.buf.len())
            {
                let (c_off, c_data) = self.ooo_chunks.remove(0);
                self.ooo_bytes = self.ooo_bytes.saturating_sub(c_data.len());
                let c_end = c_off + c_data.len();
                if c_end > self.buf.len() {
                    let cur_len = self.buf.len();
                    self.buf.extend_from_slice(&c_data[cur_len - c_off..]);
                }
            }
        } else {
            if self
                .ooo_chunks
                .iter()
                .any(|(c_off, c_data)| *c_off <= offset && end <= *c_off + c_data.len())
            {
                return true;
            }
            if self.ooo_chunks.len() >= 32
                || self.ooo_bytes.saturating_add(data.len()) > MAX_QUIC_CRYPTO_BYTES
            {
                self.failed = true;
                return false;
            }
            let pos = self
                .ooo_chunks
                .partition_point(|(existing_off, _)| *existing_off <= offset);
            self.ooo_chunks.insert(pos, (offset, data.to_vec()));
            self.ooo_bytes += data.len();
        }
        true
    }

    fn contiguous_len(&self) -> usize {
        self.buf.len()
    }

    fn try_parse_assembled_hello(&self) -> Option<QuicInspectResult> {
        let avail = self.contiguous_len();
        if avail < 4 {
            return None;
        }
        // Raw TLS Handshake message in QUIC CRYPTO starts directly with HandshakeType::client_hello (0x01)
        // followed by a 24-bit big-endian length (no 5-byte TLS record layer header).
        if self.buf[0] != 0x01 {
            return Some(QuicInspectResult::NotQuicInitial);
        }
        let body_len = u32::from_be_bytes([0, self.buf[1], self.buf[2], self.buf[3]]) as usize;
        let total_len = 4usize.saturating_add(body_len);
        if !(39..=MAX_QUIC_CRYPTO_BYTES).contains(&total_len) {
            return Some(QuicInspectResult::NotQuicInitial);
        }
        if avail < total_len {
            return None;
        }
        match crate::stream::parse_client_hello(&self.buf[..total_len]) {
            Ok(Some(sni)) => Some(QuicInspectResult::Sni(sni)),
            Ok(None) => Some(QuicInspectResult::NoSni),
            Err(_) => Some(QuicInspectResult::NotQuicInitial),
        }
    }
}

struct ParsedInitialHeader<'a> {
    version: QuicVersion,
    dcid: &'a [u8],
    pn_offset: usize,
    packet_len: usize,
}

fn parse_zero_rtt_or_handshake_header(buf: &[u8]) -> Option<(&[u8], usize)> {
    if buf.len() < 7 || (buf[0] & 0x80) == 0 {
        return None;
    }
    let dcid_len = usize::from(buf[5]);
    if dcid_len > MAX_CID_LEN {
        return None;
    }
    let dcid_end = 6usize.checked_add(dcid_len)?;
    let dcid = buf.get(6..dcid_end)?;

    let scid_len = usize::from(*buf.get(dcid_end)?);
    if scid_len > MAX_CID_LEN {
        return None;
    }
    let after_scid = dcid_end.checked_add(1)?.checked_add(scid_len)?;
    if after_scid > buf.len() {
        return None;
    }

    let (rem_len_u64, len_varint_bytes) = read_varint(buf.get(after_scid..)?)?;
    let rem_len = usize::try_from(rem_len_u64).ok()?;
    if rem_len < 1 {
        return None;
    }
    let hdr_after_len = after_scid.checked_add(len_varint_bytes)?;
    let packet_total_len = hdr_after_len.checked_add(rem_len)?;
    if packet_total_len > buf.len() {
        return None;
    }
    Some((dcid, packet_total_len))
}

fn parse_initial_header(buf: &[u8]) -> Option<ParsedInitialHeader<'_>> {
    if buf.len() < 7 {
        return None;
    }
    let first = buf[0];
    // Long Header Form (0x80) + Fixed Bit (0x40) must both be 1.
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let long_type = (first & 0x30) >> 4;
    let wire_version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let version = QuicVersion::from_wire(wire_version, long_type)?;

    let dcid_len = usize::from(buf[5]);
    if dcid_len > MAX_CID_LEN {
        return None;
    }
    let mut cursor = 6usize;
    let dcid_end = cursor.checked_add(dcid_len)?;
    let dcid = buf.get(cursor..dcid_end)?;
    cursor = dcid_end;

    let scid_len = usize::from(*buf.get(cursor)?);
    if scid_len > MAX_CID_LEN {
        return None;
    }
    cursor = cursor.checked_add(1)?.checked_add(scid_len)?;
    if cursor > buf.len() {
        return None;
    }

    let (token_len_u64, tok_varint_bytes) = read_varint(buf.get(cursor..)?)?;
    cursor = cursor.checked_add(tok_varint_bytes)?;
    let token_len = usize::try_from(token_len_u64).ok()?;
    cursor = cursor.checked_add(token_len)?;
    if cursor > buf.len() {
        return None;
    }

    let (rem_len_u64, len_varint_bytes) = read_varint(buf.get(cursor..)?)?;
    let pn_offset = cursor.checked_add(len_varint_bytes)?;
    let rem_len = usize::try_from(rem_len_u64).ok()?;
    let packet_len = pn_offset.checked_add(rem_len)?;
    if packet_len > buf.len() {
        return None;
    }
    // Header protection sample starts at pn_offset + 4 and requires 16 bytes.
    if pn_offset.checked_add(4 + HP_SAMPLE_LEN)? > packet_len {
        return None;
    }

    Some(ParsedInitialHeader {
        version,
        dcid,
        pn_offset,
        packet_len,
    })
}

/// Decodes a QUIC variable-length integer (RFC 9000 §16), returning `(value, bytes_consumed)`.
pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let bytes = buf.get(..len)?;
    let mut val = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Reconstructs a full 62-bit QUIC packet number from a truncated wire value (RFC 9000 Appendix A.3).
fn decode_packet_number(largest_pn: Option<u64>, truncated_pn: u64, pn_nbits: usize) -> u64 {
    let Some(largest) = largest_pn else {
        return truncated_pn;
    };
    let expected_pn = largest.saturating_add(1);
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate_pn = (expected_pn & !pn_mask) | truncated_pn;
    if candidate_pn.saturating_add(pn_hwin) <= expected_pn
        && candidate_pn < (1u64 << 62).saturating_sub(pn_win)
    {
        candidate_pn + pn_win
    } else if candidate_pn > expected_pn.saturating_add(pn_hwin) && candidate_pn >= pn_win {
        candidate_pn - pn_win
    } else {
        candidate_pn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        let cleaned: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(cleaned.len() % 2, 0, "hex string must have even length");
        cleaned
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn write_varint(val: u64, out: &mut Vec<u8>) {
        if val < 64 {
            out.push(val as u8);
        } else if val < 16_384 {
            out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
        } else if val < 1_073_741_824 {
            out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
        } else {
            out.extend_from_slice(&(val | 0xc000_0000_0000_0000).to_be_bytes());
        }
    }

    fn build_tls_client_hello(sni: Option<&str>, extra_pad_extension_len: usize) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let list_len = (3 + host_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(host_bytes);
        }
        // supported_versions (TLS 1.3)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        if extra_pad_extension_len > 0 {
            // TLS padding extension (0x0015) simulating large PQ X25519MLKEM768 key_share
            exts.extend_from_slice(&0x0015u16.to_be_bytes());
            exts.extend_from_slice(&(extra_pad_extension_len as u16).to_be_bytes());
            exts.resize(exts.len() + extra_pad_extension_len, 0x42);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // legacy_session_id length = 0 (QUIC TLS 1.3)
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        body.push(1); // legacy_compression_methods len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // HandshakeType::client_hello
        let len_be = (body.len() as u32).to_be_bytes();
        hs.extend_from_slice(&len_be[1..4]);
        hs.extend_from_slice(&body);
        hs
    }

    fn encrypt_client_initial(
        version: u32,
        dcid: &[u8],
        pn: u32,
        frames_plaintext: &[u8],
        min_datagram_size: usize,
    ) -> Vec<u8> {
        let qv = match version {
            QUIC_V1_VERSION => QuicVersion::V1,
            QUIC_V2_VERSION => QuicVersion::V2,
            _ => panic!("unsupported test QUIC version"),
        };
        let keys = derive_client_initial_keys(qv, dcid).unwrap();
        let first_byte_unprotected: u8 = match qv {
            QuicVersion::V1 => 0xc3, // Long Header + Fixed + Initial(00) + 4B PN (0x03)
            QuicVersion::V2 => 0xd3, // Long Header + Fixed + Initial(01) + 4B PN (0x03)
        };

        let mut payload = frames_plaintext.to_vec();
        // Ensure at least 20 bytes of PN(4) + ciphertext + tag(16) and optional 1200B padding
        let overhead_est = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + 4 + AES_GCM_TAG_LEN;
        if payload.len() + overhead_est < min_datagram_size {
            payload.resize(min_datagram_size - overhead_est, 0x00);
        }

        let rem_len = 4 + payload.len() + AES_GCM_TAG_LEN;
        let mut header = Vec::new();
        header.push(first_byte_unprotected);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // SCID len = 0
        header.push(0); // Token len = 0
        write_varint(rem_len as u64, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn.to_be_bytes());

        let mut nonce = keys.iv;
        let pn_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }

        let mut ciphertext = payload;
        keys.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header),
                &mut ciphertext,
            )
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);
        let sample = &packet[pn_offset + 4..pn_offset + 4 + HP_SAMPLE_LEN];
        let mask = keys.hp.new_mask(sample).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn rfc9001_appendix_a1_a2_official_client_initial_vector() {
        // Verbatim protected Client Initial packet from RFC 9001 Appendix A.2 (SNI = "example.com").
        let packet = decode_hex(
            "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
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
             e221af44860018ab0856972e194cd934",
        );
        assert_eq!(packet.len(), 1200);
        assert_eq!(
            inspect_initial(&packet),
            QuicInspectResult::Sni("example.com".to_owned())
        );

        // Corrupting a ciphertext byte must fail AEAD authentication and return NotQuicInitial.
        let mut corrupted = packet.clone();
        corrupted[500] ^= 0xff;
        assert_eq!(
            inspect_initial(&corrupted),
            QuicInspectResult::NotQuicInitial
        );
    }

    #[test]
    fn rfc9369_appendix_a2_official_quic_v2_client_initial_vector() {
        // Verbatim protected QUIC v2 Client Initial packet from RFC 9369 Appendix A.2 (SNI = "example.com").
        let packet = decode_hex(
            "d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485
             dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04
             9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d
             250f2c4f0e0202b70785b7946e992e58 a59ac52dea6774d4f03b55545243cf1a
             12834e3f249a78d395e0d18f4d766004 f1a2674802a747eaa901c3f10cda5500
             cb9122faa9f1df66c392079a1b40f0de 1c6054196a11cbea40afb6ef5253cd68
             18f6625efce3b6def6ba7e4b37a40f77 32e093daa7d52190935b8da58976ff33
             12ae50b187c1433c0f028edcc4c2838b 6a9bfc226ca4b4530e7a4ccee1bfa2a3
             d396ae5a3fb512384b2fdd851f784a65 e03f2c4fbe11a53c7777c023462239dd
             6f7521a3f6c7d5dd3ec9b3f233773d4b 46d23cc375eb198c63301c21801f6520
             bcfb7966fc49b393f0061d974a2706df 8c4a9449f11d7f3d2dcbb90c6b877045
             636e7c0c0fe4eb0f697545460c806910 d2c355f1d253bc9d2452aaa549e27a1f
             ac7cf4ed77f322e8fa894b6a83810a34 b361901751a6f5eb65a0326e07de7c12
             16ccce2d0193f958bb3850a833f7ae43 2b65bc5a53975c155aa4bcb4f7b2c4e5
             4df16efaf6ddea94e2c50b4cd1dfe060 17e0e9d02900cffe1935e0491d77ffb4
             fdf85290fdd893d577b1131a610ef6a5 c32b2ee0293617a37cbb08b847741c3b
             8017c25ca9052ca1079d8b78aebd4787 6d330a30f6a8c6d61dd1ab5589329de7
             14d19d61370f8149748c72f132f0fc99 f34d766c6938597040d8f9e2bb522ff9
             9c63a344d6a2ae8aa8e51b7b90a4a806 105fcbca31506c446151adfeceb51b91
             abfe43960977c87471cf9ad4074d30e1 0d6a7f03c63bd5d4317f68ff325ba3bd
             80bf4dc8b52a0ba031758022eb025cdd 770b44d6d6cf0670f4e990b22347a7db
             848265e3e5eb72dfe8299ad7481a4083 22cac55786e52f633b2fb6b614eaed18
             d703dd84045a274ae8bfa73379661388 d6991fe39b0d93debb41700b41f90a15
             c4d526250235ddcd6776fc77bc97e7a4 17ebcb31600d01e57f32162a8560cacc
             7e27a096d37a1a86952ec71bd89a3e9a 30a2a26162984d7740f81193e8238e61
             f6b5b984d4d3dfa033c1bb7e4f0037fe bf406d91c0dccf32acf423cfa1e70710
             10d3f270121b493ce85054ef58bada42 310138fe081adb04e2bd901f2f13458b
             3d6758158197107c14ebb193230cd115 7380aa79cae1374a7c1e5bbcb80ee23e
             06ebfde206bfb0fcbc0edc4ebec30966 1bdd908d532eb0c6adc38b7ca7331dce
             8dfce39ab71e7c32d318d136b6100671 a1ae6a6600e3899f31f0eed19e3417d1
             34b90c9058f8632c798d4490da498730 7cba922d61c39805d072b589bd52fdf1
             e86215c2d54e6670e07383a27bbffb5a ddf47d66aa85a0c6f9f32e59d85a44dd
             5d3b22dc2be80919b490437ae4f36a0a e55edf1d0b5cb4e9a3ecabee93dfc6e3
             8d209d0fa6536d27a5d6fbb17641cde2 7525d61093f1b28072d111b2b4ae5f89
             d5974ee12e5cf7d5da4d6a31123041f3 3e61407e76cffcdcfd7e19ba58cf4b53
             6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19
             9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b
             a18b2faa745b6fe189cf772a9f84cbfc",
        );
        assert_eq!(packet.len(), 1200);
        assert_eq!(
            inspect_initial(&packet),
            QuicInspectResult::Sni("example.com".to_owned())
        );
    }

    #[test]
    fn fragmented_pq_client_hello_out_of_order_coalesced_and_no_sni() {
        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        // ~2400-byte PQ-sized ClientHello split across 3 QUIC Initial datagrams
        let hello = build_tls_client_hello(Some("PQ.Hy2.Example.COM."), 2300);
        assert!(hello.len() > 2350);

        let chunk0 = &hello[..900];
        let chunk1 = &hello[900..1800];
        let chunk2 = &hello[1800..];

        let make_crypto_frame = |offset: usize, data: &[u8], with_ping_and_ack: bool| {
            let mut f = Vec::new();
            if with_ping_and_ack {
                f.push(0x01); // PING
                f.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00]); // minimal ACK
            }
            f.push(0x06); // CRYPTO
            write_varint(offset as u64, &mut f);
            write_varint(data.len() as u64, &mut f);
            f.extend_from_slice(data);
            f
        };

        let pkt0 = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            0,
            &make_crypto_frame(0, chunk0, true),
            1200,
        );
        let pkt1 = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            1,
            &make_crypto_frame(900, chunk1, false),
            1200,
        );
        let pkt2 = encrypt_client_initial(
            QUIC_V2_VERSION,
            &dcid,
            2,
            &make_crypto_frame(1800, chunk2, false),
            1200,
        );
        let pkt2_v1 = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            2,
            &make_crypto_frame(1800, chunk2, false),
            1200,
        );

        // 1. In-order 3-packet reassembly
        let mut r = QuicCryptoReassembler::new();
        assert_eq!(r.push_datagram(&pkt0), QuicInspectResult::Incomplete);
        assert_eq!(r.push_datagram(&pkt1), QuicInspectResult::Incomplete);
        assert_eq!(
            r.push_datagram(&pkt2_v1),
            QuicInspectResult::Sni("pq.hy2.example.com".to_owned())
        );

        // 2. Out-of-order arrival (pkt2 -> pkt0 -> pkt1) + coalesced trailing 0-RTT packet!
        let mut coalesced_pkt1 = pkt1.clone();
        // Append a synthetic QUIC v1 0-RTT Long Header (0xd0 + version 1 + ...)
        coalesced_pkt1.extend_from_slice(&[0xd3, 0x00, 0x00, 0x00, 0x01, 0x08]);
        coalesced_pkt1.extend_from_slice(&dcid);
        coalesced_pkt1.extend_from_slice(&[0x00, 0x18]);
        coalesced_pkt1.extend_from_slice(&[0xee; 24]);
        assert!(is_quic_zero_rtt_datagram(&coalesced_pkt1[pkt1.len()..]));

        let mut r_ooo = QuicCryptoReassembler::new();
        assert_eq!(r_ooo.push_datagram(&pkt2_v1), QuicInspectResult::Incomplete);
        assert_eq!(r_ooo.push_datagram(&pkt0), QuicInspectResult::Incomplete);
        assert_eq!(
            r_ooo.push_datagram(&coalesced_pkt1),
            QuicInspectResult::Sni("pq.hy2.example.com".to_owned())
        );
        let _ = pkt2;

        // 3. NoSni ClientHello in QUIC v2
        let no_sni_hello = build_tls_client_hello(None, 0);
        let no_sni_pkt = encrypt_client_initial(
            QUIC_V2_VERSION,
            &dcid,
            7,
            &make_crypto_frame(0, &no_sni_hello, false),
            1200,
        );
        assert_eq!(inspect_initial(&no_sni_pkt), QuicInspectResult::NoSni);

        // 4. Hardening invariants:
        //    - Undersized (< 1200B, RFC 9000 §14.1) Client Initial datagram is rejected.
        let undersized = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            0,
            &make_crypto_frame(0, &no_sni_hello, false),
            400,
        );
        assert!(undersized.len() < MIN_CLIENT_INITIAL_DATAGRAM_BYTES);
        assert_eq!(
            inspect_initial(&undersized),
            QuicInspectResult::NotQuicInitial
        );

        //    - Cross-connection version/DCID splicing across fragments is rejected.
        let mut r_splice = QuicCryptoReassembler::new();
        assert_eq!(r_splice.push_datagram(&pkt0), QuicInspectResult::Incomplete);
        assert_eq!(
            r_splice.push_datagram(&pkt2),
            QuicInspectResult::NotQuicInitial
        );

        //    - High-offset 1-byte CRYPTO frame does not pre-allocate 16 KiB in `buf`, and
        //      frames exceeding MAX_QUIC_CRYPTO_BYTES are rejected cleanly.
        let mut r_sparse = QuicCryptoReassembler::new();
        let high_off_pkt = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            0,
            &make_crypto_frame(MAX_QUIC_CRYPTO_BYTES - 1, b"Z", false),
            1200,
        );
        assert_eq!(
            r_sparse.push_datagram(&high_off_pkt),
            QuicInspectResult::Incomplete
        );
        assert_eq!(r_sparse.buf.capacity(), 0);

        let over_cap_pkt = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            0,
            &make_crypto_frame(MAX_QUIC_CRYPTO_BYTES - 2, b"ABCD", false),
            1200,
        );
        assert_eq!(
            inspect_initial(&over_cap_pkt),
            QuicInspectResult::NotQuicInitial
        );

        //    - Greased fixed-bit (RFC 9287) 0-RTT datagram is recognized.
        let mut greased_0rtt = vec![0x93, 0x00, 0x00, 0x00, 0x01, 0x08];
        greased_0rtt.extend_from_slice(&dcid);
        greased_0rtt.resize(32, 0xaa);
        assert!(is_quic_zero_rtt_datagram(&greased_0rtt));
        assert!(is_quic_long_header_non_initial(&greased_0rtt));
    }

    #[test]
    fn non_quic_and_adversarial_inputs_never_panic() {
        // Empty, short, DNS, WireGuard handshake initiation, Version Negotiation, Retry, random
        let cases: &[&[u8]] = &[
            b"",
            b"\xc0",
            b"\xc0\x00\x00\x00\x01",
            b"\x01\x00\x00\x00wireguard-initiation-packet-payload",
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
            // Version Negotiation (version == 0)
            b"\xc0\x00\x00\x00\x00\x08\x83\x94\xc8\xf0\x3e\x51\x57\x08\x00\x00\x00\x00\x01",
            // RFC 9001 A.4 Retry packet (type 0x03 in v1 -> not Initial)
            &[
                0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
                0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82,
                0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
            ],
        ];
        for &case in cases {
            assert_eq!(inspect_initial(case), QuicInspectResult::NotQuicInitial);
        }

        // Deterministic PRNG fuzz over 512 mutated / arbitrary headers and lengths (0..2048B)
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u8 = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed & 0xff) as u8
        };
        for len in (0..2048).step_by(4) {
            let mut buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            if len >= 5 && (len % 8 == 0) {
                // Force Long Header + v1/v2 magic to exercise varint/CID/HP bounds checks!
                buf[0] = if len % 16 == 0 { 0xc0 } else { 0xd0 };
                let ver = if len % 16 == 0 {
                    QUIC_V1_VERSION
                } else {
                    QUIC_V2_VERSION
                };
                buf[1..5].copy_from_slice(&ver.to_be_bytes());
            }
            let res = inspect_initial(&buf);
            assert_eq!(res, QuicInspectResult::NotQuicInitial);
        }
    }

    #[test]
    fn conflicting_overlapping_crypto_frames_are_rejected_while_identical_overlaps_succeed() {
        let dcid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let hello = build_tls_client_hello(Some("internal.example.com"), 0);
        let sni_needle = b"internal.example.com";
        let sni_offset = hello
            .windows(sni_needle.len())
            .position(|w| w == sni_needle)
            .expect("SNI present in ClientHello");

        let append_crypto_frame = |out: &mut Vec<u8>, offset: usize, data: &[u8]| {
            out.push(0x06); // CRYPTO
            write_varint(offset as u64, out);
            write_varint(data.len() as u64, out);
            out.extend_from_slice(data);
        };

        // 1) H-02 exploit vector: two conflicting CRYPTO frames in a single Initial packet
        //    (frame 1 = "internal.example.com", frame 2 overwrites SNI with "public00.example.com").
        let mut conflicting_frames = Vec::new();
        append_crypto_frame(&mut conflicting_frames, 0, &hello);
        append_crypto_frame(&mut conflicting_frames, sni_offset, b"public00.example.com");
        let attack_pkt = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            0,
            &conflicting_frames,
            MIN_CLIENT_INITIAL_DATAGRAM_BYTES,
        );
        assert_eq!(
            inspect_initial(&attack_pkt),
            QuicInspectResult::NotQuicInitial,
            "conflicting overlapping CRYPTO frames in Initial packet must be rejected"
        );

        // 2) Out-of-order conflicting CRYPTO chunks in `ooo_chunks` must also be rejected.
        let mut ooo_conflict = QuicCryptoReassembler::new();
        let mut f_hi1 = Vec::new();
        append_crypto_frame(&mut f_hi1, sni_offset, &hello[sni_offset..]);
        let pkt_hi1 = encrypt_client_initial(QUIC_V1_VERSION, &dcid, 0, &f_hi1, 1200);
        assert_eq!(
            ooo_conflict.push_datagram(&pkt_hi1),
            QuicInspectResult::Incomplete
        );

        let mut f_hi2 = Vec::new();
        append_crypto_frame(&mut f_hi2, sni_offset, b"public00.example.com");
        let pkt_hi2 = encrypt_client_initial(QUIC_V1_VERSION, &dcid, 1, &f_hi2, 1200);
        assert_eq!(
            ooo_conflict.push_datagram(&pkt_hi2),
            QuicInspectResult::NotQuicInitial,
            "conflicting overlap against buffered out-of-order CRYPTO chunk must be rejected"
        );

        // 3) Legitimate retransmission overlap with identical bytes (both in-order and OOO) succeeds.
        let mut identical_frames = Vec::new();
        append_crypto_frame(&mut identical_frames, 0, &hello[..40]);
        append_crypto_frame(&mut identical_frames, 20, &hello[20..]);
        append_crypto_frame(&mut identical_frames, sni_offset, sni_needle);
        let legit_overlap_pkt = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid,
            0,
            &identical_frames,
            MIN_CLIENT_INITIAL_DATAGRAM_BYTES,
        );
        assert_eq!(
            inspect_initial(&legit_overlap_pkt),
            QuicInspectResult::Sni("internal.example.com".to_owned())
        );

        let mut ooo_legit = QuicCryptoReassembler::new();
        let mut ooo_f1 = Vec::new();
        append_crypto_frame(&mut ooo_f1, 24, &hello[24..]);
        let mut ooo_f2 = Vec::new();
        append_crypto_frame(&mut ooo_f2, 16, &hello[16..48]);
        let mut ooo_f0 = Vec::new();
        append_crypto_frame(&mut ooo_f0, 0, &hello[..32]);
        assert_eq!(
            ooo_legit.push_datagram(&encrypt_client_initial(
                QUIC_V1_VERSION,
                &dcid,
                0,
                &ooo_f1,
                1200
            )),
            QuicInspectResult::Incomplete
        );
        assert_eq!(
            ooo_legit.push_datagram(&encrypt_client_initial(
                QUIC_V1_VERSION,
                &dcid,
                1,
                &ooo_f2,
                1200
            )),
            QuicInspectResult::Incomplete
        );
        assert_eq!(
            ooo_legit.push_datagram(&encrypt_client_initial(
                QUIC_V1_VERSION,
                &dcid,
                2,
                &ooo_f0,
                1200
            )),
            QuicInspectResult::Sni("internal.example.com".to_owned())
        );
    }

    #[test]
    fn coalesced_second_initial_with_different_dcid_or_bad_tag_returns_not_quic_initial() {
        let dcid_a = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
        let dcid_b = [0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8];

        // First Initial packet: DCID=A with PING only (unpadded so a second Initial fits in 1200B+).
        let init_a_ping = encrypt_client_initial(QUIC_V1_VERSION, &dcid_a, 0, &[0x01], 64);

        // Second Initial packet: DCID=B carrying a complete ClientHello for forbidden.example.com.
        let forbidden_hello = build_tls_client_hello(Some("forbidden.example.com"), 0);
        let mut forbidden_frame = vec![0x06];
        write_varint(0, &mut forbidden_frame);
        write_varint(forbidden_hello.len() as u64, &mut forbidden_frame);
        forbidden_frame.extend_from_slice(&forbidden_hello);
        let init_b = encrypt_client_initial(QUIC_V1_VERSION, &dcid_b, 0, &forbidden_frame, 1200);

        let mut coalesced = init_a_ping.clone();
        coalesced.extend_from_slice(&init_b);
        assert!(coalesced.len() >= MIN_CLIENT_INITIAL_DATAGRAM_BYTES);

        let mut reassembler = QuicCryptoReassembler::new();
        assert_eq!(
            reassembler.push_datagram(&coalesced),
            QuicInspectResult::NotQuicInitial,
            "H-03 regression: coalesced [Initial(DCID=A, PING), Initial(DCID=B, ...)] must return NotQuicInitial"
        );

        // Even if Initial #1 (DCID=A) already had a complete ClientHello, a smuggled second Initial
        // with DCID=B or a corrupt AEAD tag must also fail inspection.
        let allowed_hello = build_tls_client_hello(Some("allowed.example.com"), 0);
        let mut allowed_frame = vec![0x06];
        write_varint(0, &mut allowed_frame);
        write_varint(allowed_hello.len() as u64, &mut allowed_frame);
        allowed_frame.extend_from_slice(&allowed_hello);
        let init_a_full = encrypt_client_initial(QUIC_V1_VERSION, &dcid_a, 0, &allowed_frame, 300);

        let mut coalesced_full = init_a_full;
        coalesced_full.extend_from_slice(&init_b);
        assert_eq!(
            inspect_initial(&coalesced_full),
            QuicInspectResult::NotQuicInitial
        );

        // Same DCID=A second Initial with corrupted ciphertext must also return NotQuicInitial.
        let mut init_a_corrupt =
            encrypt_client_initial(QUIC_V1_VERSION, &dcid_a, 1, &allowed_frame, 1200);
        let last = init_a_corrupt.len() - 1;
        init_a_corrupt[last] ^= 0xff;
        let mut coalesced_corrupt = init_a_ping;
        coalesced_corrupt.extend_from_slice(&init_a_corrupt);
        assert_eq!(
            inspect_initial(&coalesced_corrupt),
            QuicInspectResult::NotQuicInitial
        );
    }

    #[test]
    fn coalesced_middle_zero_rtt_cannot_smuggle_trailing_initial_or_mismatched_dcid() {
        let dcid_a = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
        let dcid_b = [0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8];

        let hello = build_tls_client_hello(Some("coalesced-valid.example.com"), 200);
        let split = hello.len() / 2;
        let make_crypto = |offset: usize, chunk: &[u8]| {
            let mut f = vec![0x06];
            write_varint(offset as u64, &mut f);
            write_varint(chunk.len() as u64, &mut f);
            f.extend_from_slice(chunk);
            f
        };
        let make_v1_zero_rtt = |dcid: &[u8], payload_len: usize| {
            let mut pkt = vec![0xd3]; // Long Header + Fixed + 0-RTT(0b01)
            pkt.extend_from_slice(&QUIC_V1_VERSION.to_be_bytes());
            pkt.push(dcid.len() as u8);
            pkt.extend_from_slice(dcid);
            pkt.push(0); // scid_len = 0
            write_varint(payload_len as u64, &mut pkt);
            pkt.resize(pkt.len() + payload_len, 0xee);
            pkt
        };

        let init_a_part1 = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid_a,
            0,
            &make_crypto(0, &hello[..split]),
            400,
        );
        let init_a_part2 = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid_a,
            1,
            &make_crypto(split, &hello[split..]),
            900,
        );

        let smuggled_hello = build_tls_client_hello(Some("smuggled.example.com"), 0);
        let init_b_smuggled = encrypt_client_initial(
            QUIC_V1_VERSION,
            &dcid_b,
            0,
            &make_crypto(0, &smuggled_hello),
            900,
        );

        // 1. [Initial(DCID=A, part 1), 0-RTT(DCID=A, dummy bytes), Initial(DCID=B, smuggled)] -> NotQuicInitial!
        let mut smuggle_dcid_b = init_a_part1.clone();
        smuggle_dcid_b.extend_from_slice(&make_v1_zero_rtt(&dcid_a, 32));
        smuggle_dcid_b.extend_from_slice(&init_b_smuggled);
        assert!(smuggle_dcid_b.len() >= MIN_CLIENT_INITIAL_DATAGRAM_BYTES);
        assert_eq!(
            inspect_initial(&smuggle_dcid_b),
            QuicInspectResult::NotQuicInitial,
            "H-03: middle 0-RTT packet must not skip inspection of trailing coalesced Initial(DCID=B)"
        );

        // 1b. [Initial(DCID=A, part 1), 0-RTT(DCID=A, dummy bytes), Initial(DCID=A, bad AEAD)] -> NotQuicInitial!
        let mut init_a_bad_aead = init_a_part2.clone();
        let last_idx = init_a_bad_aead.len() - 1;
        init_a_bad_aead[last_idx] ^= 0xff;
        let mut smuggle_bad_aead = init_a_part1.clone();
        smuggle_bad_aead.extend_from_slice(&make_v1_zero_rtt(&dcid_a, 32));
        smuggle_bad_aead.extend_from_slice(&init_a_bad_aead);
        assert_eq!(
            inspect_initial(&smuggle_bad_aead),
            QuicInspectResult::NotQuicInitial,
            "H-03: middle 0-RTT packet must not skip AEAD check on trailing Initial(DCID=A)"
        );

        // 2. [Initial(DCID=A, part 1), 0-RTT(DCID=B, dummy bytes), Initial(DCID=A, part 2)] -> NotQuicInitial!
        let mut mismatched_0rtt = init_a_part1.clone();
        mismatched_0rtt.extend_from_slice(&make_v1_zero_rtt(&dcid_b, 32));
        mismatched_0rtt.extend_from_slice(&init_a_part2);
        assert_eq!(
            inspect_initial(&mismatched_0rtt),
            QuicInspectResult::NotQuicInitial,
            "H-03: coalesced 0-RTT with mismatched DCID=B must be rejected"
        );

        // 3. [Initial(DCID=A, part 1), 0-RTT(DCID=A, valid length), Initial(DCID=A, valid part 2)] -> Sni("...")!
        let mut valid_interleaved = init_a_part1.clone();
        valid_interleaved.extend_from_slice(&make_v1_zero_rtt(&dcid_a, 48));
        valid_interleaved.extend_from_slice(&init_a_part2);
        assert_eq!(
            inspect_initial(&valid_interleaved),
            QuicInspectResult::Sni("coalesced-valid.example.com".to_owned())
        );

        // 4. F3-01: RFC 9287 `grease_quic_bit` (`0x40 == 0`) on coalesced `0-RTT` packets
        //    (`[Initial(0x40=1), 0-RTT(0x40=0)]` and `[Initial(part 1), 0-RTT(0x40=0), Initial(part 2)]`)
        //    must be accepted for both QUIC v1 and QUIC v2, while `Handshake(0x40=0)` is rejected.
        let mut greased_0rtt_v1 = make_v1_zero_rtt(&dcid_a, 48);
        greased_0rtt_v1[0] &= !0x40; // Clear Fixed Bit (0xd3 -> 0x93)
        assert_eq!(greased_0rtt_v1[0] & 0xc0, 0x80);

        let mut valid_greased_interleaved = init_a_part1.clone();
        valid_greased_interleaved.extend_from_slice(&greased_0rtt_v1);
        valid_greased_interleaved.extend_from_slice(&init_a_part2);
        assert_eq!(
            inspect_initial(&valid_greased_interleaved),
            QuicInspectResult::Sni("coalesced-valid.example.com".to_owned()),
            "F3-01: coalesced QUIC v1 0-RTT with RFC 9287 grease_quic_bit (0x40=0) must succeed"
        );

        let v2_full_init =
            encrypt_client_initial(QUIC_V2_VERSION, &dcid_a, 0, &make_crypto(0, &hello), 1200);
        let mut greased_0rtt_v2 = vec![0xa3]; // Long Header (0x80) + Fixed=0 + QUIC v2 0-RTT (0b10 << 4)
        greased_0rtt_v2.extend_from_slice(&QUIC_V2_VERSION.to_be_bytes());
        greased_0rtt_v2.push(dcid_a.len() as u8);
        greased_0rtt_v2.extend_from_slice(&dcid_a);
        greased_0rtt_v2.push(0);
        write_varint(32, &mut greased_0rtt_v2);
        greased_0rtt_v2.resize(greased_0rtt_v2.len() + 32, 0xaa);
        let mut v2_coalesced_greased = v2_full_init;
        v2_coalesced_greased.extend_from_slice(&greased_0rtt_v2);
        assert_eq!(
            inspect_initial(&v2_coalesced_greased),
            QuicInspectResult::Sni("coalesced-valid.example.com".to_owned()),
            "F3-01: coalesced QUIC v2 0-RTT with RFC 9287 grease_quic_bit (0x40=0) must succeed"
        );

        // Handshake (QUIC v1 type 0b10 -> 0xe3, cleared Fixed Bit -> 0xa3) still requires 0x40 != 0.
        let mut bad_greased_handshake = greased_0rtt_v1;
        bad_greased_handshake[0] = 0xa3; // Long Header (0x80) + Fixed=0 + v1 Handshake (0b10 << 4)
        let mut bad_hs_datagram = init_a_part1;
        bad_hs_datagram.extend_from_slice(&bad_greased_handshake);
        bad_hs_datagram.extend_from_slice(&init_a_part2);
        assert_eq!(
            inspect_initial(&bad_hs_datagram),
            QuicInspectResult::NotQuicInitial,
            "F3-01: Handshake packet with cleared Fixed Bit (0x40=0) must be rejected"
        );
    }
}
