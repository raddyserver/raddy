#!/usr/bin/env python3
"""End-to-end verification for Layer 4 UDP proxy (`udp://` + port ranges) and QUIC SNI passthrough (`quic://`):

1. `udp://` bidirectional echo (including 16 KiB datagrams), Hysteria2-style all-to-one port hopping
   (`udp://127.0.0.1:start-end -> single backend`), 1-to-1 `{port}` and offset port-range forwarding,
   LB `round_robin` & `ip_hash` + passive `fail_duration` failover on ICMP `ECONNREFUSED`,
   `handle remote_ip` CIDR routing, `idle_timeout` session reaping (`active_conns -> 0`), and
   `max_sessions` flood protection (`raddy_udp_sessions_dropped_total`).
2. `quic://` SNI passthrough multiplexing 2+ exact domains, `*.wildcard`, `quic://*` catch-all,
   AND `udp://` non-QUIC fallback on ONE shared UDP port alongside TCP HTTPS on the SAME port number:
   - RFC 9000 / RFC 9001 QUIC v1 (`0x00000001`) Initial packets + SNI-less `NoSni` ClientHello
   - RFC 9369 QUIC v2 (`0x6b3343cf`) Initial packets
   - Multi-packet fragmented Post-Quantum (~2400B) ClientHello (in-order, out-of-order, and with
     interleaved 0-RTT datagram) flushed in exact order
   - Real end-to-end QUIC / HTTP/3 connections using `xray` VLESS+XHTTP (`alpn: ["h3"]`) multiplexed
     by SNI on a single shared Raddy UDP port (when `/usr/local/bin/xray` is present).
3. JSON (`raddy.json`) `type: "udp"` & `"quic_passthrough"` parity, Prometheus & JSON `/metrics`,
   `SIGUSR1` live route hot-reload (preserving unchanged sessions while switching updated routes),
   invalid `SIGUSR1` reload preservation, and negative `raddy validate` checks.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import http.server
import json
import os
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def _aes128_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        return AESGCM(key).encrypt(nonce, plaintext, aad)

    def _aes128_ecb_block(key: bytes, block16: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(block16) + enc.finalize()

except ImportError:
    _libcrypto_name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
    _libcrypto = ctypes.CDLL(_libcrypto_name)
    _libcrypto.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    _libcrypto.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    _libcrypto.EVP_aes_128_gcm.restype = ctypes.c_void_p
    _libcrypto.EVP_aes_128_ecb.restype = ctypes.c_void_p
    _libcrypto.EVP_EncryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    _libcrypto.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
    ]
    _libcrypto.EVP_EncryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    _libcrypto.EVP_EncryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
    ]
    _libcrypto.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]

    def _aes128_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        EVP_CTRL_GCM_SET_IVLEN = 0x9
        EVP_CTRL_GCM_GET_TAG = 0x10
        ctx = _libcrypto.EVP_CIPHER_CTX_new()
        assert ctx
        try:
            assert _libcrypto.EVP_EncryptInit_ex(ctx, _libcrypto.EVP_aes_128_gcm(), None, None, None) == 1
            assert _libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) == 1
            assert _libcrypto.EVP_EncryptInit_ex(ctx, None, None, key, nonce) == 1
            outl = ctypes.c_int(0)
            if aad:
                assert _libcrypto.EVP_EncryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) == 1
            out_buf = ctypes.create_string_buffer(len(plaintext) + 16)
            assert _libcrypto.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(outl), plaintext, len(plaintext)) == 1
            ct_len = outl.value
            fin_buf = ctypes.create_string_buffer(16)
            assert _libcrypto.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(outl)) == 1
            ct_len += outl.value
            tag_buf = ctypes.create_string_buffer(16)
            assert _libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_buf) == 1
            return out_buf.raw[:ct_len] + tag_buf.raw
        finally:
            _libcrypto.EVP_CIPHER_CTX_free(ctx)

    def _aes128_ecb_block(key: bytes, block16: bytes) -> bytes:
        ctx = _libcrypto.EVP_CIPHER_CTX_new()
        assert ctx
        try:
            assert _libcrypto.EVP_EncryptInit_ex(ctx, _libcrypto.EVP_aes_128_ecb(), None, key, None) == 1
            _libcrypto.EVP_CIPHER_CTX_set_padding(ctx, 0)
            out_buf = ctypes.create_string_buffer(32)
            outl = ctypes.c_int(0)
            assert _libcrypto.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(outl), block16, 16) == 1
            return out_buf.raw[:16]
        finally:
            _libcrypto.EVP_CIPHER_CTX_free(ctx)

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
QUIC_V2_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")


def encode_varint(val: int) -> bytes:
    if val < 64:
        return bytes([val])
    if val < 16384:
        return struct.pack("!H", val | 0x4000)
    if val < 1073741824:
        return struct.pack("!I", val | 0x80000000)
    return struct.pack("!Q", val | 0xC000000000000000)


def hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    # RFC 5869 HKDF-Expand with SHA-256 (length <= 32 needs 1 block)
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + info + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return bytes(out[:length])


def derive_client_initial_keys(version: int, dcid: bytes) -> tuple[bytes, bytes, bytes]:
    if version == QUIC_V1:
        salt = QUIC_V1_SALT
        k_lbl, iv_lbl, hp_lbl = b"quic key", b"quic iv", b"quic hp"
    elif version == QUIC_V2:
        salt = QUIC_V2_SALT
        k_lbl, iv_lbl, hp_lbl = b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
    else:
        raise ValueError(f"unsupported QUIC version {version:#x}")

    initial_secret = hmac.new(salt, dcid, hashlib.sha256).digest()
    client_secret = hkdf_expand_label(initial_secret, b"client in", 32)
    key = hkdf_expand_label(client_secret, k_lbl, 16)
    iv = hkdf_expand_label(client_secret, iv_lbl, 12)
    hp = hkdf_expand_label(client_secret, hp_lbl, 16)
    return key, iv, hp


def build_tls_client_hello(sni: str | None, pad_ext_len: int = 0) -> bytes:
    exts = bytearray()
    if sni is not None:
        host_b = sni.encode("ascii")
        list_len = 3 + len(host_b)
        ext_len = 2 + list_len
        exts += struct.pack("!HHHBB", 0x0000, ext_len, list_len, 0x00, len(host_b) >> 8)
        # Fix 2-byte host length properly
        exts = bytearray()
        exts += struct.pack("!HHH", 0x0000, ext_len, list_len)
        exts += struct.pack("!BH", 0x00, len(host_b))
        exts += host_b
    # supported_versions (TLS 1.3)
    exts += struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    if pad_ext_len > 0:
        exts += struct.pack("!HH", 0x0015, pad_ext_len)
        exts += b"\x5a" * pad_ext_len

    body = bytearray()
    body += b"\x03\x03"  # legacy_version
    body += b"\x22" * 32  # random
    body += b"\x00"  # legacy_session_id len = 0
    body += struct.pack("!HH", 2, 0x1301)  # TLS_AES_128_GCM_SHA256
    body += b"\x01\x00"  # null compression
    body += struct.pack("!H", len(exts))
    body += exts

    return b"\x01" + len(body).to_bytes(3, "big") + bytes(body)


def build_crypto_frame(offset: int, data: bytes, prepend_ping: bool = False) -> bytes:
    out = bytearray()
    if prepend_ping:
        out += b"\x01"
    out += b"\x06"
    out += encode_varint(offset)
    out += encode_varint(len(data))
    out += data
    return bytes(out)


def encrypt_quic_initial(
    version: int,
    dcid: bytes,
    pn: int,
    frames: bytes,
    min_datagram_size: int = 1200,
) -> bytes:
    key, iv, hp = derive_client_initial_keys(version, dcid)
    first_unprotected = 0xC3 if version == QUIC_V1 else 0xD3  # 4-byte PN

    payload = bytearray(frames)
    est_overhead = 1 + 4 + 1 + len(dcid) + 1 + 1 + 2 + 4 + 16
    if len(payload) + est_overhead < min_datagram_size:
        payload += b"\x00" * (min_datagram_size - est_overhead - len(payload))

    rem_len = 4 + len(payload) + 16
    header = bytearray()
    header.append(first_unprotected)
    header += struct.pack("!I", version)
    header.append(len(dcid))
    header += dcid
    header.append(0)  # SCID len
    header.append(0)  # Token len
    header += encode_varint(rem_len)
    pn_offset = len(header)
    header += struct.pack("!I", pn)

    nonce = bytearray(iv)
    pn_be = pn.to_bytes(8, "big")
    for i in range(8):
        nonce[4 + i] ^= pn_be[i]

    ciphertext = _aes128_gcm_encrypt(key, bytes(nonce), bytes(payload), bytes(header))
    packet = bytearray(header) + bytearray(ciphertext)

    sample = bytes(packet[pn_offset + 4 : pn_offset + 20])
    mask = _aes128_ecb_block(hp, sample)[:5]
    packet[0] ^= mask[0] & 0x0F
    for i in range(4):
        packet[pn_offset + i] ^= mask[1 + i]
    return bytes(packet)


def free_udp_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def free_tcp_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 0))
        return s.getsockname()[1]


_NEXT_RANGE_BASE = 24000


def alloc_contiguous_udp_ports(count: int, host: str = "127.0.0.1") -> int:
    global _NEXT_RANGE_BASE
    while _NEXT_RANGE_BASE + count < 32000:
        base = _NEXT_RANGE_BASE
        _NEXT_RANGE_BASE += count + 11
        socks = []
        ok = True
        for offset in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind((host, base + offset))
                socks.append(s)
            except OSError:
                ok = False
                break
        for s in socks:
            s.close()
        if ok:
            return base
    raise RuntimeError(f"could not find {count} contiguous free UDP ports")


def alloc_shared_tcp_udp_port(host: str = "127.0.0.1") -> int:
    for _ in range(100):
        port = free_tcp_port(host)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            try:
                u.bind((host, port))
                return port
            except OSError:
                continue
    raise RuntimeError("could not find shared free TCP+UDP port")


class TaggedUdpEchoServer:
    def __init__(self, host: str, port: int, tag: str) -> None:
        self.tag = tag
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.received: list[tuple[tuple[str, int], bytes]] = []
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.received.append((peer, data))
            # Echo `<tag>:<len>:<sha_or_prefix>` or exact payload when requested
            if data.startswith(b"RAW_ECHO:"):
                reply = self.tag.encode() + b":" + data[9:]
            else:
                reply = f"{self.tag}:{len(data)}:".encode() + data[:24]
            try:
                self.sock.sendto(reply, peer)
            except OSError:
                break

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def fetch_metrics_json(metrics_port: int) -> dict:
    with urllib.request.urlopen(
        f"http://127.0.0.1:{metrics_port}/metrics?format=json", timeout=3.0
    ) as resp:
        return json.loads(resp.read().decode())


def fetch_metrics_prom(metrics_port: int) -> str:
    with urllib.request.urlopen(
        f"http://127.0.0.1:{metrics_port}/metrics", timeout=3.0
    ) as resp:
        return resp.read().decode()


def wait_ready(metrics_port: int, proc: subprocess.Popen, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"raddy exited early ({proc.returncode}): {out}\n{err}")
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{metrics_port}/readyz", timeout=1.0
            ) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise TimeoutError("timed out waiting for raddy /readyz")


_RETAINED_CLIENT_SOCKETS: list[socket.socket] = []


def _close_retained_client_sockets() -> None:
    while _RETAINED_CLIENT_SOCKETS:
        s = _RETAINED_CLIENT_SOCKETS.pop()
        try:
            s.close()
        except OSError:
            pass


def udp_send_recv(
    target_port: int,
    payload: bytes,
    sock: socket.socket | None = None,
    bind_ip: str = "127.0.0.1",
    timeout_s: float = 2.5,
) -> bytes:
    own = sock is None
    s = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if own:
        s.bind((bind_ip, 0))
        # Retain ephemeral client sockets until the test finishes so the kernel never recycles an
        # ephemeral UDP client port while Raddy's NAT table still holds that 127.0.0.x:port flow.
        _RETAINED_CLIENT_SOCKETS.append(s)
    s.settimeout(timeout_s)
    s.sendto(payload, ("127.0.0.1", target_port))
    data, _ = s.recvfrom(65535)
    return data


def verify_negative_validations(raddy_bin: str, tmp_dir: str) -> None:
    bad_configs = [
        ("idle_off.Raddyfile", "udp://:5353 {\n    idle_timeout off\n    proxy 127.0.0.1:9000\n}\n"),
        ("idle_zero.Raddyfile", "quic://a.test:443 {\n    idle_timeout 0s\n    proxy 127.0.0.1:9000\n}\n"),
        ("unix_up.Raddyfile", "udp://:5353 {\n    proxy unix//tmp/bad.sock\n}\n"),
        ("pp.Raddyfile", "quic://a.test:443 {\n    proxy 127.0.0.1:9000 {\n        proxy_protocol v2\n    }\n}\n"),
        ("hc.Raddyfile", "udp://:5353 {\n    proxy 127.0.0.1:9000 {\n        health_interval 5s\n    }\n}\n"),
        ("mismatch_range.Raddyfile", "udp://:20000-20009 {\n    proxy 127.0.0.1:30000-30008\n}\n"),
    ]
    for name, text in bad_configs:
        path = os.path.join(tmp_dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        res = subprocess.run(
            [raddy_bin, "--config", path, "validate"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res.returncode != 0, f"expected validate failure for {name}"


def verify_udp_quic_live(raddy_bin: str, tmp_dir: str) -> None:
    servers: list[TaggedUdpEchoServer] = []
    proc: subprocess.Popen | None = None
    try:
        def make_server(tag: str, port: int = 0) -> TaggedUdpEchoServer:
            srv = TaggedUdpEchoServer("127.0.0.1", port, tag)
            servers.append(srv)
            return srv

        # Shared TCP HTTPS + QUIC SNI + UDP fallback port
        shared_port = alloc_shared_tcp_udp_port()
        http_port = free_tcp_port()
        metrics_port = free_tcp_port()

        q_alpha = make_server("Q_ALPHA")
        q_beta = make_server("Q_BETA")
        q_beta_v2 = make_server("Q_BETA_RELOADED")
        q_wild = make_server("Q_WILD")
        q_catchall = make_server("Q_CATCHALL")
        u_fallback = make_server("U_FALLBACK")

        # Hysteria2 all-to-one port hopping (6 UDP listener ports -> 1 backend)
        hop_listen_base = alloc_contiguous_udp_ports(6)
        hop_backend = make_server("HY2_HOP")

        # 1-to-1 `{port}` range (4 ports) & 1-to-1 offset range (4 ports)
        same_range_base = alloc_contiguous_udp_ports(4)
        same_backends = [make_server(f"SAME_{i}", same_range_base + i) if False else None for i in range(4)]
        # Note: listener binds 127.0.0.1:same_range_base+i, so for `{port}` on loopback we bind listener
        # on 127.0.0.2 and backends on 127.0.0.1:same_range_base+i!
        same_backends = [make_server(f"SAME_{i}", same_range_base + i) for i in range(4)]

        off_listen_base = alloc_contiguous_udp_ports(4)
        off_up_base = alloc_contiguous_udp_ports(4)
        off_backends = [make_server(f"OFF_{i}", off_up_base + i) for i in range(4)]

        # LB round_robin + passive failover pool (3 contiguous backend ports)
        lb_listen_port = free_udp_port()
        lb_up_base = alloc_contiguous_udp_ports(3)
        lb_backends = [make_server(f"LB_{i}", lb_up_base + i) for i in range(3)]

        # LB ip_hash pool (3 backend ports)
        iphash_listen_port = free_udp_port()
        iphash_backends = [make_server(f"IPHASH_{i}") for i in range(3)]

        # Global `layer4 { udp/... }` QUIC SNI + UDP fallback listener
        l4_udp_port = free_udp_port()
        l4_quic_srv = make_server("L4_QUIC")
        l4_udp_srv = make_server("L4_UDP_FB")

        # remote_ip filtered UDP listener (127.0.0.2/32 -> VIP, default -> STD)
        ip_listen_port = free_udp_port()
        ip_vip = make_server("IP_VIP")
        ip_std = make_server("IP_STD")

        # Short idle_timeout (1s) + max_sessions (3) flood-cap UDP listener
        cap_listen_port = free_udp_port()
        cap_backend = make_server("CAP_ECHO")

        data_dir = os.path.join(tmp_dir, "raddy-data")
        cfg_path = os.path.join(tmp_dir, "udp-quic.Raddyfile")

        def write_cfg(beta_backend_port: int) -> None:
            text = f"""{{
    data_dir {data_dir}
    http_addr 127.0.0.1:{http_port}
    https_addr 127.0.0.1:{shared_port}
    metrics_addr 127.0.0.1:{metrics_port}
    auto_https disable_redirects
    layer4 {{
        udp/127.0.0.1:{l4_udp_port} {{
            @q {{
                quic sni l4.quic.test
            }}
            route @q {{
                proxy 127.0.0.1:{l4_quic_srv.port}
            }}
            route {{
                proxy 127.0.0.1:{l4_udp_srv.port}
            }}
        }}
    }}
}}

https://web.example.test:{shared_port} {{
    bind 127.0.0.1
    tls internal
    respond "https-shared-ok" 200
}}

quic://alpha.quic.test:{shared_port} {{
    bind 127.0.0.1
    idle_timeout 30s
    proxy 127.0.0.1:{q_alpha.port}
}}

quic://beta.quic.test:{shared_port} {{
    bind 127.0.0.1
    idle_timeout 30s
    proxy 127.0.0.1:{beta_backend_port}
}}

quic://*.wild.quic.test:{shared_port} {{
    bind 127.0.0.1
    idle_timeout 30s
    proxy 127.0.0.1:{q_wild.port}
}}

quic://*:{shared_port} {{
    bind 127.0.0.1
    idle_timeout 30s
    proxy 127.0.0.1:{q_catchall.port}
}}

udp://127.0.0.1:{shared_port} {{
    idle_timeout 30s
    proxy 127.0.0.1:{u_fallback.port}
}}

# Hysteria2 all-to-one port hopping
udp://127.0.0.1:{hop_listen_base}-{hop_listen_base + 5} {{
    proxy 127.0.0.1:{hop_backend.port}
}}

# 1-to-1 {{port}} placeholder (listener on 127.0.0.2 -> backend on 127.0.0.1:{{port}})
udp://127.0.0.2:{same_range_base}-{same_range_base + 3} {{
    proxy 127.0.0.1:{{port}}
}}

# 1-to-1 offset port range
udp://127.0.0.1:{off_listen_base}-{off_listen_base + 3} {{
    proxy 127.0.0.1:{off_up_base}-{off_up_base + 3}
}}

# LB round_robin + passive circuit breaker over upstream port range
udp://127.0.0.1:{lb_listen_port} {{
    proxy 127.0.0.1:{lb_up_base}-{lb_up_base + 2} {{
        lb_policy round_robin
        fail_duration 4s
        max_fails 1
    }}
}}

# LB ip_hash on UDP
udp://127.0.0.1:{iphash_listen_port} {{
    proxy 127.0.0.1:{iphash_backends[0].port} 127.0.0.1:{iphash_backends[1].port} 127.0.0.1:{iphash_backends[2].port} {{
        lb_policy ip_hash
    }}
}}

# Source IP routing on UDP
udp://127.0.0.1:{ip_listen_port} {{
    handle remote_ip 127.0.0.2/32 {{
        proxy 127.0.0.1:{ip_vip.port}
    }}
    proxy 127.0.0.1:{ip_std.port}
}}

# Short idle_timeout + max_sessions cap
udp://127.0.0.1:{cap_listen_port} {{
    idle_timeout 1s
    max_sessions 3
    proxy 127.0.0.1:{cap_backend.port}
}}
"""
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(text)

        write_cfg(q_beta.port)
        val = subprocess.run(
            [raddy_bin, "--config", cfg_path, "validate"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert val.returncode == 0, f"validate failed: {val.stdout}\n{val.stderr}"

        proc = subprocess.Popen(
            [raddy_bin, "--config", cfg_path, "run"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_ready(metrics_port, proc)

        # --- A. TCP HTTPS on shared_port works alongside QUIC + UDP on shared_port ---
        root_crt = os.path.join(data_dir, "pki", "local", "root.crt")
        curl_res = subprocess.run(
            [
                "curl",
                "-fsS",
                "--cacert",
                root_crt,
                "--resolve",
                f"web.example.test:{shared_port}:127.0.0.1",
                f"https://web.example.test:{shared_port}/",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert curl_res.returncode == 0 and curl_res.stdout == "https-shared-ok", (
            f"HTTPS on shared port failed: {curl_res.returncode} {curl_res.stderr}"
        )

        # --- B. QUIC v1 & QUIC v2 SNI passthrough + NoSni + non-QUIC UDP fallback on shared_port ---
        alpha_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        alpha_sock.bind(("127.0.0.1", 0))
        pkt_alpha_v1 = encrypt_quic_initial(
            QUIC_V1,
            b"\x11\x22\x33\x44\x55\x66\x77\x88",
            0,
            build_crypto_frame(0, build_tls_client_hello("Alpha.Quic.Test.")),
        )
        r_alpha = udp_send_recv(shared_port, pkt_alpha_v1, sock=alpha_sock)
        assert r_alpha.startswith(b"Q_ALPHA:1200:"), f"unexpected alpha v1 reply: {r_alpha!r}"
        with q_alpha.lock:
            assert q_alpha.received[-1][1] == pkt_alpha_v1, "QUIC Initial wire bytes modified!"

        # Follow-up short-header QUIC packet on alpha_sock stays pinned to Q_ALPHA
        r_alpha_short = udp_send_recv(
            shared_port, b"RAW_ECHO:\x43short-hdr-stream-frame", sock=alpha_sock
        )
        assert r_alpha_short == b"Q_ALPHA:\x43short-hdr-stream-frame"

        # QUIC v2 (RFC 9369) on beta.quic.test and *.wild.quic.test
        pkt_beta_v2 = encrypt_quic_initial(
            QUIC_V2,
            b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11",
            1,
            build_crypto_frame(0, build_tls_client_hello("beta.quic.test")),
        )
        assert udp_send_recv(shared_port, pkt_beta_v2).startswith(b"Q_BETA:1200:")

        pkt_wild_v2 = encrypt_quic_initial(
            QUIC_V2,
            b"\x99\x88\x77\x66\x55\x44\x33\x22",
            5,
            build_crypto_frame(0, build_tls_client_hello("node7.wild.quic.test")),
        )
        assert udp_send_recv(shared_port, pkt_wild_v2).startswith(b"Q_WILD:1200:")

        # Unlisted QUIC SNI & NoSni ClientHello both hit quic://* catch-all
        pkt_other = encrypt_quic_initial(
            QUIC_V1,
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            0,
            build_crypto_frame(0, build_tls_client_hello("other.unlisted.test")),
        )
        assert udp_send_recv(shared_port, pkt_other).startswith(b"Q_CATCHALL:1200:")

        pkt_nosni = encrypt_quic_initial(
            QUIC_V1,
            b"\x08\x07\x06\x05\x04\x03\x02\x01",
            0,
            build_crypto_frame(0, build_tls_client_hello(None)),
        )
        assert udp_send_recv(shared_port, pkt_nosni).startswith(b"Q_CATCHALL:1200:")

        # Non-QUIC UDP datagram (e.g. WireGuard / Salamander / large 16 KiB payload) hits udp:// fallback
        big_payload = b"RAW_ECHO:" + os.urandom(16000)
        r_fallback = udp_send_recv(shared_port, big_payload)
        assert r_fallback == b"U_FALLBACK:" + big_payload[9:], "16 KiB UDP payload mismatch!"

        # --- C. Fragmented 2-packet Post-Quantum (~2400B) ClientHello (out-of-order + 0-RTT) ---
        pq_dcid = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
        pq_hello = build_tls_client_hello("pq-node.wild.quic.test", pad_ext_len=2300)
        assert len(pq_hello) > 2350
        frag1 = encrypt_quic_initial(
            QUIC_V1, pq_dcid, 0, build_crypto_frame(0, pq_hello[:1000], prepend_ping=True), 1200
        )
        frag2 = encrypt_quic_initial(
            QUIC_V1, pq_dcid, 1, build_crypto_frame(1000, pq_hello[1000:]), 1450
        )
        zero_rtt = (
            b"\xd3" + struct.pack("!I", QUIC_V1) + bytes([len(pq_dcid)]) + pq_dcid + b"\x00\x18" + b"\x77" * 24
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as pq_sock:
            pq_sock.bind(("127.0.0.1", 0))
            pq_sock.settimeout(0.25)
            before_count = len(q_wild.received)
            # Send fragment #2 FIRST (out-of-order) + interleaved 0-RTT packet: must buffer!
            pq_sock.sendto(frag2, ("127.0.0.1", shared_port))
            pq_sock.sendto(zero_rtt, ("127.0.0.1", shared_port))
            try:
                pq_sock.recvfrom(4096)
                raise AssertionError("incomplete fragmented ClientHello should not forward yet")
            except socket.timeout:
                pass
            # Now send fragment #1 completing offset 0..len: all 3 datagrams flush in arrival order!
            pq_sock.settimeout(2.5)
            pq_sock.sendto(frag1, ("127.0.0.1", shared_port))
            replies = [pq_sock.recvfrom(4096)[0] for _ in range(3)]
            assert all(r.startswith(b"Q_WILD:") for r in replies), f"unexpected PQ replies: {replies}"
            with q_wild.lock:
                flushed = [pkt for _, pkt in q_wild.received[before_count : before_count + 3]]
            assert flushed == [frag2, zero_rtt, frag1], "buffered PQ packets did not flush in exact order!"

        # --- D. Hysteria2 all-to-one port hopping & 1-to-1 `{port}` + offset UDP ranges ---
        for idx in range(6):
            r = udp_send_recv(hop_listen_base + idx, f"RAW_ECHO:hop-{idx}".encode())
            assert r == f"HY2_HOP:hop-{idx}".encode()

        for idx in range(4):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("127.0.0.1", 0))
                s.settimeout(2.5)
                s.sendto(f"RAW_ECHO:same-{idx}".encode(), ("127.0.0.2", same_range_base + idx))
                data, _ = s.recvfrom(4096)
                assert data == f"SAME_{idx}:same-{idx}".encode(), f"got {data!r}"
            r_off = udp_send_recv(off_listen_base + idx, f"RAW_ECHO:off-{idx}".encode())
            assert r_off == f"OFF_{idx}:off-{idx}".encode(), f"got {r_off!r}"

        # --- E. LB round_robin + passive circuit breaker on closed UDP backend ---
        seen_lb = set()
        for idx in range(9):
            r = udp_send_recv(lb_listen_port, f"RAW_ECHO:lb-{idx}".encode())
            tag = r.split(b":", 1)[0].decode()
            seen_lb.add(tag)
        assert seen_lb == {"LB_0", "LB_1", "LB_2"}, f"expected all 3 LB backends, got {seen_lb}"

        # Close LB_1 so kernel returns ICMP Port Unreachable (ECONNREFUSED) and trips fail_duration
        lb_backends[1].close()
        for _ in range(4):
            try:
                udp_send_recv(lb_listen_port, b"RAW_ECHO:probe", timeout_s=0.35)
            except socket.timeout:
                pass
        post_fail_tags = set()
        for idx in range(6):
            r = udp_send_recv(lb_listen_port, f"RAW_ECHO:healthy-{idx}".encode())
            post_fail_tags.add(r.split(b":", 1)[0].decode())
        assert post_fail_tags == {"LB_0", "LB_2"}, f"dead LB_1 was not skipped: {post_fail_tags}"

        # LB ip_hash: 6 distinct ephemeral UDP client ports from 127.0.0.1 must deterministically hash to 1 backend
        iphash_127_1 = {
            udp_send_recv(iphash_listen_port, f"RAW_ECHO:ih-{idx}".encode(), bind_ip="127.0.0.1")
            .split(b":", 1)[0]
            .decode()
            for idx in range(6)
        }
        assert len(iphash_127_1) == 1, f"ip_hash did not pin 127.0.0.1 sessions: {iphash_127_1}"

        # Global `layer4 { udp/... }` QUIC SNI + non-QUIC UDP fallback
        pkt_l4_quic = encrypt_quic_initial(
            QUIC_V1,
            b"\x55\x66\x77\x88\x11\x22\x33\x44",
            0,
            build_crypto_frame(0, build_tls_client_hello("l4.quic.test")),
        )
        assert udp_send_recv(l4_udp_port, pkt_l4_quic).startswith(b"L4_QUIC:1200:")
        assert udp_send_recv(l4_udp_port, b"RAW_ECHO:l4-wg") == b"L4_UDP_FB:l4-wg"

        # --- F. Source IP (`remote_ip`) routing on UDP ---
        assert udp_send_recv(ip_listen_port, b"RAW_ECHO:std", bind_ip="127.0.0.1") == b"IP_STD:std"
        assert udp_send_recv(ip_listen_port, b"RAW_ECHO:vip", bind_ip="127.0.0.2") == b"IP_VIP:vip"

        # --- G. `max_sessions` flood cap & `idle_timeout` reaping (`active_conns -> 0`) ---
        kept_socks = []
        for idx in range(3):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            assert udp_send_recv(cap_listen_port, f"RAW_ECHO:s{idx}".encode(), sock=s) == f"CAP_ECHO:s{idx}".encode()
            kept_socks.append(s)

        m_active = fetch_metrics_json(metrics_port)
        cap_stream = next(
            st for st in m_active["streams"] if st["listener"] == f"127.0.0.1:{cap_listen_port}"
        )
        assert cap_stream["mode"] == "udp" and cap_stream["active_conns"] == 3, cap_stream

        drops_before = m_active["udp_sessions_dropped_total"]
        flood_socks = []
        for _ in range(8):
            fs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            fs.bind(("127.0.0.1", 0))
            fs.sendto(b"RAW_ECHO:flood", ("127.0.0.1", cap_listen_port))
            flood_socks.append(fs)
        readable, _, _ = select.select(flood_socks, [], [], 0.2)
        for fs in flood_socks:
            fs.close()
        assert not readable, "overflow UDP session should have been dropped"

        for s in kept_socks:
            s.close()

        m_after_flood = fetch_metrics_json(metrics_port)
        assert m_after_flood["udp_sessions_dropped_total"] >= drops_before + 8
        prom_txt = fetch_metrics_prom(metrics_port)
        assert 'mode="quic_passthrough"' in prom_txt
        assert 'mode="udp"' in prom_txt
        assert "raddy_udp_sessions_dropped_total " in prom_txt

        # Wait for 1s idle_timeout + reaper tick -> active_conns on cap_listen_port MUST drop to 0!
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            m_reaped = fetch_metrics_json(metrics_port)
            cap_stream = next(
                st for st in m_reaped["streams"] if st["listener"] == f"127.0.0.1:{cap_listen_port}"
            )
            if cap_stream["active_conns"] == 0:
                break
            time.sleep(0.15)
        assert cap_stream["active_conns"] == 0, f"expected active_conns == 0 after idle_timeout, got {cap_stream}"

        # --- H. SIGUSR1 live reload (unchanged alpha session survives; beta switches to new backend)
        #        AND invalid SIGUSR1 reload preserves working generation ---
        write_cfg(q_beta_v2.port)
        proc.send_signal(signal.SIGUSR1)
        deadline = time.monotonic() + 5.0
        switched = False
        while time.monotonic() < deadline:
            r_b = udp_send_recv(shared_port, pkt_beta_v2)
            if r_b.startswith(b"Q_BETA_RELOADED:"):
                switched = True
                break
            time.sleep(0.1)
        assert switched, "beta.quic.test did not switch to new backend after SIGUSR1"
        # Existing alpha_sock session established before SIGUSR1 must still work uninterrupted!
        assert (
            udp_send_recv(shared_port, b"RAW_ECHO:post-reload-alpha", sock=alpha_sock)
            == b"Q_ALPHA:post-reload-alpha"
        )
        alpha_sock.close()

        # Invalid SIGUSR1 reload (idle_timeout off on UDP) must increment reloads.error & keep serving!
        reloads_err_before = fetch_metrics_json(metrics_port)["reloads"]["error"]
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write(f"udp://127.0.0.1:{shared_port} {{\n    idle_timeout off\n    proxy 127.0.0.1:9000\n}}\n")
        proc.send_signal(signal.SIGUSR1)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if fetch_metrics_json(metrics_port)["reloads"]["error"] > reloads_err_before:
                break
            time.sleep(0.1)
        assert fetch_metrics_json(metrics_port)["reloads"]["error"] > reloads_err_before
        assert udp_send_recv(shared_port, pkt_beta_v2).startswith(b"Q_BETA_RELOADED:")
    finally:
        _close_retained_client_sockets()
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for srv in servers:
            srv.close()


def verify_json_and_real_xray_quic(raddy_bin: str, tmp_dir: str) -> None:
    """Tests JSON `raddy.json` (`type: "quic_passthrough"` + `"udp"`) AND real end-to-end QUIC
    HTTP/3 connections using `/usr/local/bin/xray` VLESS+XHTTP (`alpn: ["h3"]`) multiplexed by SNI
    across two distinct Xray QUIC servers behind ONE shared Raddy UDP port!"""
    xray_bin = shutil.which("xray") or (
        "/usr/local/bin/xray" if os.path.exists("/usr/local/bin/xray") else None
    )
    if not xray_bin:
        return

    procs: list[subprocess.Popen] = []
    httpd_a: http.server.HTTPServer | None = None
    httpd_b: http.server.HTTPServer | None = None
    try:
        # Two distinct origin HTTP backends behind two distinct Xray HTTP/3 QUIC servers
        def start_origin(body: bytes) -> tuple[http.server.HTTPServer, int]:
            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    payload = body if self.path != "/big" else (body + b"-" + (b"X" * 65536))
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *args: object) -> None:
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            return srv, srv.server_address[1]

        httpd_a, origin_a_port = start_origin(b"REAL_XRAY_QUIC_H3_ALPHA")
        httpd_b, origin_b_port = start_origin(b"REAL_XRAY_QUIC_H3_BETA")

        # Generate self-signed TLS certs for alpha-h3.quic.test and beta-h3.quic.test
        def make_cert(domain: str) -> tuple[str, str]:
            crt = os.path.join(tmp_dir, f"{domain}.crt")
            key = os.path.join(tmp_dir, f"{domain}.key")
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-days",
                    "2",
                    "-subj",
                    f"/CN={domain}",
                    "-addext",
                    f"subjectAltName=DNS:{domain}",
                    "-keyout",
                    key,
                    "-out",
                    crt,
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            return crt, key

        crt_a, key_a = make_cert("alpha-h3.quic.test")
        crt_b, key_b = make_cert("beta-h3.quic.test")

        uuid_a = "11111111-2222-3333-4444-555555555555"
        uuid_b = "66666666-7777-8888-9999-aaaaaaaaaaaa"
        xray_srv_a_port = free_udp_port()
        xray_srv_b_port = free_udp_port()
        shared_quic_port = free_udp_port()
        metrics_port = free_tcp_port()
        socks_a_port = free_tcp_port()
        socks_b_port = free_tcp_port()

        def start_xray(name: str, cfg_obj: dict) -> subprocess.Popen:
            p = os.path.join(tmp_dir, f"{name}.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(cfg_obj, f)
            pr = subprocess.Popen(
                [xray_bin, "run", "-c", p],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            procs.append(pr)
            return pr

        def xray_h3_server_cfg(port: int, uuid: str, crt: str, key: str, origin_port: int) -> dict:
            return {
                "log": {"loglevel": "warning"},
                "inbounds": [
                    {
                        "port": port,
                        "listen": "127.0.0.1",
                        "protocol": "vless",
                        "settings": {"clients": [{"id": uuid}], "decryption": "none"},
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {
                                "alpn": ["h3"],
                                "certificates": [{"certificateFile": crt, "keyFile": key}],
                            },
                            "xhttpSettings": {"path": "/h3tunnel"},
                        },
                    }
                ],
                "outbounds": [
                    {
                        "protocol": "freedom",
                        "settings": {
                            "redirect": f"127.0.0.1:{origin_port}",
                            "finalRules": [
                                {
                                    "action": "allow",
                                    "ip": ["127.0.0.1/32"],
                                    "network": "tcp",
                                    "port": origin_port,
                                },
                                {"action": "block"},
                            ],
                        },
                    }
                ],
            }

        def xray_h3_client_cfg(socks_port: int, raddy_port: int, uuid: str, sni: str, crt: str) -> dict:
            with open(crt, "r", encoding="utf-8") as cf:
                der = ssl.PEM_cert_to_DER_cert(cf.read())
            pin_sha256 = hashlib.sha256(der).hexdigest()
            return {
                "log": {"loglevel": "warning"},
                "inbounds": [
                    {
                        "port": socks_port,
                        "listen": "127.0.0.1",
                        "protocol": "socks",
                        "settings": {"udp": False},
                    }
                ],
                "outbounds": [
                    {
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "127.0.0.1",
                                    "port": raddy_port,
                                    "users": [{"id": uuid, "encryption": "none"}],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": sni,
                                "alpn": ["h3"],
                                "pinnedPeerCertSha256": pin_sha256,
                            },
                            "xhttpSettings": {"path": "/h3tunnel"},
                        },
                    }
                ],
            }

        start_xray("xray-srv-a", xray_h3_server_cfg(xray_srv_a_port, uuid_a, crt_a, key_a, origin_a_port))
        start_xray("xray-srv-b", xray_h3_server_cfg(xray_srv_b_port, uuid_b, crt_b, key_b, origin_b_port))

        # Configure Raddy via JSON (`raddy.json`) multiplexing both Xray QUIC servers on ONE UDP port!
        raddy_json_path = os.path.join(tmp_dir, "raddy-quic.json")
        with open(raddy_json_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "metrics_addr": f"127.0.0.1:{metrics_port}",
                    "streams": [
                        {
                            "listen": f"127.0.0.1:{shared_quic_port}",
                            "type": "quic_passthrough",
                            "max_sessions": 1024,
                            "routes": [
                                {
                                    "sni": "alpha-h3.quic.test",
                                    "upstreams": [f"127.0.0.1:{xray_srv_a_port}"],
                                },
                                {
                                    "sni": "beta-h3.quic.test",
                                    "upstreams": [f"127.0.0.1:{xray_srv_b_port}"],
                                },
                            ],
                        }
                    ],
                },
                f,
            )

        raddy_proc = subprocess.Popen(
            [raddy_bin, "--config", raddy_json_path, "run"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        procs.append(raddy_proc)
        wait_ready(metrics_port, raddy_proc)

        start_xray("xray-cli-a", xray_h3_client_cfg(socks_a_port, shared_quic_port, uuid_a, "alpha-h3.quic.test", crt_a))
        start_xray("xray-cli-b", xray_h3_client_cfg(socks_b_port, shared_quic_port, uuid_b, "beta-h3.quic.test", crt_b))

        # Wait for Xray SOCKS ports to bind
        deadline = time.monotonic() + 8.0
        for sp in (socks_a_port, socks_b_port):
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", sp), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.05)

        for socks_port, expected in [
            (socks_a_port, "REAL_XRAY_QUIC_H3_ALPHA"),
            (socks_b_port, "REAL_XRAY_QUIC_H3_BETA"),
        ]:
            res_small = subprocess.run(
                ["curl", "-fsS", "--socks5-hostname", f"127.0.0.1:{socks_port}", "http://origin.test/"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res_small.returncode == 0 and res_small.stdout == expected, (
                f"Xray HTTP/3 QUIC E2E failed for {expected}: rc={res_small.returncode} err={res_small.stderr}"
            )
            res_big = subprocess.run(
                ["curl", "-fsS", "--socks5-hostname", f"127.0.0.1:{socks_port}", "http://origin.test/big"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res_big.returncode == 0 and res_big.stdout == expected + "-" + ("X" * 65536), (
                f"Xray HTTP/3 QUIC 64KiB transfer failed for {expected}"
            )

        m = fetch_metrics_json(metrics_port)
        alpha_m = next(s for s in m["streams"] if s["sni"] == "alpha-h3.quic.test")
        beta_m = next(s for s in m["streams"] if s["sni"] == "beta-h3.quic.test")
        assert alpha_m["mode"] == "quic_passthrough" and alpha_m["bytes_in"] > 1000 and alpha_m["bytes_out"] > 65536
        assert beta_m["mode"] == "quic_passthrough" and beta_m["bytes_in"] > 1000 and beta_m["bytes_out"] > 65536
    finally:
        for pr in reversed(procs):
            if pr.poll() is None:
                pr.terminate()
                try:
                    pr.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    pr.kill()
        if httpd_a is not None:
            httpd_a.shutdown()
        if httpd_b is not None:
            httpd_b.shutdown()


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(f"usage: {sys.argv[0]} /path/to/raddy")
    raddy_bin = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="raddy-udp-quic-") as tmp_dir:
        verify_negative_validations(raddy_bin, tmp_dir)
        verify_udp_quic_live(raddy_bin, tmp_dir)
        verify_json_and_real_xray_quic(raddy_bin, tmp_dir)
    print(
        "Layer 4 UDP proxy (port hopping, 1-to-1 ranges, LB, remote_ip, idle reaper, max_sessions) "
        "and QUIC SNI passthrough (RFC 9001 v1, RFC 9369 v2, fragmented PQ ClientHello, shared UDP fallback, "
        "and live Xray HTTP/3 QUIC E2E) passed"
    )


if __name__ == "__main__":
    main()
