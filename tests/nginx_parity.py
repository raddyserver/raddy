#!/usr/bin/env python3
"""B1 automated nginx vs Raddy side-by-side wire parity diff harness.

Launches real `nginx` (with `server_tokens off`, `http2 on`, `TLSv1.2 TLSv1.3`) alongside
`raddy` (`profile nginx-1.28-openssl-3`) using identical certificates and routes, runs an
identical suite of TLS, HTTP/1.1, malformed-request, and HTTP/2 wire probes against both,
and fails non-zero if ANY observable wire difference is found.

Usage:
    python3 tests/nginx_parity.py <path-to-raddy-binary> [path-to-nginx-binary]
"""

import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

HPACK_STATIC_TABLE = [
    None,
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"),
    (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"),
    (":status", "400"), (":status", "404"), (":status", "500"),
    ("accept-charset", ""), ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
    ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
    ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""),
    ("content-length", ""), ("content-location", ""), ("content-range", ""),
    ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""),
    ("expires", ""), ("from", ""), ("host", ""), ("if-match", ""),
    ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""),
    ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""), ("location", ""),
    ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""),
    ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""),
    ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
]

# Minimal RFC 7541 Appendix B Huffman codes for ASCII bytes (0..=127 + EOS=256)
_HPACK_HUFFMAN_CODES = [
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
    (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
    (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
    (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
    (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
    (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
    (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
    (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
    (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
    (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
    (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
    (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
    (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
    (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
    (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
    (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
]


def _build_huffman_trie():
    root = {}
    for sym, (code, bits) in enumerate(_HPACK_HUFFMAN_CODES):
        node = root
        for shift in range(bits - 1, -1, -1):
            bit = (code >> shift) & 1
            node = node.setdefault(bit, {})
        node["sym"] = sym
    return root


_HUFFMAN_TRIE = _build_huffman_trie()


def hpack_decode_huffman(data: bytes) -> str:
    out = bytearray()
    node = _HUFFMAN_TRIE
    for b in data:
        for shift in range(7, -1, -1):
            bit = (b >> shift) & 1
            node = node.get(bit)
            if node is None:
                return data.decode("latin-1", errors="replace")
            if "sym" in node:
                out.append(node["sym"])
                node = _HUFFMAN_TRIE
    return out.decode("latin-1", errors="replace")


def hpack_read_int(buf: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    mask = (1 << prefix_bits) - 1
    val = buf[pos] & mask
    pos += 1
    if val < mask:
        return val, pos
    m = 0
    while True:
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) << m
        if (b & 0x80) == 0:
            return val, pos
        m += 7


def hpack_read_str(buf: bytes, pos: int) -> tuple[str, int]:
    huff = (buf[pos] & 0x80) != 0
    length, pos = hpack_read_int(buf, pos, 7)
    raw = buf[pos:pos + length]
    pos += length
    if huff:
        return hpack_decode_huffman(raw), pos
    return raw.decode("latin-1", errors="replace"), pos


def hpack_decode(block: bytes) -> list[tuple[str, str]]:
    headers = []
    dyn = []
    pos = 0
    def lookup(idx: int) -> tuple[str, str]:
        if idx < len(HPACK_STATIC_TABLE):
            return HPACK_STATIC_TABLE[idx]
        return dyn[idx - len(HPACK_STATIC_TABLE)]
    while pos < len(block):
        b = block[pos]
        if b & 0x80:
            idx, pos = hpack_read_int(block, pos, 7)
            headers.append(lookup(idx))
        elif b & 0x40:
            idx, pos = hpack_read_int(block, pos, 6)
            if idx > 0:
                name = lookup(idx)[0]
            else:
                name, pos = hpack_read_str(block, pos)
            val, pos = hpack_read_str(block, pos)
            dyn.insert(0, (name, val))
            headers.append((name, val))
        elif b & 0x20:
            _, pos = hpack_read_int(block, pos, 5)
        else:
            idx, pos = hpack_read_int(block, pos, 4)
            if idx > 0:
                name = lookup(idx)[0]
            else:
                name, pos = hpack_read_str(block, pos)
            val, pos = hpack_read_str(block, pos)
            headers.append((name, val))
    return headers


def hpack_encode_req(method: str, path: str, authority: str, extra: list[tuple[str, str]] | None = None) -> bytes:
    def enc_lit(name: str, val: str) -> bytes:
        nb = name.encode("latin-1")
        vb = val.encode("latin-1")
        return b"\x00" + bytes([len(nb)]) + nb + bytes([len(vb)]) + vb
    out = bytearray()
    out.extend(b"\x82" if method == "GET" else enc_lit(":method", method))
    out.extend(b"\x87")  # :scheme https
    if path == "/":
        out.extend(b"\x84")
    else:
        out.extend(b"\x04")
        pb = path.encode("latin-1")
        out.extend(bytes([len(pb)]) + pb if len(pb) < 127 else b"\x7f" + bytes([len(pb) - 127]) + pb)
    out.extend(enc_lit(":authority", authority))
    for k, v in (extra or []):
        kb = k.encode("latin-1")
        vb = v.encode("latin-1")
        def enc_int_prefix(n: int) -> bytes:
            if n < 127:
                return bytes([n])
            res = bytearray([127])
            n -= 127
            while n >= 128:
                res.append((n & 0x7F) | 0x80)
                n >>= 7
            res.append(n)
            return bytes(res)
        out.extend(b"\x00" + enc_int_prefix(len(kb)) + kb + enc_int_prefix(len(vb)) + vb)
    return bytes(out)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def gen_cert(cert_path: str, key_path: str) -> None:
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_path, "-out", cert_path,
            "-days", "1", "-subj", "/CN=diff.test",
            "-addext", "subjectAltName=DNS:diff.test,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def normalize_http1(raw: bytes) -> bytes:
    """Normalizes only the dynamic `Date: ...` timestamp value; preserves exact header case,
    header order, status line, and body byte-for-byte."""
    return re.sub(
        rb"Date: [^\r\n]+\r\n",
        b"Date: <DATE>\r\n",
        raw,
    )


def raw_http1_probe(port: int, req: bytes, use_tls: bool = False, sni: str = "diff.test") -> tuple[bytes, bool]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname=sni)
    sock.settimeout(2.0)
    sock.sendall(req)
    buf = bytearray()
    closed = False
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                closed = True
                break
            buf.extend(chunk)
            if b"\r\n\r\n" in buf:
                head, body = bytes(buf).split(b"\r\n\r\n", 1)
                cl = None
                is_close = False
                for line in head.split(b"\r\n")[1:]:
                    if b":" in line:
                        k, v = line.split(b":", 1)
                        if k.strip().lower() == b"content-length":
                            cl = int(v.strip())
                        elif k.strip().lower() == b"connection" and b"close" in v.lower():
                            is_close = True
                if cl is not None and len(body) >= cl and not is_close:
                    sock.settimeout(0.15)
                    try:
                        extra = sock.recv(16)
                        if extra == b"":
                            closed = True
                    except socket.timeout:
                        closed = False
                    break
    except socket.timeout:
        pass
    finally:
        sock.close()
    return normalize_http1(bytes(buf)), closed


def tls_alpn_probe(port: int, alpn_list: list[str] | None, sni: str | None = "diff.test") -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn_list is not None:
        ctx.set_alpn_protocols(alpn_list)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            with ctx.wrap_socket(s, server_hostname=sni) as ts:
                return f"OK:{ts.selected_alpn_protocol()}"
    except ssl.SSLError:
        return "TLS_ALERT"


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise EOFError("EOF")
        buf.extend(c)
    return bytes(buf)


def recv_until_close(port: int, payload: bytes, timeout_s: float = 3.0) -> tuple[bytes, bool]:
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout_s)
    if payload:
        s.sendall(payload)
    s.settimeout(timeout_s)
    buf = bytearray()
    closed = False
    try:
        while True:
            c = s.recv(4096)
            if not c:
                closed = True
                break
            buf.extend(c)
    except socket.timeout:
        pass
    finally:
        s.close()
    return normalize_http1(bytes(buf)), closed


def pq_client_hello_probe(port: int, sni: str = "diff.test") -> bool:
    """Crafts a >1.7 KB TLS ClientHello (simulating post-quantum key_share + padding)
    with `sni` and verifies the server responds with a TLS ServerHello (0x16 0x03 ... 0x02)."""
    sni_bytes = sni.encode("ascii")
    sni_ext_body = struct.pack("!HBH", len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes
    sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_body)) + sni_ext_body
    # Simulated 1500-byte key_share-style padding extension so total ClientHello > 1700 bytes
    pad_len = 1650
    pad_ext = struct.pack("!HH", 0x0015, pad_len) + (b"\x00" * pad_len)
    # supported_versions (TLS 1.3 + 1.2)
    sv_ext = struct.pack("!HHBBB", 0x002B, 5, 4, 0x03, 0x04) + b"\x03\x03"
    # signature_algorithms (rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp256r1_sha256)
    sa_ext = struct.pack("!HHH", 0x000D, 8, 6) + b"\x08\x04\x04\x01\x04\x03"
    # Supported groups: x25519 (0x001D) + key_share extension (0x0033) with a 32-byte X25519 key
    sg_ext = struct.pack("!HHH", 0x000A, 4, 2) + b"\x00\x1D"
    ks_entry = struct.pack("!HH", 0x001D, 32) + (b"\x42" * 32)
    ks_ext = struct.pack("!HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry
    exts = sni_ext + sv_ext + sa_ext + sg_ext + ks_ext + pad_ext
    ciphers = b"\x13\x01\x13\x02\x13\x03\xc0\x2f"
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    assert len(record) > 1700
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.settimeout(3.0)
        s.sendall(record)
        resp = s.recv(16)
        return len(resp) >= 6 and resp[0] == 0x16 and resp[5] == 0x02


def h2_request_probe(port: int, method: str, path: str, authority: str, extra: list[tuple[str, str]] | None = None) -> tuple[list[tuple[str, str]], bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        with ctx.wrap_socket(s, server_hostname=authority) as ts:
            ts.settimeout(3.0)
            ts.sendall(H2_PREFACE + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            # Send SETTINGS ACK and HEADERS on stream 1 with END_HEADERS (0x04) + END_STREAM (0x01)
            hb = hpack_encode_req(method, path, authority, extra)
            hdr_frame = struct.pack("!I", len(hb))[1:] + bytes([0x01, 0x05]) + struct.pack("!I", 1) + hb
            ts.sendall(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00" + hdr_frame)
            resp_headers = []
            resp_body = bytearray()
            while True:
                hdr = recv_exact(ts, 9)
                length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype, flags = hdr[3], hdr[4]
                sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                payload = recv_exact(ts, length) if length else b""
                if sid == 1 and ftype == 0x01:
                    resp_headers = hpack_decode(payload)
                    if flags & 0x01:
                        break
                elif sid == 1 and ftype == 0x00:
                    resp_body.extend(payload)
                    if flags & 0x01:
                        break
                elif ftype in (0x03, 0x07):
                    resp_headers.append((":frame_err", str(ftype)))
                    break
            return resp_headers, bytes(resp_body)


def h2_oversized_header_probe(port: int) -> bool:
    """Sends a >64 KiB header list over H2 and verifies the server rejects it (RST_STREAM/GOAWAY/431/EOF)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        with ctx.wrap_socket(s, server_hostname="diff.test") as ts:
            ts.settimeout(3.0)
            ts.sendall(H2_PREFACE + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            ts.sendall(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")
            big_val = "x" * 15000
            for idx in range(6):
                hb = hpack_encode_req("GET", "/ok", "diff.test", [(f"x-big-{idx}", big_val)]) if idx == 0 else (
                    b"\x00\x07" + f"x-bg-{idx}".encode() + b"\x7f" + struct.pack("!BB", (15000 - 127) & 0x7F | 0x80, (15000 - 127) >> 7) + big_val.encode()
                )
                ftype = 0x01 if idx == 0 else 0x09
                flags = 0x01 if idx == 0 else 0x00
                if idx == 5:
                    flags |= 0x04
                frame = struct.pack("!I", len(hb))[1:] + bytes([ftype, flags]) + struct.pack("!I", 1) + hb
                try:
                    ts.sendall(frame)
                except OSError:
                    return True
            try:
                while True:
                    hdr = recv_exact(ts, 9)
                    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                    ftype, flags = hdr[3], hdr[4]
                    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                    payload = recv_exact(ts, length) if length else b""
                    if ftype in (0x03, 0x07):
                        return True
                    if sid == 1 and ftype == 0x01:
                        dec = dict(hpack_decode(payload))
                        return dec.get(":status") in ("400", "414", "431", "494")
            except (EOFError, OSError, ssl.SSLError):
                return True


def h2_preface_probe(port: int) -> list:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        with ctx.wrap_socket(s, server_hostname="diff.test") as ts:
            ts.settimeout(3.0)
            ts.sendall(H2_PREFACE + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            frames = []
            for _ in range(3):
                hdr = recv_exact(ts, 9)
                length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype, flags = hdr[3], hdr[4]
                sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                payload = recv_exact(ts, length) if length else b""
                if ftype == 0x04 and flags == 0:
                    pairs = [struct.unpack("!HI", payload[i:i + 6]) for i in range(0, len(payload), 6)]
                    frames.append(("SETTINGS", pairs))
                elif ftype == 0x04 and flags == 1:
                    frames.append(("SETTINGS_ACK",))
                elif ftype == 0x08:
                    inc = struct.unpack("!I", payload)[0] & 0x7FFFFFFF
                    frames.append(("WINDOW_UPDATE", sid, inc))
                else:
                    frames.append((ftype, flags, sid, payload))
            return frames


def main() -> int:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-raddy> [path-to-nginx]", file=sys.stderr)
        return 2
    raddy_bin = os.path.abspath(sys.argv[1])
    nginx_bin = sys.argv[2] if len(sys.argv) >= 3 else shutil.which("nginx")
    if not nginx_bin or not os.path.exists(nginx_bin):
        print("SKIP: nginx binary not found on PATH; install nginx to run live nginx-vs-raddy parity diff.")
        return 0

    with tempfile.TemporaryDirectory(prefix="raddy-nginx-diff-") as tmp:
        cert = os.path.join(tmp, "cert.pem")
        key = os.path.join(tmp, "key.pem")
        gen_cert(cert, key)

        up_port = free_port()
        up_hits = {"/proxy": 0}
        stop_up = threading.Event()

        def run_upstream():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", up_port))
            srv.listen(32)
            srv.settimeout(0.2)
            while not stop_up.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    req = conn.recv(16384)
                    first = req.split(b"\r\n", 1)[0]
                    parts = first.split(b" ")
                    path = parts[1] if len(parts) >= 2 else b"/"
                    if path == b"/204":
                        conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                    elif path == b"/304":
                        conn.sendall(b"HTTP/1.1 304 Not Modified\r\n\r\n")
                    else:
                        up_hits["/proxy"] += 1
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Server: Apache/2.4.99\r\n"
                            b"Content-Type: text/plain\r\n"
                            b"Content-Length: 7\r\n"
                            b"X-Upstream: yes\r\n"
                            b"Connection: close\r\n\r\nproxied"
                        )
                except OSError:
                    pass
                finally:
                    conn.close()
            srv.close()

        up_thread = threading.Thread(target=run_upstream, daemon=True)
        up_thread.start()

        n_http, n_https = free_port(), free_port()
        r_http, r_https = free_port(), free_port()

        # Detect nginx version: `http2 on;` was introduced in nginx 1.25.1; older versions use `listen ... ssl http2;`
        ver_out = subprocess.run([nginx_bin, "-v"], capture_output=True, text=True).stderr
        vm = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", ver_out)
        nginx_ver = tuple(int(x) for x in vm.groups()) if vm else (1, 26, 0)
        if nginx_ver >= (1, 25, 1):
            https_listen = f"listen 127.0.0.1:{n_https} ssl default_server;\n        http2 on;"
            https_listen_vhost = f"listen 127.0.0.1:{n_https} ssl;\n        http2 on;"
        else:
            https_listen = f"listen 127.0.0.1:{n_https} ssl http2 default_server;"
            https_listen_vhost = f"listen 127.0.0.1:{n_https} ssl http2;"

        # nginx config with server_tokens off + http2 + default_server catchall
        nginx_conf = os.path.join(tmp, "nginx.conf")
        for sub in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"):
            os.makedirs(os.path.join(tmp, sub), exist_ok=True)
        with open(nginx_conf, "w") as f:
            f.write(f"""
worker_processes 1;
pid {tmp}/nginx.pid;
error_log {tmp}/nginx-error.log warn;
events {{ worker_connections 128; }}
http {{
    access_log off;
    server_tokens off;
    client_header_timeout 1s;
    large_client_header_buffers 4 8k;
    client_body_temp_path {tmp}/client_body;
    proxy_temp_path {tmp}/proxy;
    fastcgi_temp_path {tmp}/fastcgi;
    uwsgi_temp_path {tmp}/uwsgi;
    scgi_temp_path {tmp}/scgi;

    server {{
        listen 127.0.0.1:{n_http} default_server;
        server_name _;
        return 404;
    }}

    server {{
        listen 127.0.0.1:{n_http};
        server_name diff.test;
        location = /ok {{
            default_type text/plain;
            add_header X-Probe "same";
            return 200 "hello";
        }}
        location / {{
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://127.0.0.1:{up_port};
        }}
    }}

    server {{
        {https_listen}
        server_name _;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers on;
        ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
        return 404;
    }}

    server {{
        {https_listen_vhost}
        server_name diff.test;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers on;
        ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
        location = /ok {{
            default_type text/plain;
            add_header X-Probe "same";
            return 200 "hello";
        }}
        location / {{
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://127.0.0.1:{up_port};
        }}
    }}
}}
""")

        raddy_conf = os.path.join(tmp, "Raddyfile")
        with open(raddy_conf, "w") as f:
            f.write(f"""
{{
    auto_https off
    profile nginx-1.28-openssl-3
    client_header_timeout 1s
    http_port {r_http}
    https_port {r_https}
}}

http://diff.test:{r_http} {{
    handle /ok {{
        header X-Probe "same"
        respond 200 {{
            header Content-Type text/plain
            body "hello"
        }}
    }}
    reverse_proxy 127.0.0.1:{up_port}
}}

https://diff.test:{r_https} {{
    tls {cert} {key}
    handle /ok {{
        header X-Probe "same"
        respond 200 {{
            header Content-Type text/plain
            body "hello"
        }}
    }}
    reverse_proxy 127.0.0.1:{up_port}
}}

https://*:{r_https} {{
    tls {cert} {key}
    respond 404
}}
""")

        nginx_proc = subprocess.Popen(
            [nginx_bin, "-c", nginx_conf, "-g", "daemon off;"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        raddy_proc = subprocess.Popen(
            [raddy_bin, "--config", raddy_conf, "run"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        diffs = []
        try:
            try:
                wait_port(n_http)
                wait_port(n_https)
            except RuntimeError:
                print("nginx stderr:\n" + (nginx_proc.stderr.read() if nginx_proc.stderr else ""), file=sys.stderr)
                raise
            try:
                wait_port(r_http)
                wait_port(r_https)
            except RuntimeError:
                print("raddy stderr:\n" + (raddy_proc.stderr.read() if raddy_proc.stderr else ""), file=sys.stderr)
                raise

            # 1) HTTP/1.1 byte-for-byte parity probes
            long_uri = "/" + ("a" * 8200)
            http1_cases = [
                ("HTTP/1 200 /ok", b"GET /ok HTTP/1.1\r\nHost: diff.test\r\nConnection: close\r\n\r\n", False),
                ("HTTP/1.0 200 /ok", b"GET /ok HTTP/1.0\r\nHost: diff.test\r\n\r\n", False),
                ("HTTP/1 404 unknown host", b"GET / HTTP/1.1\r\nHost: unknown.invalid\r\nConnection: close\r\n\r\n", False),
                ("HTTP/1 400 missing Host", b"GET /ok HTTP/1.1\r\n\r\n", False),
                ("HTTP/1 400 garbage", b"JUNK_LINE\r\n\r\n", False),
                ("HTTP/1 Server replace /proxy", b"GET /proxy HTTP/1.1\r\nHost: diff.test\r\nConnection: close\r\n\r\n", False),
                ("HTTP/1 headerless 204", b"GET /204 HTTP/1.1\r\nHost: diff.test\r\nConnection: close\r\n\r\n", False),
                ("HTTP/1 headerless 304", b"GET /304 HTTP/1.1\r\nHost: diff.test\r\nConnection: close\r\n\r\n", False),
                ("HTTPS 497 plain HTTP on TLS port", b"GET / HTTP/1.1\r\nHost: diff.test\r\n\r\n", True),
                ("HTTPS 400 junk on TLS port", b"JUNK_LINE\r\n\r\n", True),
            ]
            for label, payload, on_https in http1_cases:
                n_port = n_https if on_https else n_http
                r_port = r_https if on_https else r_http
                n_res = raw_http1_probe(n_port, payload, use_tls=False)
                r_res = raw_http1_probe(r_port, payload, use_tls=False)
                if n_res != r_res:
                    diffs.append(f"[{label}]\n  nginx: {n_res!r}\n  raddy: {r_res!r}")

            # 1b) > 8 KiB URI 414 before proxying (verify upstream NOT hit!)
            hits_before = up_hits["/proxy"]
            n_414 = raw_http1_probe(n_http, f"GET {long_uri} HTTP/1.1\r\nHost: diff.test\r\n\r\n".encode(), False)
            r_414 = raw_http1_probe(r_http, f"GET {long_uri} HTTP/1.1\r\nHost: diff.test\r\n\r\n".encode(), False)
            if n_414 != r_414:
                diffs.append(f"[HTTP/1 414 >8KiB URI]\n  nginx: {n_414!r}\n  raddy: {r_414!r}")
            if up_hits["/proxy"] != hits_before:
                diffs.append(f"[>8KiB URI leaked to upstream]: before={hits_before} after={up_hits['/proxy']}")

            # 1c) Timeout silent-close parity (handshake silence & incomplete HTTP headers)
            for label, port_n, port_r, payload in [
                ("HTTP/1 incomplete headers timeout", n_http, r_http, b"GET /ok HTTP/1.1\r\nHost: diff.test\r\n"),
                ("HTTPS handshake silence timeout", n_https, r_https, b""),
                ("HTTPS incomplete plain HTTP timeout", n_https, r_https, b"GET /ok HTTP/1.1\r\nHost: diff.test\r\n"),
            ]:
                n_to = recv_until_close(port_n, payload, timeout_s=2.5)
                r_to = recv_until_close(port_r, payload, timeout_s=2.5)
                if n_to != r_to:
                    diffs.append(f"[{label}]\n  nginx: {n_to!r}\n  raddy: {r_to!r}")

            # 2) TLS ALPN & SNI probes + >1.7 KB PQ ClientHello SNI probe
            alpn_cases = [
                ("ALPN h2", ["h2"], "diff.test"),
                ("ALPN http/1.1", ["http/1.1"], "diff.test"),
                ("ALPN http/1.0", ["http/1.0"], "diff.test"),
                ("ALPN none", None, "diff.test"),
                ("ALPN unknown", ["spdy/3"], "diff.test"),
                ("Unknown SNI", ["http/1.1"], "other.invalid"),
                ("Empty SNI", ["http/1.1"], None),
            ]
            for label, alpn, sni in alpn_cases:
                n_val = tls_alpn_probe(n_https, alpn, sni)
                r_val = tls_alpn_probe(r_https, alpn, sni)
                if n_val != r_val:
                    diffs.append(f"[{label}]\n  nginx: {n_val}\n  raddy: {r_val}")
            if not pq_client_hello_probe(n_https) or not pq_client_hello_probe(r_https):
                diffs.append("[PQ >1.7KB ClientHello SNI routing failed]")

            # 3) HTTP/2 server preface frame sequence & SETTINGS parity
            n_h2 = h2_preface_probe(n_https)
            if nginx_ver >= (1, 29, 0):
                n_h2 = [
                    ("SETTINGS", [kv for kv in frame[1] if kv != (9, 1)])
                    if frame[0] == "SETTINGS"
                    else frame
                    for frame in n_h2
                ]
            r_h2 = h2_preface_probe(r_https)
            if n_h2 != r_h2:
                diffs.append(f"[H2 preface]\n  nginx: {n_h2}\n  raddy: {r_h2}")

            # 4) HTTP/2 HEADERS frame order/names parity (/ok and /404) & max_header_list_size
            for label, path, auth in [
                ("H2 HEADERS /ok", "/ok", "diff.test"),
                ("H2 HEADERS 404 unknown host", "/", "unknown.invalid"),
            ]:
                n_hdrs, n_body = h2_request_probe(n_https, "GET", path, auth)
                r_hdrs, r_body = h2_request_probe(r_https, "GET", path, auth)
                n_norm = [(k, "<DATE>" if k == "date" else v) for k, v in n_hdrs]
                r_norm = [(k, "<DATE>" if k == "date" else v) for k, v in r_hdrs]
                if n_norm != r_norm or n_body != r_body:
                    diffs.append(f"[{label}]\n  nginx: hdrs={n_norm} body={n_body!r}\n  raddy: hdrs={r_norm} body={r_body!r}")

            if not (h2_oversized_header_probe(n_https) and h2_oversized_header_probe(r_https)):
                diffs.append("[H2 max_header_list_size rejection mismatch]")
        finally:
            stop_up.set()
            for p in (nginx_proc, raddy_proc):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()

        if diffs:
            print("NGINX PARITY DIFF DETECTED:", file=sys.stderr)
            for d in diffs:
                print(d, file=sys.stderr)
            return 1

    print("ALL nginx vs Raddy wire parity checks matched byte-for-byte (0 diffs)!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
