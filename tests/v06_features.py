"""Integration tests for Raddy v0.6.0 features:
- HTTP/1.1 & WebSocket reverse proxy over Unix domain sockets (Host preserved)
- Layer 4 tls:// & tcp:// over Unix domain sockets with outgoing PROXY protocol v2
- Source-IP routing (remote_ip / remote_ip_file) in HTTP & Layer 4 + SIGUSR1 live CIDR reload
- trusted_proxies ({ servers { ... } }) + client_ip_headers anti-spoofing, header stripping,
  CF-Connecting-IP -> XFF synthesis, X-Forwarded-Proto preservation, {client_ip} header_up
  across HTTP/1.1, h2c+unix (versions h2c 2 + flush_interval -1), and WebSocket
- trusted_proxies exemption from max_connections_per_ip
- Idle HTTP streaming past request_timeout (default stream_idle_timeout off) & L4 idle_timeout off
- Default h2_keepalive_interval off (zero unsolicited HTTP/2 PING frames over idle window)
"""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from benchmark import stop

PP2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# RFC 7541 Appendix B Huffman codes for ASCII 0..127 (matching h2 crate ENCODE_CODES/LENGTHS)
_HPACK_HUFF_CODES = [
    0x1FF8, 0x7FFFD8, 0xFFFFFE2, 0xFFFFFE3, 0xFFFFFE4, 0xFFFFFE5, 0xFFFFFE6, 0xFFFFFE7,
    0xFFFFFE8, 0xFFFFEA, 0x3FFFFFFC, 0xFFFFFE9, 0xFFFFFEA, 0x3FFFFFFD, 0xFFFFFEB, 0xFFFFFEC,
    0xFFFFFED, 0xFFFFFEE, 0xFFFFFEF, 0xFFFFFF0, 0xFFFFFF1, 0xFFFFFF2, 0x3FFFFFFE, 0xFFFFFF3,
    0xFFFFFF4, 0xFFFFFF5, 0xFFFFFF6, 0xFFFFFF7, 0xFFFFFF8, 0xFFFFFF9, 0xFFFFFFA, 0xFFFFFFB,
    0x14, 0x3F8, 0x3F9, 0xFFA, 0x1FF9, 0x15, 0xF8, 0x7FA,
    0x3FA, 0x3FB, 0xF9, 0x7FB, 0xFA, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
    0x1E, 0x1F, 0x5C, 0xFB, 0x7FFC, 0x20, 0xFFB, 0x3FC,
    0x1FFA, 0x21, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A,
    0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72,
    0xFC, 0x73, 0xFD, 0x1FFB, 0x7FFF0, 0x1FFC, 0x3FFC, 0x22,
    0x7FFD, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
    0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2A, 0x7,
    0x2B, 0x76, 0x2C, 0x8, 0x9, 0x2D, 0x77, 0x78,
    0x79, 0x7A, 0x7B, 0x7FFE, 0x7FC, 0x3FFD, 0x1FFD, 0xFFFFFFC,
]
_HPACK_HUFF_LENS = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
]


def _build_huff_trie():
    root = {}
    for sym, (code, bitlen) in enumerate(zip(_HPACK_HUFF_CODES, _HPACK_HUFF_LENS)):
        node = root
        for shift in range(bitlen - 1, -1, -1):
            bit = (code >> shift) & 1
            node = node.setdefault(bit, {})
        node["sym"] = sym
    return root


_HUFF_TRIE = _build_huff_trie()

# RFC 7541 Appendix A static table (1-indexed)
_HPACK_STATIC = [
    None,
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"),
    (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"),
    (":status", "400"), (":status", "404"), (":status", "500"), ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"), ("accept-language", ""), ("accept-ranges", ""),
    ("accept", ""), ("access-control-allow-origin", ""), ("age", ""), ("allow", ""),
    ("authorization", ""), ("cache-control", ""), ("content-disposition", ""),
    ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
    ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""),
    ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""), ("location", ""),
    ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""),
    ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""),
    ("set-cookie", ""), ("strict-transport-security", ""), ("transfer-encoding", ""),
    ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", ""),
]


def _huff_decode(data):
    out = bytearray()
    node = _HUFF_TRIE
    for b in data:
        for shift in range(7, -1, -1):
            bit = (b >> shift) & 1
            if bit not in node:
                return out.decode("latin1")
            node = node[bit]
            if "sym" in node:
                out.append(node["sym"])
                node = _HUFF_TRIE
    return out.decode("latin1")


def _hpack_decode_int(buf, pos, prefix_bits):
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
        if not (b & 0x80):
            return val, pos
        m += 7


def _hpack_decode_str(buf, pos):
    huff = bool(buf[pos] & 0x80)
    length, pos = _hpack_decode_int(buf, pos, 7)
    raw = buf[pos : pos + length]
    pos += length
    return (_huff_decode(raw) if huff else raw.decode("latin1")), pos


def hpack_decode_block(block, dyn_table):
    headers = []
    pos = 0
    n = len(block)

    def lookup(idx):
        if idx < len(_HPACK_STATIC):
            return _HPACK_STATIC[idx]
        return dyn_table[idx - len(_HPACK_STATIC)]

    while pos < n:
        b = block[pos]
        if b & 0x80:  # Indexed Header Field
            idx, pos = _hpack_decode_int(block, pos, 7)
            headers.append(lookup(idx))
        elif b & 0x40:  # Literal with Incremental Indexing
            idx, pos = _hpack_decode_int(block, pos, 6)
            if idx:
                name = lookup(idx)[0]
            else:
                name, pos = _hpack_decode_str(block, pos)
            val, pos = _hpack_decode_str(block, pos)
            dyn_table.insert(0, (name, val))
            headers.append((name, val))
        elif b & 0x20:  # Dynamic Table Size Update
            _, pos = _hpack_decode_int(block, pos, 5)
        else:  # Literal without Indexing / Never Indexed
            idx, pos = _hpack_decode_int(block, pos, 4)
            if idx:
                name = lookup(idx)[0]
            else:
                name, pos = _hpack_decode_str(block, pos)
            val, pos = _hpack_decode_str(block, pos)
            headers.append((name, val))
    return headers


def reserve_ports(count):
    with ExitStack() as stack:
        ports = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
        return ports


def can_bind_ip(ip):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((ip, 0))
        return True
    except OSError:
        return False


def make_cert(root, name, san):
    pem, key = root / f"{name}.pem", root / f"{name}.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-days",
            "1",
            "-subj",
            f"/CN={name}",
            "-addext",
            f"subjectAltName={san}",
            "-keyout",
            str(key),
            "-out",
            str(pem),
        ],
        check=True,
        capture_output=True,
    )
    return pem, key


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"expected {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def parse_ppv2(sock):
    hdr = recv_exact(sock, 16)
    assert hdr[:12] == PP2_SIG, f"bad PPv2 signature: {hdr[:12]!r}"
    ver_cmd = hdr[12]
    fam_proto = hdr[13]
    addr_len = struct.unpack("!H", hdr[14:16])[0]
    assert ver_cmd == 0x21, f"expected PROXY v2 command 0x21, got {ver_cmd:#x}"
    addr = recv_exact(sock, addr_len)
    if fam_proto == 0x11:  # IPv4 TCP
        assert len(addr) >= 12
        src_ip = socket.inet_ntop(socket.AF_INET, addr[0:4])
        dst_ip = socket.inet_ntop(socket.AF_INET, addr[4:8])
        src_port, dst_port = struct.unpack("!HH", addr[8:12])
        return src_ip, dst_ip, src_port, dst_port
    if fam_proto == 0x21:  # IPv6 TCP
        assert len(addr) >= 36
        src_ip = socket.inet_ntop(socket.AF_INET6, addr[0:16])
        dst_ip = socket.inet_ntop(socket.AF_INET6, addr[16:32])
        src_port, dst_port = struct.unpack("!HH", addr[32:36])
        return src_ip, dst_ip, src_port, dst_port
    raise AssertionError(f"unexpected PPv2 fam_proto: {fam_proto:#x}")


def start_unix_http_ws_server(sock_path, stop_event):
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o666)
    srv.listen(32)
    srv.settimeout(0.2)

    def handle_conn(conn):
        try:
            conn.settimeout(10.0)
            while True:
                raw = bytearray()
                while b"\r\n\r\n" not in raw:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    raw.extend(chunk)
                head, rest = bytes(raw).split(b"\r\n\r\n", 1)
                lines = head.decode("latin1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers = {}
                headers_all = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        kl = k.strip().lower()
                        vs = v.strip()
                        headers[kl] = vs
                        headers_all.setdefault(kl, []).append(vs)

                if headers.get("upgrade", "").lower() == "websocket":
                    key = headers["sec-websocket-key"]
                    accept = base64.b64encode(
                        hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
                    ).decode("ascii")
                    resp = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n"
                        f"X-Upstream-Host: {headers.get('host', '')}\r\n"
                        f"X-Upstream-Real-IP: {headers.get('x-real-ip', '')}\r\n"
                        f"X-Upstream-XFF: {', '.join(headers_all.get('x-forwarded-for', []))}\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(resp)
                    if rest:
                        conn.sendall(rest)
                    while not stop_event.is_set():
                        try:
                            data = conn.recv(4096)
                        except socket.timeout:
                            continue
                        if not data:
                            return
                        conn.sendall(data)
                    return

                if path == "/slow-stream":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n"
                        b"6\r\npart1-\r\n"
                    )
                    time.sleep(2.2)
                    conn.sendall(b"5\r\npart2\r\n0\r\n\r\n")
                    return

                body = json.dumps(
                    {
                        "method": method,
                        "path": path,
                        "host": headers.get("host", ""),
                        "xff": ", ".join(headers_all.get("x-forwarded-for", [])),
                        "xff_count": len(headers_all.get("x-forwarded-for", [])),
                        "xfp": headers.get("x-forwarded-proto", ""),
                        "x_real_ip": headers.get("x-real-ip", ""),
                        "cf": headers.get("cf-connecting-ip", ""),
                    }
                ).encode("utf-8")
                conn.sendall(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + body
                )
                return
        except OSError:
            return
        finally:
            conn.close()

    def serve():
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return t


def start_unix_h2c_server(sock_path, stop_event, max_concurrent_streams=None, hold_release=None, stats=None):
    """Minimal stdlib HTTP/2 cleartext (h2c) server over Unix socket returning decoded headers as JSON,
    with optional SETTINGS_MAX_CONCURRENT_STREAMS advertisement and /h2c/hold streaming responses."""
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o666)
    srv.listen(32)
    srv.settimeout(0.2)

    def send_frame(conn, write_lock, ftype, flags, stream_id, payload=b""):
        hdr = (
            len(payload).to_bytes(3, "big")
            + bytes([ftype, flags])
            + struct.pack("!I", stream_id & 0x7FFFFFFF)
        )
        with write_lock:
            conn.sendall(hdr + payload)

    def handle_conn(conn):
        write_lock = threading.Lock()
        try:
            conn.settimeout(10.0)
            preface = recv_exact(conn, 24)
            if preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
                return
            if stats is not None:
                with stats["lock"]:
                    stats["accepts"] += 1
            settings_payload = (
                struct.pack("!HI", 0x0003, max_concurrent_streams)
                if max_concurrent_streams is not None
                else b""
            )
            send_frame(conn, write_lock, 0x04, 0x00, 0, settings_payload)  # Server SETTINGS
            dyn_table = []
            while not stop_event.is_set():
                try:
                    fh = recv_exact(conn, 9)
                except (EOFError, socket.timeout, OSError):
                    return
                flen = int.from_bytes(fh[0:3], "big")
                ftype, fflags = fh[3], fh[4]
                sid = struct.unpack("!I", fh[5:9])[0] & 0x7FFFFFFF
                payload = recv_exact(conn, flen) if flen else b""
                if ftype == 0x04 and not (fflags & 0x01):  # SETTINGS -> ACK
                    send_frame(conn, write_lock, 0x04, 0x01, 0)
                elif ftype == 0x06 and not (fflags & 0x01):  # PING -> ACK
                    send_frame(conn, write_lock, 0x06, 0x01, 0, payload)
                elif ftype == 0x01:  # HEADERS
                    block = payload
                    pad_len = 0
                    if fflags & 0x08:  # PADDED
                        pad_len = block[0]
                        block = block[1:]
                    if fflags & 0x20:  # PRIORITY
                        block = block[5:]
                    if pad_len:
                        block = block[:-pad_len]
                    # Gather any CONTINUATION frames if END_HEADERS not set
                    while not (fflags & 0x04):
                        cfh = recv_exact(conn, 9)
                        cflen = int.from_bytes(cfh[0:3], "big")
                        fflags = cfh[4]
                        block += recv_exact(conn, cflen) if cflen else b""
                    pairs = hpack_decode_block(block, dyn_table)
                    hdr_all = {}
                    for k, v in pairs:
                        hdr_all.setdefault(k.lower(), []).append(v)
                    req_path = (hdr_all.get(":path") or [""])[0]
                    if req_path.endswith("/hold") and hold_release is not None:
                        # Send response headers + first chunk WITHOUT END_STREAM to hold stream open
                        send_frame(conn, write_lock, 0x01, 0x04, sid, b"\x88")
                        send_frame(conn, write_lock, 0x00, 0x00, sid, b"held:")
                        if stats is not None:
                            with stats["lock"]:
                                stats["held"] += 1

                        def finish_later(stream_id=sid):
                            hold_release.wait(5.0)
                            try:
                                send_frame(conn, write_lock, 0x00, 0x01, stream_id, b"done")
                            except OSError:
                                pass

                        threading.Thread(target=finish_later, daemon=True).start()
                        continue
                    body = json.dumps(
                        {
                            "authority": (hdr_all.get(":authority") or [""])[0],
                            "path": req_path,
                            "x_real_ip": (hdr_all.get("x-real-ip") or [""])[0],
                            "xff": ", ".join(hdr_all.get("x-forwarded-for", [])),
                            "xff_count": len(hdr_all.get("x-forwarded-for", [])),
                            "xfp": (hdr_all.get("x-forwarded-proto") or [""])[0],
                            "cf": (hdr_all.get("cf-connecting-ip") or [""])[0],
                        }
                    ).encode("utf-8")
                    # HEADERS: static index 8 = :status: 200 (0x88), END_HEADERS=0x04
                    send_frame(conn, write_lock, 0x01, 0x04, sid, b"\x88")
                    # DATA with END_STREAM=0x01
                    send_frame(conn, write_lock, 0x00, 0x01, sid, body)
        except OSError:
            return
        finally:
            conn.close()

    def serve():
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return t


def start_unix_l4_server(sock_path, stop_event, tls_ctx=None, expect_ppv2=True):
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o666)
    srv.listen(32)
    srv.settimeout(0.2)

    def handle_conn(conn):
        try:
            conn.settimeout(5.0)
            src_ip = "none"
            if expect_ppv2:
                src_ip, _, _, _ = parse_ppv2(conn)
            active = tls_ctx.wrap_socket(conn, server_side=True) if tls_ctx else conn
            try:
                data = active.recv(4096)
                tag = "tls" if tls_ctx else "tcp"
                active.sendall(f"ppv2-{tag}:{src_ip}:{data.decode('utf-8')}".encode("utf-8"))
            finally:
                active.close()
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def serve():
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return t


def start_tcp_echo_server(port, stop_event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(32)
    srv.settimeout(0.2)

    def handle_conn(conn):
        try:
            conn.settimeout(10.0)
            while not stop_event.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    return
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def serve():
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return t


def start_tcp_tls_banner_server(port, tls_ctx, banner, stop_event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(32)
    srv.settimeout(0.2)

    def handle_conn(conn):
        try:
            conn.settimeout(5.0)
            with tls_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                _ = tls_conn.recv(64)
                tls_conn.sendall(banner.encode("utf-8"))
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def serve():
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return t


def wait_port(port, proc, log_path, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"raddy exited early ({proc.returncode}): {log_path.read_text()}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} not ready: {log_path.read_text()}")


def http_request(port, path, host="v06.test", extra_headers=None, source_ip=None, timeout=5.0):
    src = (source_ip, 0) if source_ip else None
    with socket.create_connection(("127.0.0.1", port), timeout=timeout, source_address=src) as sock:
        sock.settimeout(timeout)
        lines = [f"GET {path} HTTP/1.1", f"Host: {host}", "Connection: close"]
        for k, v in (extra_headers or {}).items():
            lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        resp = HTTPResponse(sock)
        resp.begin()
        body = resp.read().decode("utf-8")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body


def open_ws(port, host, path="/ws", extra_headers=None, source_ip=None):
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    src = (source_ip, 0) if source_ip else None
    ws = socket.create_connection(("127.0.0.1", port), timeout=5.0, source_address=src)
    try:
        ws.settimeout(5.0)
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in (extra_headers or {}).items():
            lines.append(f"{k}: {v}")
        ws.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            chunk = ws.recv(4096)
            assert chunk, "ws handshake closed"
            raw.extend(chunk)
        head_text = bytes(raw).split(b"\r\n\r\n", 1)[0].decode("latin1")
        assert "101 Switching Protocols" in head_text, head_text
        assert expected_accept in head_text, head_text
        hdrs = {}
        for line in head_text.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return ws, hdrs
    except BaseException:
        ws.close()
        raise


def tls_l4_probe(port, sni, trust_ctx, payload="ping", source_ip=None):
    src = (source_ip, 0) if source_ip else None
    with socket.create_connection(("127.0.0.1", port), timeout=5.0, source_address=src) as raw:
        with trust_ctx.wrap_socket(raw, server_hostname=sni) as tls_conn:
            tls_conn.settimeout(5.0)
            tls_conn.sendall(payload.encode("utf-8"))
            return tls_conn.recv(4096).decode("utf-8")


def wait_until(predicate, timeout=5.0, message="condition timed out"):
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except (AssertionError, OSError) as exc:
            last_err = exc
        time.sleep(0.05)
    raise AssertionError(f"{message}: {last_err}")


def run_exemption_and_idle_tunnel_checks(binary, root, sock_http, multi_loopback, stop_event):
    """Verify trusted_proxies exemption from max_connections_per_ip, HTTP streaming survival past
    request_timeout (default stream_idle_timeout off), and Layer 4 idle_timeout off."""
    http2_port, tcp_idle_port, tcp_echo_port = reserve_ports(3)
    start_tcp_echo_server(tcp_echo_port, stop_event)

    cfg2 = root / "Raddyfile.idle"
    cfg2.write_text(
        f"""{{
    auto_https off
    default_bind 127.0.0.1
    http_port {http2_port}
    request_timeout 1s
    max_connections_per_ip 1
    servers {{
        trusted_proxies static 127.0.0.1/32
    }}
}}

http://exempt.test:{http2_port} {{
    reverse_proxy unix/{sock_http}
}}

tcp://127.0.0.1:{tcp_idle_port} {{
    idle_timeout off
    proxy 127.0.0.1:{tcp_echo_port}
}}
"""
    )

    log2 = root / "raddy_idle.log"
    with ExitStack() as stack:
        lf = stack.enter_context(open(log2, "wb"))
        proc2 = subprocess.Popen(
            [binary, "run", "--config", str(cfg2)],
            stdout=lf,
            stderr=subprocess.STDOUT,
        )
        stack.callback(stop, proc2)
        wait_port(http2_port, proc2, log2)
        wait_port(tcp_idle_port, proc2, log2)

        # A. trusted_proxies exemption from max_connections_per_ip 1:
        # Trusted peer 127.0.0.1 can open >1 concurrent live WebSocket tunnels
        ws_a, _ = open_ws(http2_port, "exempt.test", source_ip="127.0.0.1")
        ws_b, _ = open_ws(http2_port, "exempt.test", source_ip="127.0.0.1")
        try:
            ws_a.sendall(b"aaa")
            ws_b.sendall(b"bbb")
            assert recv_exact(ws_a, 3) == b"aaa"
            assert recv_exact(ws_b, 3) == b"bbb"
        finally:
            ws_a.close()
            ws_b.close()

        # Untrusted peer 127.0.0.3 is still capped at max_connections_per_ip 1
        if multi_loopback:
            ws_u, _ = open_ws(http2_port, "exempt.test", source_ip="127.0.0.3")
            try:
                ws_u.sendall(b"u1")
                assert recv_exact(ws_u, 2) == b"u1"
                rejected = False
                try:
                    http_request(http2_port, "/check", host="exempt.test", source_ip="127.0.0.3")
                except Exception:
                    rejected = True
                assert rejected, "untrusted peer 127.0.0.3 exceeded max_connections_per_ip 1"
            finally:
                ws_u.close()
            wait_until(
                lambda: http_request(http2_port, "/check", host="exempt.test", source_ip="127.0.0.3")[0]
                == 200,
                message="untrusted peer slot did not release after WS close",
            )

        # B & C in parallel: HTTP idle stream past request_timeout (1s -> 2.2s idle)
        # AND L4 idle_timeout off surviving 2.2s idle
        def check_http_idle_stream():
            st, _, body = http_request(
                http2_port, "/slow-stream", host="exempt.test", source_ip="127.0.0.1", timeout=6.0
            )
            assert st == 200 and body == "part1-part2", (st, body)

        def check_l4_idle_off():
            with socket.create_connection(("127.0.0.1", tcp_idle_port), timeout=5.0) as s:
                s.settimeout(5.0)
                s.sendall(b"before")
                assert recv_exact(s, 6) == b"before"
                time.sleep(2.2)
                s.sendall(b"after")
                assert recv_exact(s, 5) == b"after"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_http = pool.submit(check_http_idle_stream)
            f_l4 = pool.submit(check_l4_idle_off)
            f_http.result()
            f_l4.result()


def main(binary):
    multi_loopback = can_bind_ip("127.0.0.2") and can_bind_ip("127.0.0.3")
    if sys.platform.startswith("linux"):
        assert multi_loopback, "Linux must support binding 127.0.0.2 and 127.0.0.3"

    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="raddy-v06-")))
        stop_event = threading.Event()
        stack.callback(stop_event.set)

        http_port, https_port, tcp_l4_port, l4_inline_port, l4_file_port, l4_default_port = (
            reserve_ports(6)
        )

        # Certificates
        h2_cert = make_cert(root, "h2", "DNS:h2.test,DNS:localhost,IP:127.0.0.1")
        l4_unix_cert = make_cert(root, "l4unix", "DNS:l4.unix.test")
        l4_ip_cert = make_cert(root, "l4ip", "DNS:ip.l4.test")

        trust = ssl.create_default_context()
        for pem, _ in (h2_cert, l4_unix_cert, l4_ip_cert):
            trust.load_verify_locations(str(pem))

        # Backends
        sock_http = root / "http.sock"
        sock_h2c = root / "h2c.sock"
        sock_h2c_iso = root / "h2c_iso.sock"
        sock_l4_tls = root / "l4_tls.sock"
        sock_l4_tcp = root / "l4_tcp.sock"
        h2c_hold_release = threading.Event()
        h2c_stats = {"accepts": 0, "held": 0, "lock": threading.Lock()}
        h2c_iso_hold_release = threading.Event()
        h2c_iso_stats = {"accepts": 0, "held": 0, "lock": threading.Lock()}
        start_unix_http_ws_server(sock_http, stop_event)
        start_unix_h2c_server(
            sock_h2c,
            stop_event,
            max_concurrent_streams=2,
            hold_release=h2c_hold_release,
            stats=h2c_stats,
        )
        start_unix_h2c_server(
            sock_h2c_iso,
            stop_event,
            max_concurrent_streams=100,
            hold_release=h2c_iso_hold_release,
            stats=h2c_iso_stats,
        )

        l4_unix_tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        l4_unix_tls_ctx.load_cert_chain(str(l4_unix_cert[0]), str(l4_unix_cert[1]))
        start_unix_l4_server(sock_l4_tls, stop_event, tls_ctx=l4_unix_tls_ctx, expect_ppv2=True)
        start_unix_l4_server(sock_l4_tcp, stop_event, tls_ctx=None, expect_ppv2=True)

        l4_ip_tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        l4_ip_tls_ctx.load_cert_chain(str(l4_ip_cert[0]), str(l4_ip_cert[1]))
        start_tcp_tls_banner_server(l4_inline_port, l4_ip_tls_ctx, "l4-inline", stop_event)
        start_tcp_tls_banner_server(l4_file_port, l4_ip_tls_ctx, "l4-file", stop_event)
        start_tcp_tls_banner_server(l4_default_port, l4_ip_tls_ctx, "l4-default", stop_event)

        # Dynamic CIDR file (initially 127.0.0.2/32)
        cidrs_path = root / "mobile.cidrs"
        cidrs_path.write_text("# v0.6.0 CIDR list\n127.0.0.2/32\n")

        # Raddyfile covering all v0.6.0 features (using Caddy v2 { servers { ... } } block)
        cfg_path = root / "Raddyfile"
        cfg_path.write_text(
            f"""{{
    auto_https off
    default_bind 127.0.0.1
    http_port {http_port}
    https_port {https_port}
    servers {{
        trusted_proxies static 127.0.0.1/32 cloudflare
        client_ip_headers CF-Connecting-IP X-Forwarded-For
    }}
}}

http://unix.test:{http_port} {{
    reverse_proxy unix/{sock_http}
}}

http://hdrs.test:{http_port} {{
    handle /h2c-iso* {{
        reverse_proxy unix/{sock_h2c_iso} {{
            flush_interval -1
            header_up X-Real-IP {{client_ip}}
            header_up X-Forwarded-For {{client_ip}}
            transport http {{
                versions h2c 2
            }}
        }}
    }}
    handle /h2c* {{
        reverse_proxy unix/{sock_h2c} {{
            flush_interval -1
            header_up X-Real-IP {{client_ip}}
            header_up X-Forwarded-For {{client_ip}}
            transport http {{
                versions h2c 2
                max_streams_per_conn auto
            }}
        }}
    }}
    handle {{
        reverse_proxy unix/{sock_http} {{
            header_up X-Real-IP {{client_ip}}
            header_up X-Forwarded-For {{client_ip}}
        }}
    }}
}}

http://trust.test:{http_port} {{
    handle /whoami {{
        respond "client={{client_ip}} remote={{remote_host}}" 200
    }}
    @cf_mobile {{
        client_ip 198.51.100.0/24
    }}
    handle @cf_mobile {{
        header X-Matched cf-mobile
        reverse_proxy unix/{sock_http}
    }}
    handle {{
        header X-Matched other
        reverse_proxy unix/{sock_http}
    }}
}}

http://iproute.test:{http_port} {{
    @mobile_file {{
        remote_ip_file {cidrs_path}
    }}
    handle @mobile_file {{
        respond "http-file" 200
    }}
    @inline_ip {{
        remote_ip 127.0.0.1/32
    }}
    handle @inline_ip {{
        respond "http-inline" 200
    }}
    handle {{
        respond "http-default" 200
    }}
}}

https://h2.test:{https_port} {{
    tls {h2_cert[0]} {h2_cert[1]}
    respond "h2-ok" 200
}}

tls://l4.unix.test:{https_port} {{
    proxy unix/{sock_l4_tls} {{
        proxy_protocol v2
    }}
}}

tls://ip.l4.test:{https_port} {{
    handle remote_ip_file {cidrs_path} {{
        proxy 127.0.0.1:{l4_file_port}
    }}
    handle remote_ip 127.0.0.1/32 {{
        proxy 127.0.0.1:{l4_inline_port}
    }}
    proxy 127.0.0.1:{l4_default_port}
}}

tcp://127.0.0.1:{tcp_l4_port} {{
    proxy unix/{sock_l4_tcp} {{
        proxy_protocol v2
    }}
}}
"""
        )

        log_path = root / "raddy.log"
        log_file = stack.enter_context(open(log_path, "wb"))
        proc = subprocess.Popen(
            [binary, "run", "--config", str(cfg_path)],
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        stack.callback(stop, proc)
        for p in (http_port, https_port, tcp_l4_port):
            wait_port(p, proc, log_path)

        # 1. HTTP/1.1 over Unix domain socket (Host preserved)
        status, _, body = http_request(http_port, "/hello?x=1", host="unix.test")
        assert status == 200, f"unix http failed: {status} {body}"
        data = json.loads(body)
        assert data["host"] == "unix.test", f"Host not preserved: {data}"
        assert data["path"] == "/hello?x=1", f"Path mismatch: {data}"

        # 2. WebSocket upgrade + bidirectional echo over Unix domain socket
        ws, ws_hdrs = open_ws(http_port, "unix.test", path="/ws")
        with ws:
            assert ws_hdrs.get("x-upstream-host") == "unix.test", ws_hdrs
            payload = b"hello-unix-websocket-v0.6.0"
            ws.sendall(payload)
            assert recv_exact(ws, len(payload)) == payload

        # 2b. header_up X-Real-IP {client_ip} & X-Forwarded-For {client_ip} across HTTP/1.1,
        #     h2c+unix (versions h2c 2 + flush_interval -1), and WebSocket!
        st, _, b_h1 = http_request(
            http_port,
            "/h1",
            host="hdrs.test",
            extra_headers={"CF-Connecting-IP": "198.51.100.77"},
            source_ip="127.0.0.1",
        )
        assert st == 200, (st, b_h1)
        d_h1 = json.loads(b_h1)
        assert d_h1["x_real_ip"] == "198.51.100.77", d_h1
        assert d_h1["xff"] == "198.51.100.77" and d_h1["xff_count"] == 1, d_h1

        st, _, b_h2c = http_request(
            http_port,
            "/h2c/check",
            host="hdrs.test",
            extra_headers={"CF-Connecting-IP": "198.51.100.77", "X-Forwarded-Proto": "https"},
            source_ip="127.0.0.1",
        )
        assert st == 200, (st, b_h2c)
        d_h2c = json.loads(b_h2c)
        assert d_h2c["x_real_ip"] == "198.51.100.77", d_h2c
        assert d_h2c["xff"] == "198.51.100.77" and d_h2c["xff_count"] == 1, d_h2c
        assert d_h2c["xfp"] == "https", d_h2c
        assert d_h2c["cf"] == "198.51.100.77", d_h2c

        # 2c. Default isolated h2c+unix (max_streams_per_conn = 1):
        #     sequential requests reuse 1 warm keepalive connection (accepts == 1),
        #     while concurrent held streams get isolated dedicated connections (accepts >= 2, >= 3)!
        for i in range(3):
            st_i, _, b_i = http_request(
                http_port,
                f"/h2c-iso/seq-{i}",
                host="hdrs.test",
                extra_headers={"CF-Connecting-IP": "198.51.100.77"},
                source_ip="127.0.0.1",
            )
            assert st_i == 200 and json.loads(b_i)["path"] == f"/h2c-iso/seq-{i}", (st_i, b_i)
        assert h2c_iso_stats["accepts"] == 1, f"expected warm keepalive reuse: {h2c_iso_stats}"
        with ThreadPoolExecutor(max_workers=4) as iso_pool:
            iso_held = [
                iso_pool.submit(
                    http_request, http_port, "/h2c-iso/hold", "hdrs.test", None, "127.0.0.1", 8.0
                )
                for _ in range(2)
            ]
            try:
                wait_until(
                    lambda: h2c_iso_stats["held"] == 2,
                    timeout=5.0,
                    message="expected 2 held isolated h2c streaming responses",
                )
                assert h2c_iso_stats["accepts"] >= 2, (
                    f"expected isolated dedicated connections for concurrent streams: {h2c_iso_stats}"
                )
                st_c, _, b_c = http_request(
                    http_port, "/h2c-iso/concurrent", host="hdrs.test", source_ip="127.0.0.1", timeout=4.0
                )
                assert st_c == 200 and json.loads(b_c)["path"] == "/h2c-iso/concurrent", (st_c, b_c)
                assert h2c_iso_stats["accepts"] >= 3, (
                    f"expected 3rd isolated connection while 2 streams held: {h2c_iso_stats}"
                )
            finally:
                h2c_iso_hold_release.set()
            for fut in iso_held:
                st_h, _, b_h = fut.result(timeout=5.0)
                assert st_h == 200 and b_h == "held:done", (st_h, b_h)

        # 2d. Multiplexed h2c+unix (max_streams_per_conn auto) scales out past upstream
        #     SETTINGS_MAX_CONCURRENT_STREAMS (2):
        #     conn1 is already warmed up with SETTINGS=2 (accepts == 1). Hold 2 streaming
        #     responses open on conn1, then verify requests #3 & #4 scale out to conn2 cleanly!
        assert h2c_stats["accepts"] == 1, h2c_stats
        with ThreadPoolExecutor(max_workers=4) as h2c_pool:
            held_futs = [
                h2c_pool.submit(http_request, http_port, "/h2c/hold", "hdrs.test", None, "127.0.0.1", 8.0)
                for _ in range(2)
            ]
            try:
                wait_until(
                    lambda: h2c_stats["held"] == 2,
                    timeout=5.0,
                    message="expected 2 held h2c streaming responses on conn1",
                )
                assert h2c_stats["accepts"] == 1, h2c_stats
                over_futs = [
                    h2c_pool.submit(
                        http_request, http_port, f"/h2c/overflow-{i}", "hdrs.test", None, "127.0.0.1", 4.0
                    )
                    for i in range(2)
                ]
                for fut in over_futs:
                    st_o, _, b_o = fut.result(timeout=4.0)
                    assert st_o == 200 and json.loads(b_o)["path"].startswith("/h2c/overflow-"), (st_o, b_o)
                assert h2c_stats["accepts"] >= 2, f"expected h2c pool scale-out to conn2: {h2c_stats}"
            finally:
                h2c_hold_release.set()
            for fut in held_futs:
                st_h, _, b_h = fut.result(timeout=5.0)
                assert st_h == 200 and b_h == "held:done", (st_h, b_h)

        ws_hdr, ws_hdr_map = open_ws(
            http_port,
            "hdrs.test",
            path="/ws",
            extra_headers={"CF-Connecting-IP": "198.51.100.88"},
            source_ip="127.0.0.1",
        )
        with ws_hdr:
            assert ws_hdr_map.get("x-upstream-real-ip") == "198.51.100.88", ws_hdr_map
            assert ws_hdr_map.get("x-upstream-xff") == "198.51.100.88", ws_hdr_map
            ws_hdr.sendall(b"ws-hdr-ok")
            assert recv_exact(ws_hdr, 9) == b"ws-hdr-ok"

        # 3. Layer 4 tls:// & tcp:// over Unix domain sockets with PROXY protocol v2
        got_tls = tls_l4_probe(https_port, "l4.unix.test", trust, payload="hello-l4-tls")
        assert got_tls == "ppv2-tls:127.0.0.1:hello-l4-tls", f"bad L4 TLS PPv2: {got_tls!r}"

        with socket.create_connection(("127.0.0.1", tcp_l4_port), timeout=5.0) as raw_tcp:
            raw_tcp.settimeout(5.0)
            raw_tcp.sendall(b"hello-l4-tcp")
            got_tcp = raw_tcp.recv(4096).decode("utf-8")
        assert got_tcp == "ppv2-tcp:127.0.0.1:hello-l4-tcp", f"bad L4 TCP PPv2: {got_tcp!r}"

        # 4. trusted_proxies + client_ip_headers:
        #    (a) trusted peer with authoritative CF-Connecting-IP + spoofed XFF must rebuild
        #        XFF from the verified CF-Connecting-IP instead of leaking spoofed XFF entries
        status, hdrs, body = http_request(
            http_port,
            "/check",
            host="trust.test",
            extra_headers={
                "CF-Connecting-IP": "198.51.100.42",
                "X-Forwarded-For": "203.0.113.9",
            },
            source_ip="127.0.0.1",
        )
        assert status == 200 and hdrs.get("x-matched") == "cf-mobile", (status, hdrs, body)
        up = json.loads(body)
        assert up["xff"] == "198.51.100.42, 127.0.0.1", f"expected safe rebuilt XFF without spoofed prefix: {up}"

        #    (a2) trusted peer sending only X-Forwarded-For (no CF-Connecting-IP) preserves XFF chain
        status, hdrs, body = http_request(
            http_port,
            "/check",
            host="trust.test",
            extra_headers={
                "X-Forwarded-For": "198.51.100.55",
            },
            source_ip="127.0.0.1",
        )
        assert status == 200 and hdrs.get("x-matched") == "cf-mobile", (status, hdrs, body)
        up = json.loads(body)
        assert up["xff"] == "198.51.100.55, 127.0.0.1", f"expected XFF append when XFF-only: {up}"

        #    (b) trusted peer with CF-Connecting-IP WITHOUT XFF synthesizes "client, peer"
        #        and preserves incoming X-Forwarded-Proto: https
        status, hdrs, body = http_request(
            http_port,
            "/cf-only",
            host="trust.test",
            extra_headers={
                "CF-Connecting-IP": "198.51.100.7",
                "X-Forwarded-Proto": "https",
            },
            source_ip="127.0.0.1",
        )
        assert status == 200 and hdrs.get("x-matched") == "cf-mobile", (status, hdrs, body)
        up = json.loads(body)
        assert up["xff"] == "198.51.100.7, 127.0.0.1", f"expected synthesized XFF: {up}"
        assert up["xfp"] == "https", f"expected X-Forwarded-Proto preserved: {up}"

        status, _, whoami = http_request(
            http_port,
            "/whoami",
            host="trust.test",
            extra_headers={"CF-Connecting-IP": "198.51.100.42"},
            source_ip="127.0.0.1",
        )
        assert status == 200 and whoami == "client=198.51.100.42 remote=127.0.0.1", whoami

        # 5. Source-IP routing (HTTP + Layer 4) & SIGUSR1 CIDR reload
        status, _, body = http_request(http_port, "/", host="iproute.test", source_ip="127.0.0.1")
        assert status == 200 and body == "http-inline", (status, body)
        assert tls_l4_probe(https_port, "ip.l4.test", trust, source_ip="127.0.0.1") == "l4-inline"

        if multi_loopback:
            # Untrusted peer 127.0.0.3 spoofing CF-Connecting-IP, XFF, and X-Forwarded-Proto:
            # CF-Connecting-IP must be STRIPPED before reaching upstream, XFF overwritten, XFP reset
            status, hdrs, body = http_request(
                http_port,
                "/check",
                host="trust.test",
                extra_headers={
                    "CF-Connecting-IP": "1.2.3.4",
                    "X-Forwarded-For": "198.51.100.42",
                    "X-Forwarded-Proto": "https",
                },
                source_ip="127.0.0.3",
            )
            assert status == 200 and hdrs.get("x-matched") == "other", (status, hdrs, body)
            up = json.loads(body)
            assert up["cf"] == "", f"untrusted CF-Connecting-IP must be stripped: {up}"
            assert up["xff"] == "127.0.0.3", f"untrusted XFF must be overwritten: {up}"
            assert up["xfp"] == "http", f"untrusted X-Forwarded-Proto must not be trusted: {up}"

            # Also verify untrusted peer on h2c+unix gets CF-Connecting-IP stripped & {client_ip} == peer
            st, _, b_h2c_u = http_request(
                http_port,
                "/h2c/spoof",
                host="hdrs.test",
                extra_headers={"CF-Connecting-IP": "1.2.3.4"},
                source_ip="127.0.0.3",
            )
            assert st == 200, (st, b_h2c_u)
            d_h2c_u = json.loads(b_h2c_u)
            assert d_h2c_u["cf"] == "", f"untrusted CF header leaked to h2c upstream: {d_h2c_u}"
            assert d_h2c_u["x_real_ip"] == "127.0.0.3", d_h2c_u
            assert d_h2c_u["xff"] == "127.0.0.3" and d_h2c_u["xff_count"] == 1, d_h2c_u

            status, _, whoami = http_request(
                http_port,
                "/whoami",
                host="trust.test",
                extra_headers={"CF-Connecting-IP": "198.51.100.42"},
                source_ip="127.0.0.3",
            )
            assert status == 200 and whoami == "client=127.0.0.3 remote=127.0.0.3", whoami

            # Source-IP before SIGUSR1 reload: 127.0.0.2 -> file, 127.0.0.3 -> default
            assert http_request(http_port, "/", host="iproute.test", source_ip="127.0.0.2")[2] == "http-file"
            assert http_request(http_port, "/", host="iproute.test", source_ip="127.0.0.3")[2] == "http-default"
            assert tls_l4_probe(https_port, "ip.l4.test", trust, source_ip="127.0.0.2") == "l4-file"
            assert tls_l4_probe(https_port, "ip.l4.test", trust, source_ip="127.0.0.3") == "l4-default"

            # Update CIDR file (127.0.0.2 -> 127.0.0.3) and send SIGUSR1
            cidrs_path.write_text("# reloaded\n127.0.0.3/32\n")
            proc.send_signal(signal.SIGUSR1)

            def reloaded():
                assert (
                    http_request(http_port, "/", host="iproute.test", source_ip="127.0.0.3")[2]
                    == "http-file"
                )
                assert (
                    http_request(http_port, "/", host="iproute.test", source_ip="127.0.0.2")[2]
                    == "http-default"
                )
                assert tls_l4_probe(https_port, "ip.l4.test", trust, source_ip="127.0.0.3") == "l4-file"
                assert tls_l4_probe(https_port, "ip.l4.test", trust, source_ip="127.0.0.2") == "l4-default"
                return True

            wait_until(reloaded, timeout=5.0, message="SIGUSR1 CIDR reload did not take effect")

        # 6. Default h2_keepalive_interval off: 0 unsolicited PING frames over 2.5s idle window
        h2_ctx = ssl.create_default_context()
        h2_ctx.load_verify_locations(str(h2_cert[0]))
        h2_ctx.set_alpn_protocols(["h2"])
        with socket.create_connection(("127.0.0.1", https_port), timeout=5.0) as raw_h2:
            with h2_ctx.wrap_socket(raw_h2, server_hostname="h2.test") as h2:
                assert h2.selected_alpn_protocol() == "h2", h2.selected_alpn_protocol()
                h2.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                h2.settimeout(2.0)
                seen_server_settings = False
                pings = 0
                while not seen_server_settings:
                    fh = recv_exact(h2, 9)
                    flen = int.from_bytes(fh[0:3], "big")
                    ftype, fflags = fh[3], fh[4]
                    if flen:
                        _ = recv_exact(h2, flen)
                    if ftype == 0x06:
                        pings += 1
                    elif ftype == 0x04 and not (fflags & 0x01):
                        seen_server_settings = True
                        h2.sendall(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")

                idle_end = time.monotonic() + 2.5
                h2.settimeout(0.25)
                while time.monotonic() < idle_end:
                    try:
                        fh = h2.recv(9)
                    except socket.timeout:
                        continue
                    if not fh:
                        raise AssertionError("H2 connection closed unexpectedly while idle")
                    while len(fh) < 9:
                        more = h2.recv(9 - len(fh))
                        if not more:
                            raise AssertionError("truncated H2 frame header")
                        fh += more
                    flen = int.from_bytes(fh[0:3], "big")
                    ftype = fh[3]
                    if flen:
                        _ = recv_exact(h2, flen)
                    if ftype == 0x06:
                        pings += 1
                    elif ftype == 0x07:
                        raise AssertionError("received unexpected GOAWAY while idle")
                assert pings == 0, f"expected 0 HTTP/2 PING frames, saw {pings}"

        # 7. trusted_proxies exemption from max_connections_per_ip + idle HTTP stream & L4 idle_timeout off
        run_exemption_and_idle_tunnel_checks(binary, root, sock_http, multi_loopback, stop_event)

        print(
            json.dumps(
                {
                    "unix_http_ws": "ok",
                    "header_up_client_ip_h1_h2c_ws": "ok",
                    "unix_l4_ppv2": "ok",
                    "trusted_proxies_and_stripping": "ok" if multi_loopback else "partial_single_loopback",
                    "source_ip_and_reload": "ok" if multi_loopback else "partial_single_loopback",
                    "h2_no_ping_2_5s": "ok",
                    "per_ip_exemption_and_idle_tunnels": "ok",
                }
            )
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <raddy-binary>")
    main(sys.argv[1])
