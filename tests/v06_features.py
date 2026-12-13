"""Integration tests for Raddy v0.6.0 features:
- HTTP/1.1 & WebSocket reverse proxy over Unix domain sockets (Host preserved)
- Layer 4 tls:// & tcp:// over Unix domain sockets with outgoing PROXY protocol v2
- Source-IP routing (remote_ip / remote_ip_file) in HTTP & Layer 4 + SIGUSR1 live CIDR reload
- trusted_proxies + client_ip_headers anti-spoofing, XFF append vs overwrite, {client_ip}
- Default h2_keepalive_interval off (zero unsolicited HTTP/2 PING frames over idle window)
"""

import base64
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
            conn.settimeout(5.0)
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
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()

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
                        f"X-Upstream-Host: {headers.get('host', '')}\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(resp)
                    # Echo raw WebSocket payload bytes back
                    if rest:
                        conn.sendall(rest)
                    while True:
                        data = conn.recv(4096)
                        if not data:
                            return
                        conn.sendall(data)

                body = json.dumps(
                    {
                        "method": method,
                        "path": path,
                        "host": headers.get("host", ""),
                        "xff": headers.get("x-forwarded-for", ""),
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


def http_request(port, path, host="v06.test", extra_headers=None, source_ip=None):
    src = (source_ip, 0) if source_ip else None
    with socket.create_connection(("127.0.0.1", port), timeout=5.0, source_address=src) as sock:
        lines = [f"GET {path} HTTP/1.1", f"Host: {host}", "Connection: close"]
        for k, v in (extra_headers or {}).items():
            lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        resp = HTTPResponse(sock)
        resp.begin()
        body = resp.read().decode("utf-8")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body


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
        except AssertionError as exc:
            last_err = exc
        except OSError as exc:
            last_err = exc
        time.sleep(0.05)
    raise AssertionError(f"{message}: {last_err}")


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
        sock_l4_tls = root / "l4_tls.sock"
        sock_l4_tcp = root / "l4_tcp.sock"
        start_unix_http_ws_server(sock_http, stop_event)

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

        # Raddyfile covering all v0.6.0 features
        cfg_path = root / "Raddyfile"
        cfg_path.write_text(
            f"""{{
    auto_https off
    default_bind 127.0.0.1
    http_port {http_port}
    https_port {https_port}
    trusted_proxies 127.0.0.1/32 cloudflare
    client_ip_headers CF-Connecting-IP X-Forwarded-For
}}

http://unix.test:{http_port} {{
    reverse_proxy unix/{sock_http}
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
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        with socket.create_connection(("127.0.0.1", http_port), timeout=5.0) as ws:
            ws.settimeout(5.0)
            ws.sendall(
                (
                    "GET /ws HTTP/1.1\r\n"
                    "Host: unix.test\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                chunk = ws.recv(4096)
                assert chunk, "ws handshake closed"
                raw.extend(chunk)
            head_text = bytes(raw).split(b"\r\n\r\n", 1)[0].decode("latin1")
            assert "101 Switching Protocols" in head_text, head_text
            assert expected_accept in head_text, head_text
            assert "x-upstream-host: unix.test" in head_text.lower(), head_text
            payload = b"hello-unix-websocket-v0.6.0"
            ws.sendall(payload)
            echoed = recv_exact(ws, len(payload))
            assert echoed == payload, f"ws echo mismatch: {echoed!r}"

        # 3. Layer 4 tls:// & tcp:// over Unix domain sockets with PROXY protocol v2
        got_tls = tls_l4_probe(https_port, "l4.unix.test", trust, payload="hello-l4-tls")
        assert got_tls == "ppv2-tls:127.0.0.1:hello-l4-tls", f"bad L4 TLS PPv2: {got_tls!r}"

        with socket.create_connection(("127.0.0.1", tcp_l4_port), timeout=5.0) as raw_tcp:
            raw_tcp.settimeout(5.0)
            raw_tcp.sendall(b"hello-l4-tcp")
            got_tcp = raw_tcp.recv(4096).decode("utf-8")
        assert got_tcp == "ppv2-tcp:127.0.0.1:hello-l4-tcp", f"bad L4 TCP PPv2: {got_tcp!r}"

        # 4. trusted_proxies + client_ip_headers (trusted append vs untrusted spoof rejection)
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
        assert up["xff"] == "203.0.113.9, 127.0.0.1", f"expected XFF append: {up}"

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
            # Untrusted peer 127.0.0.3 spoofing CF-Connecting-IP & XFF must be rejected
            status, hdrs, body = http_request(
                http_port,
                "/check",
                host="trust.test",
                extra_headers={
                    "CF-Connecting-IP": "198.51.100.42",
                    "X-Forwarded-For": "198.51.100.42",
                },
                source_ip="127.0.0.3",
            )
            assert status == 200 and hdrs.get("x-matched") == "other", (status, hdrs, body)
            up = json.loads(body)
            assert up["xff"] == "127.0.0.3", f"untrusted XFF must be overwritten: {up}"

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
                # Client connection preface + empty SETTINGS
                h2.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                h2.settimeout(2.0)
                # Expect server SETTINGS frame (type 0x04) and reply with SETTINGS ACK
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

                # Hold idle for 2.5s: expect zero PING frames (0x06) and no unexpected close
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

        print(
            json.dumps(
                {
                    "unix_http_ws": "ok",
                    "unix_l4_ppv2": "ok",
                    "trusted_proxies": "ok",
                    "source_ip_and_reload": "ok" if multi_loopback else "partial_single_loopback",
                    "h2_no_ping_2_5s": "ok",
                }
            )
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <raddy-binary>")
    main(sys.argv[1])
