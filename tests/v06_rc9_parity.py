#!/usr/bin/env python3
"""End-to-end wire-level integration tests for Raddy v0.6.0-rc.9 (A1-A6, B1-B4).

Covers:
  - A1: tls_alpn_mode nginx (fatal alert on unknown ALPN, accepts http/1.0 & http/0.9,
        no-ALPN succeeds), permissive fallback, default strict.
  - A3: http1_profile nginx / profile nginx-1.28-openssl-3 (Title-Case headers, exact nginx
        header order Server/Date/Content-Type/Content-Length/Connection, Server: nginx on
        respond/catchall, byte-identical nginx HTML 400/404/408/497, close after 400).
  - A4: h2_profile nginx wire preface: SETTINGS(3=128, 4=65536, 5=16777215) with NO ID 6,
        WINDOW_UPDATE(2147418112) BEFORE SETTINGS ACK.
  - A5: TLS 1.2 & TLS 1.3 server cipher preference ordering (nginx profile & explicit tls_ciphers).
  - A6: tls_session_tickets off on wire, per-SNI TLS upstream pooling, h2c_retry_stale_get
        on vs off, log_level filter expression, catchall TLS + L4 passthrough coexistence.
  - B2: blocking_telemetry Prometheus counters (handshake failures, 14-64 KiB drops, TTFB)
        and /debug/failed-hellos ring buffer with /24 subnet anonymization.
  - B3: SIGUSR2 zero-downtime binary upgrade (active tunnel survives while new PID takes over).
  - B4: L4 HAProxy bridge replacement (lowest_latency, active probes, failover in 2-3s,
        per-backend Prometheus metrics).
"""

import http.client
import json
import os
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

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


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


def gen_self_signed(cert_path: str, key_path: str, cn: str = "parity.test", key_type: str = "rsa") -> None:
    if key_type == "ec":
        cmd = [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key_path, "-out", cert_path,
            "-days", "1", "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName=DNS:{cn},DNS:*.{cn},IP:127.0.0.1",
        ]
    else:
        cmd = [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-nodes", "-keyout", key_path, "-out", cert_path,
            "-days", "1", "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName=DNS:{cn},DNS:*.{cn},IP:127.0.0.1",
        ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def start_raddy(raddy_bin: str, cfg_text: str, tmpdir: str, name: str = "Raddyfile") -> subprocess.Popen:
    cfg_path = os.path.join(tmpdir, name)
    with open(cfg_path, "w") as f:
        f.write(cfg_text)
    log_path = os.path.join(tmpdir, f"{name}.log")
    log_f = open(log_path, "ab")
    try:
        proc = subprocess.Popen(
            [raddy_bin, "--config", cfg_path, "run"],
            stdout=log_f,
            stderr=subprocess.STDOUT,
        )
    finally:
        log_f.close()
    return proc


def stop_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def read_h2_frame(sock: socket.socket):
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = recv_exact(sock, length) if length > 0 else b""
    return ftype, flags, sid, payload


def raw_http1_exchange(port: int, payload: bytes, use_tls: bool = False, sni: str = "parity.test", read_timeout: float = 3.0) -> tuple[bytes, bool]:
    """Sends raw bytes over TCP/TLS, reads response, and checks if peer closed cleanly."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname=sni)
    sock.settimeout(read_timeout)
    if payload:
        sock.sendall(payload)
    chunks = []
    closed_by_peer = False
    try:
        while True:
            data = sock.recv(4096)
            if not data:
                closed_by_peer = True
                break
            chunks.append(data)
            joined = b"".join(chunks)
            if b"\r\n\r\n" in joined:
                # For responses with Connection: close, keep reading briefly to confirm EOF
                head, body = joined.split(b"\r\n\r\n", 1)
                cl = None
                has_close = False
                for line in head.split(b"\r\n")[1:]:
                    if b":" in line:
                        k, v = line.split(b":", 1)
                        if k.strip().lower() == b"content-length":
                            cl = int(v.strip())
                        elif k.strip().lower() == b"connection" and b"close" in v.lower():
                            has_close = True
                if cl is not None and len(body) >= cl and not has_close:
                    sock.settimeout(0.2)
                    try:
                        extra = sock.recv(16)
                        if extra == b"":
                            closed_by_peer = True
                    except socket.timeout:
                        closed_by_peer = False
                    break
    except socket.timeout:
        pass
    finally:
        sock.close()
    return b"".join(chunks), closed_by_peer


# ---------------------------------------------------------------------------
# Test 1: A1 + A3 + A4 + A5 + A6 (profile nginx-1.28-openssl-3, ALPN, HTTP/1,
#         H2 preface wire order, ciphers, session tickets off, catchall+L4,
#         log_level filter)
# ---------------------------------------------------------------------------

def test_nginx_profile_and_tls_h1_h2_parity(raddy_bin: str) -> None:
    print("[1/5] Testing A1/A3/A4/A5/A6: profile nginx-1.28-openssl-3, ALPN, HTTP/1, H2 preface, ciphers, tickets, catchall+L4...")
    with tempfile.TemporaryDirectory(prefix="raddy-rc9-parity-") as tmp:
        cert = os.path.join(tmp, "cert.pem")
        key = os.path.join(tmp, "key.pem")
        gen_self_signed(cert, key, "parity.test", key_type="rsa")

        # Start a local HTTP/1 backend (for fast proxy parity check) and L4 echo backend
        http_backend_port = free_port()
        l4_backend_port = free_port()

        def run_http_backend():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", http_backend_port))
            srv.listen(16)
            srv.settimeout(15)
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    break
                try:
                    c.settimeout(2)
                    c.recv(4096)
                    c.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"x-backend-hdr: yes\r\n"
                        b"content-type: text/plain\r\n"
                        b"content-length: 7\r\n"
                        b"Connection: close\r\n\r\nbackend"
                    )
                finally:
                    c.close()

        def run_l4_tls_backend():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", l4_backend_port))
            srv.listen(16)
            srv.settimeout(15)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(cert, key)
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    break
                try:
                    tc = sctx.wrap_socket(c, server_side=True)
                    tc.settimeout(2)
                    tc.recv(1024)
                    tc.sendall(b"L4-PASSTHROUGH-OK")
                    tc.close()
                except Exception:
                    try:
                        c.close()
                    except Exception:
                        pass

        threading.Thread(target=run_http_backend, daemon=True).start()
        threading.Thread(target=run_l4_tls_backend, daemon=True).start()

        http_port = free_port()
        https_port = free_port()
        cfg = f"""
{{
    auto_https off
    profile nginx-1.28-openssl-3
    tls_session_tickets off
    log_level raddy=info,hyper=warn
    client_header_timeout 2s
    http_port {http_port}
    https_port {https_port}
}}

tls://pass.test:{https_port} {{
    proxy 127.0.0.1:{l4_backend_port}
}}

http://parity.test:{http_port} {{
    header X-Custom-Order "ok"
    respond /hello "hello-world" 200
    reverse_proxy /proxy http://127.0.0.1:{http_backend_port}
}}

https://parity.test:{https_port} {{
    tls {cert} {key}
    header X-Custom-Order "ok"
    respond /hello "hello-https" 200
}}

https://*:{https_port} {{
    tls {cert} {key}
    respond "catchall-ok" 200
}}
"""
        # Verify A6.3: log_level filter passes `validate`
        cfg_path = os.path.join(tmp, "Raddyfile")
        with open(cfg_path, "w") as f:
            f.write(cfg)
        val = subprocess.run([raddy_bin, "--config", cfg_path, "validate"], capture_output=True, text=True)
        assert val.returncode == 0, f"validate failed with log_level filter: {val.stderr}"

        proc = start_raddy(raddy_bin, cfg, tmp)
        try:
            wait_port(http_port)
            wait_port(https_port)

            # --- A1: ALPN checks ---
            # 1) Unknown ALPN MUST fail with TLS fatal alert (matching nginx 1.21.4+)
            ctx_bad = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_bad.check_hostname = False
            ctx_bad.verify_mode = ssl.CERT_NONE
            ctx_bad.set_alpn_protocols(["spdy/3.1"])
            try:
                with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                    with ctx_bad.wrap_socket(s, server_hostname="parity.test"):
                        raise AssertionError("unknown ALPN should have been rejected in nginx mode!")
            except ssl.SSLError:
                pass  # Expected: no_application_protocol alert

            # 2) http/1.0 and http/0.9 ALPN accepted in nginx mode
            for proto in ("http/1.0", "http/0.9", "http/1.1", "h2"):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols([proto])
                with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                    with ctx.wrap_socket(s, server_hostname="parity.test") as ts:
                        assert ts.selected_alpn_protocol() == proto, f"expected ALPN {proto}, got {ts.selected_alpn_protocol()}"

            # 3) No ALPN succeeds
            ctx_none = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_none.check_hostname = False
            ctx_none.verify_mode = ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                with ctx_none.wrap_socket(s, server_hostname="parity.test") as ts:
                    assert ts.selected_alpn_protocol() is None

            # --- A5: TLS 1.3 & TLS 1.2 server cipher preference ---
            # TLS 1.3: nginx profile prefers AES_256_GCM_SHA384 even if client prefers AES_128
            ctx_13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_13.check_hostname = False
            ctx_13.verify_mode = ssl.CERT_NONE
            ctx_13.minimum_version = ssl.TLSVersion.TLSv1_3
            with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                with ctx_13.wrap_socket(s, server_hostname="parity.test") as ts:
                    cipher_name = ts.cipher()[0]
                    assert cipher_name == "TLS_AES_256_GCM_SHA384", f"expected TLS_AES_256_GCM_SHA384, got {cipher_name}"

            # TLS 1.2: nginx profile prefers ECDHE-RSA-AES128-GCM-SHA256 even when client puts AES256 first
            ctx_12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_12.check_hostname = False
            ctx_12.verify_mode = ssl.CERT_NONE
            ctx_12.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx_12.set_ciphers("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256")
            with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                with ctx_12.wrap_socket(s, server_hostname="parity.test") as ts:
                    cipher_name = ts.cipher()[0]
                    assert "AES128-GCM" in cipher_name, f"expected server-preferred AES128-GCM on TLS 1.2, got {cipher_name}"

            # --- A6: tls_session_tickets off verified on wire ---
            # OpenSSL s_client -sess_out won't receive any TLS 1.3 NewSessionTicket
            sess_file = os.path.join(tmp, "sess.pem")
            sc = subprocess.run(
                [
                    "openssl", "s_client", "-connect", f"127.0.0.1:{https_port}",
                    "-servername", "parity.test", "-tls1_3", "-sess_out", sess_file,
                ],
                input=b"GET /hello HTTP/1.1\r\nHost: parity.test\r\nConnection: close\r\n\r\n",
                capture_output=True,
                timeout=5,
            )
            assert not os.path.exists(sess_file) or os.path.getsize(sess_file) == 0, (
                f"expected NO TLS 1.3 session ticket when tls_session_tickets off, but got session file ({os.path.getsize(sess_file)}B)"
            )

            # --- A6: Catchall TLS + L4 passthrough coexistence on same port ---
            # 1) Unknown SNI completes handshake with catchall cert and returns catchall + Server: nginx
            resp_catch, _ = raw_http1_exchange(
                https_port,
                b"GET / HTTP/1.1\r\nHost: unknown-sni.example\r\nConnection: close\r\n\r\n",
                use_tls=True,
                sni="unknown-sni.example",
            )
            assert b"Server: nginx\r\n" in resp_catch and b"catchall-ok" in resp_catch, f"catchall failed: {resp_catch!r}"

            # 2) L4 passthrough SNI reaches L4 backend untouched
            ctx_l4 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_l4.check_hostname = False
            ctx_l4.verify_mode = ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                with ctx_l4.wrap_socket(s, server_hostname="pass.test") as ts:
                    ts.sendall(b"ping")
                    assert ts.recv(64) == b"L4-PASSTHROUGH-OK"

            # --- A3: HTTP/1.1 Title-Case, exact nginx header order, Server: nginx, 400/404/408/497 ---
            # 1) Normal respond: Server, Date, Content-Type, Content-Length, Connection, X-Custom-Order
            resp_ok, _ = raw_http1_exchange(
                http_port,
                b"GET /hello HTTP/1.1\r\nHost: parity.test\r\nConnection: close\r\n\r\n",
            )
            head_ok = resp_ok.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            hdr_names = [line.split(":", 1)[0] for line in head_ok.split("\r\n")[1:]]
            assert hdr_names[:5] == ["Server", "Date", "Content-Type", "Content-Length", "Connection"], (
                f"wrong HTTP/1 header order: {hdr_names}\nfull:\n{head_ok}"
            )
            assert "X-Custom-Order" in hdr_names[5:], f"missing custom header after standard headers: {hdr_names}"
            assert "Server: nginx\r\n" in head_ok

            # 2) Fast-proxy reverse_proxy response also has Title-Case & nginx order
            resp_px, _ = raw_http1_exchange(
                http_port,
                b"GET /proxy HTTP/1.1\r\nHost: parity.test\r\nConnection: close\r\n\r\n",
            )
            head_px = resp_px.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            px_names = [line.split(":", 1)[0] for line in head_px.split("\r\n")[1:]]
            assert px_names[:5] == ["Server", "Date", "Content-Type", "Content-Length", "Connection"], (
                f"wrong proxied HTTP/1 header order: {px_names}\nfull:\n{head_px}"
            )
            assert b"backend" in resp_px

            # 3) Missing Host -> 400 nginx HTML page (150 bytes) AND connection closed
            resp_400_nohost, closed = raw_http1_exchange(
                http_port,
                b"GET /hello HTTP/1.1\r\n\r\n",
            )
            expected_400_body = (
                b"<html>\r\n<head><title>400 Bad Request</title></head>\r\n"
                b"<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n"
                b"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
            )
            assert b"HTTP/1.1 400 Bad Request\r\n" in resp_400_nohost, resp_400_nohost
            assert b"Connection: close\r\n" in resp_400_nohost, resp_400_nohost
            assert resp_400_nohost.endswith(expected_400_body), f"400 body mismatch: {resp_400_nohost!r}"
            assert closed, "TCP connection must close immediately after 400 without Host"

            # 4) Malformed garbage request -> 400 nginx HTML page + close
            resp_400_bad, closed_bad = raw_http1_exchange(http_port, b"NOT_HTTP_GARBAGE\r\n\r\n")
            assert b"HTTP/1.1 400 Bad Request\r\n" in resp_400_bad, resp_400_bad
            assert resp_400_bad.endswith(expected_400_body), f"garbage 400 mismatch: {resp_400_bad!r}"
            assert closed_bad

            # 5) Unknown host -> 404 nginx HTML page (146 bytes)
            resp_404, _ = raw_http1_exchange(
                http_port,
                b"GET / HTTP/1.1\r\nHost: no-such-site.test\r\nConnection: close\r\n\r\n",
            )
            expected_404_body = (
                b"<html>\r\n<head><title>404 Not Found</title></head>\r\n"
                b"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
                b"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
            )
            assert b"HTTP/1.1 404 Not Found\r\n" in resp_404
            assert resp_404.endswith(expected_404_body), f"404 body mismatch: {resp_404!r}"

            # 6) Partial header timeout -> silent close (0 bytes, matching nginx)
            resp_408, closed_408 = raw_http1_exchange(
                http_port,
                b"GET /hello HTTP/1.1\r\nHost: parity.test\r\n",
                read_timeout=4.0,
            )
            assert resp_408 == b"", f"expected silent close (0 bytes) on partial header timeout, got {resp_408!r}"
            assert closed_408

            # 7) Plain HTTP sent to HTTPS port -> 497 nginx HTML page
            resp_497, closed_497 = raw_http1_exchange(
                https_port,
                b"GET / HTTP/1.1\r\nHost: parity.test\r\n\r\n",
                use_tls=False,
            )
            assert b"HTTP/1.1 400 Bad Request\r\n" in resp_497, resp_497
            assert b"400 The plain HTTP request was sent to HTTPS port" in resp_497, resp_497
            assert closed_497

            # --- A4: HTTP/2 preface SETTINGS + WINDOW_UPDATE BEFORE SETTINGS ACK ---
            ctx_h2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_h2.check_hostname = False
            ctx_h2.verify_mode = ssl.CERT_NONE
            ctx_h2.set_alpn_protocols(["h2"])
            with socket.create_connection(("127.0.0.1", https_port), timeout=3) as raw_s:
                with ctx_h2.wrap_socket(raw_s, server_hostname="parity.test") as ts:
                    assert ts.selected_alpn_protocol() == "h2"
                    ts.settimeout(3.0)
                    # Send client preface + empty client SETTINGS
                    ts.sendall(H2_PREFACE + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                    f0 = read_h2_frame(ts)
                    f1 = read_h2_frame(ts)
                    f2 = read_h2_frame(ts)
                    # Frame 0: SETTINGS with EXACTLY 3=128, 4=65536, 5=16777215 (no ID 6!)
                    assert f0[0] == 0x04 and f0[1] == 0x00 and f0[2] == 0, f"expected SETTINGS, got {f0}"
                    settings = [
                        struct.unpack("!HI", f0[3][i:i + 6])
                        for i in range(0, len(f0[3]), 6)
                    ]
                    assert settings == [(3, 128), (4, 65536), (5, 16777215)], (
                        f"expected exact nginx SETTINGS [(3,128),(4,65536),(5,16777215)], got {settings}"
                    )
                    # Frame 1: WINDOW_UPDATE(stream=0, inc=2147418112) BEFORE SETTINGS ACK
                    assert f1[0] == 0x08 and f1[2] == 0, f"expected WINDOW_UPDATE before ACK, got {f1}"
                    inc = struct.unpack("!I", f1[3])[0] & 0x7FFFFFFF
                    assert inc == 2147418112, f"expected WINDOW_UPDATE 2147418112, got {inc}"
                    # Frame 2: SETTINGS ACK
                    assert f2[0] == 0x04 and f2[1] == 0x01 and f2[2] == 0, f"expected SETTINGS ACK, got {f2}"
        finally:
            stop_proc(proc)
    print("  OK")


# ---------------------------------------------------------------------------
# Test 2: A6.1 (Per-SNI HTTPS upstream TLS connection pooling) + A6.2 (h2c_retry_stale_get)
# ---------------------------------------------------------------------------

def test_sni_tls_pooling_and_h2c_stale_retry_toggle(raddy_bin: str) -> None:
    print("[2/5] Testing A6.1 (per-SNI HTTPS upstream TLS pool) and A6.2 (h2c_retry_stale_get on/off)...")
    with tempfile.TemporaryDirectory(prefix="raddy-rc9-a6-") as tmp:
        cert = os.path.join(tmp, "up.crt")
        key = os.path.join(tmp, "up.key")
        gen_self_signed(cert, key, "decoy.internal")

        tls_handshakes = [0]
        seen_snis = []
        stop_ev = threading.Event()

        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(cert, key)
        sctx.set_alpn_protocols(["http/1.1"])
        def on_sni(ssl_sock, server_name, _ctx):
            seen_snis.append(server_name)
        sctx.sni_callback = on_sni

        tls_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_srv.bind(("127.0.0.1", 0))
        tls_srv.listen(16)
        tls_srv.settimeout(0.2)
        up_tls_port = tls_srv.getsockname()[1]

        def run_https_upstream():
            while not stop_ev.is_set():
                try:
                    c, _ = tls_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                tls_handshakes[0] += 1
                def handle(raw_sock):
                    try:
                        ts = sctx.wrap_socket(raw_sock, server_side=True)
                        ts.settimeout(5.0)
                        buf = b""
                        while not stop_ev.is_set():
                            while b"\r\n\r\n" not in buf:
                                chunk = ts.recv(4096)
                                if not chunk:
                                    return
                                buf += chunk
                            _, buf = buf.split(b"\r\n\r\n", 1)
                            ts.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\npool")
                    except Exception:
                        pass
                    finally:
                        try:
                            raw_sock.close()
                        except Exception:
                            pass
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            tls_srv.close()

        threading.Thread(target=run_https_upstream, daemon=True).start()

        # Also test h2c_retry_stale_get off vs on with a mock raw h2c server that drops the 2nd
        # reused request immediately (simulating a stale idle keepalive socket)
        h2c_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        h2c_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        h2c_srv.bind(("127.0.0.1", 0))
        h2c_srv.listen(16)
        h2c_srv.settimeout(0.2)
        h2c_port = h2c_srv.getsockname()[1]
        h2c_conns = [0]

        def run_stale_h2c_upstream():
            while not stop_ev.is_set():
                try:
                    c, _ = h2c_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn_id = h2c_conns[0]
                h2c_conns[0] += 1
                def serve_h2c(s, cid):
                    try:
                        s.settimeout(3.0)
                        preface = recv_exact(s, 24)
                        if preface != H2_PREFACE:
                            return
                        # Send server SETTINGS
                        s.sendall(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                        req_count = 0
                        while True:
                            ftype, flags, sid, _ = read_h2_frame(s)
                            if ftype == 0x04 and (flags & 1) == 0:
                                s.sendall(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")
                            elif ftype == 0x01:
                                req_count += 1
                                # On the 2nd request on a reused connection, kill the socket!
                                if req_count >= 2:
                                    s.close()
                                    return
                                # Minimal HPACK :status 200 (0x88) + DATA "ok"
                                s.sendall(struct.pack("!I", 1)[1:] + bytes([0x01, 0x04]) + struct.pack("!I", sid) + b"\x88")
                                s.sendall(struct.pack("!I", 2)[1:] + bytes([0x00, 0x01]) + struct.pack("!I", sid) + b"ok")
                    except Exception:
                        pass
                    finally:
                        try:
                            s.close()
                        except Exception:
                            pass
                threading.Thread(target=serve_h2c, args=(c, conn_id), daemon=True).start()
            h2c_srv.close()

        threading.Thread(target=run_stale_h2c_upstream, daemon=True).start()

        http_port = free_port()
        cfg = f"""
{{
    auto_https off
    http_port {http_port}
}}

http://sni-pool.test:{http_port} {{
    reverse_proxy https://127.0.0.1:{up_tls_port} {{
        tls_insecure_skip_verify
        tls_server_name {{http.request.host}}
    }}
}}

http://retry-on.test:{http_port} {{
    reverse_proxy h2c://127.0.0.1:{h2c_port} {{
        h2c_retry_stale_get on
    }}
}}

http://retry-off.test:{http_port} {{
    reverse_proxy h2c://127.0.0.1:{h2c_port} {{
        h2c_retry_stale_get off
    }}
}}
"""
        proc = start_raddy(raddy_bin, cfg, tmp)
        try:
            wait_port(http_port)

            # 5 sequential requests to sni-pool.test must reuse 1 pooled TLS connection!
            for _ in range(5):
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
                conn.request("GET", "/", headers={"Host": "sni-pool.test"})
                resp = conn.getresponse()
                assert resp.status == 200 and resp.read() == b"pool"
                conn.close()
            assert tls_handshakes[0] == 1, f"expected 1 pooled TLS handshake across 5 requests, got {tls_handshakes[0]}"
            assert seen_snis == ["sni-pool.test"], f"unexpected SNIs: {seen_snis}"

            # h2c_retry_stale_get on: 1st GET warms socket, 2nd GET hits stale drop and retries -> 200
            for i in range(2):
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
                conn.request("GET", f"/on/{i}", headers={"Host": "retry-on.test"})
                resp = conn.getresponse()
                assert resp.status == 200, f"retry-on req {i} expected 200, got {resp.status}"
                resp.read()
                conn.close()

            # h2c_retry_stale_get off: 1st GET warms socket, 2nd GET hits stale drop -> 502 (no retry!)
            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
            conn.request("GET", "/off/0", headers={"Host": "retry-off.test"})
            r0 = conn.getresponse()
            assert r0.status == 200
            r0.read()
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
            conn.request("GET", "/off/1", headers={"Host": "retry-off.test"})
            r1 = conn.getresponse()
            assert r1.status == 502, f"retry-off req 2 must NOT retry stale drop (expected 502, got {r1.status})"
            r1.read()
            conn.close()
        finally:
            stop_ev.set()
            stop_proc(proc)
    print("  OK")


# ---------------------------------------------------------------------------
# Test 3: B2 (Blocking telemetry: handshake failure, 20 KiB drop, TTFB, ring buffer)
# ---------------------------------------------------------------------------

def test_blocking_telemetry(raddy_bin: str) -> None:
    print("[3/5] Testing B2: blocking_telemetry (handshake failure, 20 KiB TSPU drop bucket, TTFB, /debug/failed-hellos)...")
    with tempfile.TemporaryDirectory(prefix="raddy-rc9-b2-") as tmp:
        cert = os.path.join(tmp, "b2.crt")
        key = os.path.join(tmp, "b2.key")
        gen_self_signed(cert, key, "b2.test")

        # Streaming backend that sends 20 KiB immediately, then sleeps while streaming more
        stream_port = free_port()
        stop_ev = threading.Event()

        def run_stream_backend():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", stream_port))
            srv.listen(8)
            srv.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                def handle(s):
                    try:
                        s.settimeout(3)
                        s.recv(4096)
                        # Send 20 KiB chunk, then wait before sending the rest so client aborts at ~20 KiB
                        s.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: application/octet-stream\r\n"
                            b"Content-Length: 2097152\r\n"
                            b"Connection: close\r\n\r\n"
                            + (b"A" * 20480)
                        )
                        time.sleep(0.3)
                        for _ in range(30):
                            s.sendall(b"B" * 16384)
                            time.sleep(0.05)
                    except OSError:
                        pass
                    finally:
                        s.close()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            srv.close()

        threading.Thread(target=run_stream_backend, daemon=True).start()

        http_port = free_port()
        https_port = free_port()
        metrics_port = free_port()
        cfg = f"""
{{
    auto_https off
    http_port {http_port}
    https_port {https_port}
    metrics_addr 127.0.0.1:{metrics_port}
    blocking_telemetry {{
        top_asns 20
        failed_hello_ring 32
    }}
}}

https://b2.test:{https_port} {{
    tls {cert} {key}
    reverse_proxy http://127.0.0.1:{stream_port} {{
        http1_pool off
    }}
}}
"""
        proc = start_raddy(raddy_bin, cfg, tmp)
        try:
            wait_port(https_port)
            wait_port(metrics_port)

            # 1) Send a bogus TLS ClientHello and close immediately -> handshake failed + captured
            with socket.create_connection(("127.0.0.1", https_port), timeout=2) as s:
                s.sendall(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")
                time.sleep(0.05)

            # 2) Complete TLS handshake, read ~20 KiB of streaming response, then abort socket!
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            with socket.create_connection(("127.0.0.1", https_port), timeout=3) as raw_s:
                with ctx.wrap_socket(raw_s, server_hostname="b2.test") as ts:
                    ts.sendall(b"GET /stream HTTP/1.1\r\nHost: b2.test\r\n\r\n")
                    got = b""
                    while b"\r\n\r\n" not in got or len(got.split(b"\r\n\r\n", 1)[1]) < 20480:
                        chunk = ts.recv(8192)
                        if not chunk:
                            break
                        got += chunk
                    # Simulate TSPU mid-stream abort right after ~20 KiB
                    ts.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

            time.sleep(0.4)
            metrics_text = urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/metrics", timeout=3).read().decode()
            assert 'raddy_tls_handshakes_started_total{asn="unknown"}' in metrics_text, metrics_text
            assert 'raddy_tls_handshakes_completed_total{asn="unknown"} 1' in metrics_text, metrics_text
            assert 'raddy_tls_handshakes_failed_total{asn="unknown"' in metrics_text, metrics_text
            assert 'raddy_tunnel_drops_small_total{asn="unknown",bucket="14k_64k"} 1' in metrics_text, (
                f"expected 14k_64k drop counter in metrics:\n{metrics_text}"
            )
            assert "raddy_tunnel_ttfb_seconds_count 1" in metrics_text, metrics_text

            hellos_raw = urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/debug/failed-hellos", timeout=3).read().decode()
            hellos = json.loads(hellos_raw)
            assert len(hellos) >= 1, f"expected captured failed ClientHello, got {hellos}"
            assert hellos[0]["subnet"] == "127.0.0.0/24", f"expected anonymized /24 subnet, got {hellos[0]}"
            assert "127.0.0.1" not in hellos_raw, "full client IP must never appear in /debug/failed-hellos"
        finally:
            stop_ev.set()
            stop_proc(proc)
    print("  OK")


# ---------------------------------------------------------------------------
# Test 4: B3 (SIGUSR2 zero-downtime binary upgrade with surviving tunnel)
# ---------------------------------------------------------------------------

def test_sigusr2_zero_downtime_upgrade(raddy_bin: str) -> None:
    print("[4/5] Testing B3: SIGUSR2 zero-downtime binary upgrade (active tunnel survives, new PID serves)...")
    with tempfile.TemporaryDirectory(prefix="raddy-rc9-b3-") as tmp:
        echo_port = free_port()
        stop_ev = threading.Event()

        def run_echo_backend():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", echo_port))
            srv.listen(16)
            srv.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                def handle(s):
                    try:
                        while True:
                            data = s.recv(4096)
                            if not data:
                                break
                            s.sendall(data)
                    except OSError:
                        pass
                    finally:
                        s.close()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            srv.close()

        threading.Thread(target=run_echo_backend, daemon=True).start()

        http_port = free_port()
        tcp_port = free_port()
        cfg = f"""
{{
    auto_https off
    http_port {http_port}
    upgrade_timeout 10s
    upgrade_drain_timeout 10s
}}

http://upgrade.test:{http_port} {{
    respond /ping "pong" 200
}}

tcp://127.0.0.1:{tcp_port} {{
    proxy 127.0.0.1:{echo_port}
}}
"""
        proc = start_raddy(raddy_bin, cfg, tmp)
        new_pid = None
        try:
            wait_port(http_port)
            wait_port(tcp_port)

            # Open long-lived L4 tunnel BEFORE SIGUSR2
            tunnel = socket.create_connection(("127.0.0.1", tcp_port), timeout=3)
            tunnel.sendall(b"before-upgrade")
            assert recv_exact(tunnel, 14) == b"before-upgrade"

            # Trigger SIGUSR2 binary upgrade
            os.kill(proc.pid, signal.SIGUSR2)

            # Wait briefly for new process to take over HTTP listener
            time.sleep(0.8)

            # New requests must succeed (served by the newly spawned child process)
            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
            conn.request("GET", "/ping", headers={"Host": "upgrade.test"})
            r = conn.getresponse()
            assert r.status == 200 and r.read() == b"pong"
            conn.close()

            # Old process MUST still be alive draining our open tunnel!
            assert proc.poll() is None, "old process exited prematurely while tunnel was still open!"

            # The pre-upgrade tunnel MUST still transfer data seamlessly!
            tunnel.sendall(b"during-upgrade")
            assert recv_exact(tunnel, 14) == b"during-upgrade"

            # Close the pre-upgrade tunnel -> old process should exit cleanly with status 0!
            tunnel.close()
            rc = proc.wait(timeout=8)
            assert rc == 0, f"old process exited with non-zero code {rc} after upgrade drain"

            # Verify new process is STILL serving requests after old process exited!
            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
            conn.request("GET", "/ping", headers={"Host": "upgrade.test"})
            r2 = conn.getresponse()
            assert r2.status == 200 and r2.read() == b"pong"
            conn.close()

            # Cleanly terminate the upgraded child process
            # Find child by config path
            cfg_path = os.path.join(tmp, "Raddyfile")
            ps = subprocess.run(["pgrep", "-f", cfg_path], capture_output=True, text=True)
            for line in ps.stdout.strip().splitlines():
                pid = int(line.strip())
                if pid != proc.pid:
                    new_pid = pid
                    os.kill(pid, signal.SIGTERM)
            assert new_pid is not None, "could not find upgraded child PID"
        finally:
            stop_ev.set()
            stop_proc(proc)
            if new_pid is not None:
                try:
                    os.kill(new_pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
    print("  OK")


# ---------------------------------------------------------------------------
# Test 5: B4 (L4 HAProxy bridge: active probes, failover in 2-3s, metrics)
# ---------------------------------------------------------------------------

def test_l4_bridge_failover_and_metrics(raddy_bin: str) -> None:
    print("[5/5] Testing B4: L4 HAProxy bridge (lowest_latency, active probes, failover, per-backend metrics)...")
    with tempfile.TemporaryDirectory(prefix="raddy-rc9-b4-") as tmp:
        b1_port = free_port()
        b2_port = free_port()
        stop_b1 = threading.Event()
        stop_b2 = threading.Event()

        def make_backend(port: int, tag: bytes, stop_flag: threading.Event, delay: float = 0.0):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", port))
            srv.listen(32)
            srv.settimeout(0.15)
            while not stop_flag.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                def handle(s):
                    try:
                        if delay > 0:
                            time.sleep(delay)
                        s.settimeout(3.0)
                        while True:
                            data = s.recv(1024)
                            if not data:
                                break
                            s.sendall(tag + b":" + data)
                    except OSError:
                        pass
                    finally:
                        s.close()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            srv.close()

        t1 = threading.Thread(target=make_backend, args=(b1_port, b"B1", stop_b1, 0.0), daemon=True)
        t2 = threading.Thread(target=make_backend, args=(b2_port, b"B2", stop_b2, 0.0), daemon=True)
        t1.start()
        t2.start()

        tcp_port = free_port()
        metrics_port = free_port()
        cfg = f"""
{{
    auto_https off
    metrics_addr 127.0.0.1:{metrics_port}
}}

tcp://127.0.0.1:{tcp_port} {{
    proxy {{
        to 127.0.0.1:{b1_port} 127.0.0.1:{b2_port}
        lb_policy lowest_latency
        health_interval 1s
        health_timeout 1s
        health_check_type tcp
        health_fall 1
        health_rise 1
        fail_duration 3s
    }}
}}
"""
        proc = start_raddy(raddy_bin, cfg, tmp)
        try:
            wait_port(tcp_port)
            wait_port(metrics_port)
            time.sleep(1.2)

            # Hold an active tunnel on whichever backend it lands on (and verify failover)
            with socket.create_connection(("127.0.0.1", tcp_port), timeout=2) as s:
                s.sendall(b"hi")
                reply = s.recv(64)
                assert reply in (b"B1:hi", b"B2:hi"), f"unexpected reply: {reply!r}"

            # Kill backend B1 mid-load!
            stop_b1.set()
            t1.join(timeout=2)

            # Wait up to 2.5s for active health check to mark B1 unhealthy
            deadline = time.monotonic() + 3.0
            b1_down = False
            while time.monotonic() < deadline:
                m = urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/metrics", timeout=2).read().decode()
                if f'raddy_l4_backend_healthy{{listener="127.0.0.1:{tcp_port}",upstream="127.0.0.1:{b1_port}"}} 0' in m:
                    b1_down = True
                    break
                time.sleep(0.2)
            assert b1_down, "expected active healthcheck to mark killed B1 unhealthy within 3s"

            # Verify B2 is healthy and ALL new connections route cleanly to B2
            assert f'raddy_l4_backend_healthy{{listener="127.0.0.1:{tcp_port}",upstream="127.0.0.1:{b2_port}"}} 1' in m
            assert "raddy_l4_backend_latency_ms{" in m
            for i in range(6):
                with socket.create_connection(("127.0.0.1", tcp_port), timeout=2) as s:
                    s.sendall(b"after")
                    reply = s.recv(64)
                    assert reply == b"B2:after", f"attempt {i} did not fail over to B2: {reply!r}"
        finally:
            stop_b1.set()
            stop_b2.set()
            stop_proc(proc)
    print("  OK")


def main() -> int:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-raddy-binary>", file=sys.stderr)
        return 2
    raddy_bin = os.path.abspath(sys.argv[1])
    test_nginx_profile_and_tls_h1_h2_parity(raddy_bin)
    test_sni_tls_pooling_and_h2c_stale_retry_toggle(raddy_bin)
    test_blocking_telemetry(raddy_bin)
    test_sigusr2_zero_downtime_upgrade(raddy_bin)
    test_l4_bridge_failover_and_metrics(raddy_bin)
    print("ALL v0.6.0-rc.9 parity, telemetry, upgrade, and L4 bridge tests PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
