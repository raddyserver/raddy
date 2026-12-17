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
import time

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

        n_http, n_https = free_port(), free_port()
        r_http, r_https = free_port(), free_port()

        # Detect nginx version: `http2 on;` was introduced in nginx 1.25.1; older versions use `listen ... ssl http2;`
        ver_out = subprocess.run([nginx_bin, "-v"], capture_output=True, text=True).stderr
        vm = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", ver_out)
        nginx_ver = tuple(int(x) for x in vm.groups()) if vm else (1, 26, 0)
        if nginx_ver >= (1, 25, 1):
            https_listen = f"listen 127.0.0.1:{n_https} ssl default_server;\n        http2 on;"
        else:
            https_listen = f"listen 127.0.0.1:{n_https} ssl http2 default_server;"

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
    }}

    server {{
        {https_listen}
        server_name diff.test _;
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
    }}
}}
""")

        raddy_conf = os.path.join(tmp, "Raddyfile")
        with open(raddy_conf, "w") as f:
            f.write(f"""
{{
    auto_https off
    profile nginx-1.28-openssl-3
    http_port {r_http}
    https_port {r_https}
}}

http://diff.test:{r_http} {{
    header X-Probe "same"
    respond /ok 200 {{
        header Content-Type text/plain
        body "hello"
    }}
}}

https://diff.test:{r_https} {{
    tls {cert} {key}
    header X-Probe "same"
    respond /ok 200 {{
        header Content-Type text/plain
        body "hello"
    }}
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
            http1_cases = [
                ("HTTP/1 200 /ok", b"GET /ok HTTP/1.1\r\nHost: diff.test\r\nConnection: close\r\n\r\n", False),
                ("HTTP/1 404 unknown host", b"GET / HTTP/1.1\r\nHost: unknown.invalid\r\nConnection: close\r\n\r\n", False),
                ("HTTP/1 400 missing Host", b"GET /ok HTTP/1.1\r\n\r\n", False),
                ("HTTP/1 400 garbage", b"JUNK_LINE\r\n\r\n", False),
                ("HTTPS 497 plain HTTP on TLS port", b"GET / HTTP/1.1\r\nHost: diff.test\r\n\r\n", True),
            ]
            for label, payload, on_https in http1_cases:
                n_port = n_https if on_https else n_http
                r_port = r_https if on_https else r_http
                n_res = raw_http1_probe(n_port, payload, use_tls=False)
                r_res = raw_http1_probe(r_port, payload, use_tls=False)
                if n_res != r_res:
                    diffs.append(f"[{label}]\n  nginx: {n_res!r}\n  raddy: {r_res!r}")

            # 2) TLS ALPN & SNI probes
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

            # 3) HTTP/2 server preface frame sequence & SETTINGS parity
            n_h2 = h2_preface_probe(n_https)
            r_h2 = h2_preface_probe(r_https)
            if n_h2 != r_h2:
                diffs.append(f"[H2 preface]\n  nginx: {n_h2}\n  raddy: {r_h2}")
        finally:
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
