"""Integration tests for Raddy v0.6.0 observability, protection, and resilience:
- metrics_addr: /healthz, /metrics (Prometheus 0.0.4), /metrics?format=json
- max_connections_per_ip: enforces cap across live WebSocket tunnels, counts rejections, releases on close
- HTTP rate_limit: 429 + Retry-After + raddy_rate_limited_total + trusted_proxies/CF-Connecting-IP bucketing + recovery
- access_log stderr: valid structured JSON lines for static and proxied requests
- Multi-backend failover: HTTP reverse_proxy passive cooldown + Layer 4 tcp:// failover & active health_interval recovery
- SIGUSR1 reload: increments raddy_reloads_total{status="ok"} and clears raddy_cert_expiry_seconds when HTTPS sites removed
"""

import base64
from contextlib import ExitStack
import hashlib
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from benchmark import stop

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
            "2",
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


def start_http_ws_backend(port, tag, stop_event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    srv.settimeout(0.2)
    hits = [0]

    def handle_conn(conn):
        try:
            conn.settimeout(10.0)
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw.extend(chunk)
            head, rest = bytes(raw).split(b"\r\n\r\n", 1)
            lines = head.decode("latin1").split("\r\n")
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
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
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

            hits[0] += 1
            body = tag.encode("utf-8")
            conn.sendall(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + body
            )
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
    return hits


def start_tcp_banner_backend(port, banner, stop_event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    srv.settimeout(0.2)

    def handle_conn(conn):
        try:
            conn.settimeout(2.0)
            # Active health checks connect and immediately close; data clients send a probe byte.
            data = conn.recv(64)
            if data:
                conn.sendall(banner.encode("utf-8"))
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
    return srv


def wait_port(port, proc, log_path, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"raddy exited early ({proc.returncode}): {log_path.read_text(errors='replace')}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} not ready: {log_path.read_text(errors='replace')}")


def http_req(port, path, host="obs.test", extra_headers=None, source_ip=None):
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


def open_ws(port, host="obs.test", source_ip=None):
    src = (source_ip, 0) if source_ip else None
    ws = socket.create_connection(("127.0.0.1", port), timeout=5.0, source_address=src)
    ws.settimeout(5.0)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected = base64.b64encode(
        hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    ws.sendall(
        (
            "GET /ws HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
    )
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        chunk = ws.recv(4096)
        assert chunk, "ws upgrade closed prematurely"
        raw.extend(chunk)
    head = bytes(raw).split(b"\r\n\r\n", 1)[0].decode("latin1")
    assert "101 Switching Protocols" in head, head
    assert expected in head, head
    ws.sendall(b"ping")
    echoed = ws.recv(16)
    assert echoed == b"ping", f"bad ws echo: {echoed!r}"
    return ws


def prom_value(prom_text, metric_prefix):
    pattern = re.compile(rf"^{re.escape(metric_prefix)}\s+(-?\d+(?:\.\d+)?)$", re.MULTILINE)
    m = pattern.search(prom_text)
    assert m, f"metric {metric_prefix!r} not found in:\n{prom_text}"
    val = m.group(1)
    return float(val) if "." in val else int(val)


def scrape_prom(metrics_port):
    status, headers, body = http_req(metrics_port, "/metrics", host="127.0.0.1")
    assert status == 200, (status, body)
    assert "text/plain" in headers.get("content-type", ""), headers
    return body


def scrape_json(metrics_port):
    status, headers, body = http_req(metrics_port, "/metrics?format=json", host="127.0.0.1")
    assert status == 200, (status, body)
    assert "application/json" in headers.get("content-type", ""), headers
    return json.loads(body)


def tcp_probe(port, payload=b"hi"):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.settimeout(5.0)
        s.sendall(payload)
        return s.recv(1024).decode("utf-8")


def wait_until(predicate, timeout=6.0, message="condition timed out"):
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


def main(binary):
    multi_loopback = can_bind_ip("127.0.0.2")
    if sys.platform.startswith("linux"):
        assert multi_loopback, "Linux must support binding 127.0.0.2"

    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="raddy-obs-")))
        stop_event = threading.Event()
        stack.callback(stop_event.set)

        (
            http_port,
            https_port,
            metrics_port,
            l4_port,
            ws_backend_port,
            dead_http_port,
            live_http_port,
            l4_primary_port,
            l4_backup_port,
        ) = reserve_ports(9)

        # Static site root
        pub = root / "public"
        pub.mkdir()
        (pub / "index.html").write_text("hello-static")

        # Self-signed cert for cert_expiry_seconds verification
        cert_pem, cert_key = make_cert(root, "obs.test", "DNS:obs.test,DNS:localhost")

        # Backends
        start_http_ws_backend(ws_backend_port, "ws-backend", stop_event)
        live_hits = start_http_ws_backend(live_http_port, "live-http", stop_event)
        # Note: dead_http_port and l4_primary_port are intentionally NOT listening yet
        start_tcp_banner_backend(l4_backup_port, "l4-backup", stop_event)

        cfg_path = root / "Raddyfile"

        def write_config(include_https, trust_localhost=True):
            https_block = (
                f"""
https://obs.test:{https_port} {{
    tls {cert_pem} {cert_key}
    respond "https-ok" 200
}}
"""
                if include_https
                else ""
            )
            trusted_cidr = "127.0.0.1/32" if trust_localhost else "198.51.100.254/32"
            cfg_path.write_text(
                f"""{{
    auto_https off
    default_bind 127.0.0.1
    http_port {http_port}
    https_port {https_port}
    metrics_addr 127.0.0.1:{metrics_port}
    max_connections_per_ip 2
    access_log stderr
    trusted_proxies {trusted_cidr}
    client_ip_headers CF-Connecting-IP X-Forwarded-For
}}

http://obs.test:{http_port} {{
    @limited path /limited
    rate_limit @limited 2 1s

    handle /limited {{
        respond "rl-ok" 200
    }}
    handle /ws {{
        reverse_proxy http://127.0.0.1:{ws_backend_port}
    }}
    handle /failover {{
        reverse_proxy http://127.0.0.1:{dead_http_port} http://127.0.0.1:{live_http_port} {{
            lb_retries 1
            fail_duration 10s
        }}
    }}
    handle {{
        root * {pub}
        file_server
    }}
}}
{https_block}
tcp://127.0.0.1:{l4_port} {{
    proxy {{
        to 127.0.0.1:{l4_primary_port} 127.0.0.1:{l4_backup_port}
        fail_duration 10s
        max_fails 1
        health_interval 1s
        health_timeout 1s
    }}
}}
"""
            )

        write_config(include_https=True, trust_localhost=multi_loopback)
        expected_reloads = 0
        err_path = root / "raddy.stderr"
        err_file = stack.enter_context(open(err_path, "wb"))
        proc = subprocess.Popen(
            [binary, "run", "--config", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=err_file,
        )
        stack.callback(stop, proc)
        for p in (http_port, https_port, metrics_port, l4_port):
            wait_port(p, proc, err_path)

        # 1. /healthz + /metrics (Prometheus 0.0.4) + /metrics?format=json
        status, _, hbody = http_req(metrics_port, "/healthz", host="127.0.0.1")
        assert status == 200, (status, hbody)

        prom = scrape_prom(metrics_port)
        assert "raddy_uptime_seconds" in prom, prom
        assert "raddy_http_requests_total{class=\"2xx\"}" in prom, prom
        assert "raddy_active_connections{kind=\"websocket\"}" in prom, prom
        assert "raddy_reloads_total{status=\"ok\"} 0" in prom, prom
        cert_rem = prom_value(prom, 'raddy_cert_expiry_seconds{host="obs.test"}')
        assert cert_rem > 0, f"expected positive cert expiry, got {cert_rem}"
        if sys.platform.startswith("linux"):
            assert prom_value(prom, "raddy_process_open_fds") > 0

        jdata = scrape_json(metrics_port)
        assert "uptime_seconds" in jdata and "active_connections" in jdata
        assert jdata["cert_expiry_seconds"].get("obs.test", 0) > 0, jdata

        # 2. Static request + access_log stderr JSON verification (check both static and proxied later)
        status, _, sbody = http_req(http_port, "/index.html", host="obs.test")
        assert status == 200 and sbody == "hello-static", (status, sbody)

        # 3. max_connections_per_ip (cap = 2) with live WebSocket tunnels from an untrusted peer
        #    (trusted_proxies peers are intentionally exempt on HTTP/HTTPS)
        cap_ip = "127.0.0.2" if multi_loopback else "127.0.0.1"
        ws1 = open_ws(http_port, host="obs.test", source_ip=cap_ip)
        ws2 = open_ws(http_port, host="obs.test", source_ip=cap_ip)
        try:
            wait_until(
                lambda: prom_value(scrape_prom(metrics_port), 'raddy_active_connections{kind="websocket"}')
                == 2,
                message="expected 2 active websocket tunnels",
            )
            # 3rd simultaneous connection from the same untrusted IP must be rejected by max_connections_per_ip
            rejected = False
            try:
                status, _, _ = http_req(http_port, "/index.html", host="obs.test", source_ip=cap_ip)
                rejected = False
            except (OSError, EOFError, Exception):
                rejected = True
            assert rejected, f"3rd connection from untrusted {cap_ip} should have been rejected"
            wait_until(
                lambda: prom_value(scrape_prom(metrics_port), "raddy_per_ip_rejected_total") >= 1,
                message="expected raddy_per_ip_rejected_total >= 1",
            )
        finally:
            ws1.close()
            ws2.close()

        # After WS tunnels close, active websocket gauge drops to 0 and new requests succeed
        wait_until(
            lambda: prom_value(scrape_prom(metrics_port), 'raddy_active_connections{kind="websocket"}')
            == 0,
            message="websocket gauge did not return to 0",
        )
        status, _, sbody = http_req(http_port, "/index.html", host="obs.test", source_ip=cap_ip)
        assert status == 200 and sbody == "hello-static", (status, sbody)

        if not multi_loopback:
            # On single-loopback macOS, reload to add 127.0.0.1/32 to trusted_proxies for CF-Connecting-IP rate_limit checks
            write_config(include_https=True, trust_localhost=True)
            proc.send_signal(signal.SIGUSR1)
            expected_reloads += 1
            wait_until(
                lambda: prom_value(scrape_prom(metrics_port), 'raddy_reloads_total{status="ok"}')
                == expected_reloads,
                timeout=5.0,
                message="SIGUSR1 reload enabling trusted_proxies did not take effect",
            )

        # 4. HTTP rate_limit (2 requests / 1s) + Retry-After + trusted_proxies/CF-Connecting-IP bucketing + recovery
        cf_a = {"CF-Connecting-IP": "198.51.100.10"}
        cf_b = {"CF-Connecting-IP": "198.51.100.11"}
        assert http_req(http_port, "/limited", host="obs.test", extra_headers=cf_a)[0] == 200
        assert http_req(http_port, "/limited", host="obs.test", extra_headers=cf_a)[0] == 200
        st429, h429, _ = http_req(http_port, "/limited", host="obs.test", extra_headers=cf_a)
        assert st429 == 429, f"expected 429, got {st429}"
        assert "retry-after" in h429 and int(h429["retry-after"]) >= 1, h429
        # Independent bucket for another real IP via trusted peer still gets 200
        assert http_req(http_port, "/limited", host="obs.test", extra_headers=cf_b)[0] == 200
        assert prom_value(scrape_prom(metrics_port), "raddy_rate_limited_total") >= 1

        if multi_loopback:
            # Untrusted peer 127.0.0.2 cannot bypass its own bucket by spoofing different CF-Connecting-IPs
            assert http_req(http_port, "/limited", host="obs.test", extra_headers={"CF-Connecting-IP": "203.0.113.1"}, source_ip="127.0.0.2")[0] == 200
            assert http_req(http_port, "/limited", host="obs.test", extra_headers={"CF-Connecting-IP": "203.0.113.2"}, source_ip="127.0.0.2")[0] == 200
            st_spoof, _, _ = http_req(
                http_port,
                "/limited",
                host="obs.test",
                extra_headers={"CF-Connecting-IP": "203.0.113.3"},
                source_ip="127.0.0.2",
            )
            assert st_spoof == 429, f"untrusted peer bypassed rate limit via spoofed header: {st_spoof}"

        # Wait for 1s window to expire and verify bucket recovers
        wait_until(
            lambda: http_req(http_port, "/limited", host="obs.test", extra_headers=cf_a)[0] == 200,
            timeout=3.0,
            message="rate_limit bucket did not recover after window",
        )

        # 5. HTTP multi-backend passive failover (dead_http_port + live_http_port, fail_duration 10s)
        err_before = prom_value(scrape_prom(metrics_port), "raddy_upstream_errors_total")
        for _ in range(5):
            st, _, body = http_req(http_port, "/failover", host="obs.test")
            assert st == 200 and body == "live-http", (st, body)
        assert live_hits[0] == 5, live_hits
        err_after = prom_value(scrape_prom(metrics_port), "raddy_upstream_errors_total")
        # Dead upstream fails at most once (on first request) then stays in 10s passive cooldown
        assert err_after - err_before <= 1, f"dead upstream not skipped during cooldown: {err_before} -> {err_after}"

        # 6. Layer 4 tcp:// failover + active health_interval recovery
        assert tcp_probe(l4_port) == "l4-backup"
        assert tcp_probe(l4_port) == "l4-backup"
        # Now bring up l4_primary_port and wait for health_interval (1s) to mark it healthy again
        start_tcp_banner_backend(l4_primary_port, "l4-primary", stop_event)
        wait_until(
            lambda: tcp_probe(l4_port) == "l4-primary",
            timeout=6.0,
            message="L4 primary upstream did not recover via active health_interval",
        )

        # 7. Verify structured JSON access_log lines on stderr (both static & proxied)
        def has_both_access_logs():
            lines = err_path.read_text(errors="replace").splitlines()
            entries = []
            for ln in lines:
                ln = ln.strip()
                if ln.startswith("{") and ln.endswith("}"):
                    entries.append(json.loads(ln))
            required_keys = {"ts", "client_ip", "method", "host", "path", "status", "duration_ms", "proto"}
            for e in entries:
                assert required_keys.issubset(e.keys()), f"missing access_log keys: {e}"
            paths = {e["path"] for e in entries}
            return "/index.html" in paths and "/failover" in paths and "/limited" in paths

        wait_until(has_both_access_logs, timeout=3.0, message="expected JSON access_log lines on stderr")

        # 8. SIGUSR1 reload increments raddy_reloads_total{status="ok"} and clears cert_expiry_seconds when HTTPS removed
        write_config(include_https=False, trust_localhost=True)
        proc.send_signal(signal.SIGUSR1)
        expected_reloads += 1

        def reloaded_and_cleared():
            p = scrape_prom(metrics_port)
            j = scrape_json(metrics_port)
            return (
                prom_value(p, 'raddy_reloads_total{status="ok"}') == expected_reloads
                and 'raddy_cert_expiry_seconds{host="obs.test"}' not in p
                and j["cert_expiry_seconds"] == {}
            )

        wait_until(
            reloaded_and_cleared,
            timeout=5.0,
            message="SIGUSR1 reload did not increment reloads_total or clear cert_expiry_seconds",
        )

        print(
            json.dumps(
                {
                    "metrics_and_healthz": "ok",
                    "max_connections_per_ip_ws": "ok",
                    "rate_limit_and_spoof": "ok" if multi_loopback else "ok_single_loopback",
                    "access_log_json": "ok",
                    "http_failover": "ok",
                    "l4_failover_and_health_recovery": "ok",
                    "sigusr1_metrics_and_cert_clear": "ok",
                }
            )
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <raddy-binary>")
    main(sys.argv[1])
