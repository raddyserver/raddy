"""End-to-end Layer 4 `tls_terminate` ACME integration with Pebble & pebble-challtestsrv.

Covers:
1. Offline `raddy validate` (zero disk writes or network calls).
2. L4-only ACME HTTP-01 (`sites: []`) auto-starting the HTTP-01 challenge listener, issuing a
   real Pebble certificate, negotiating `tls_alpn`, relaying decrypted raw TCP bytes, and
   exporting `raddy_cert_expiry_seconds` on `/metrics`.
3. Failed `SIGUSR1` reload safety (`H-02`) + live `SIGUSR1` reload adding new L4 ACME SNI routes
   and a 4-way shared-port listener (`tls_terminate` ACME + `tls_terminate` static PEM +
   `tls_passthrough` + `https://`) without dropping an already-open L4 TLS connection.
4. L4-only ACME DNS-01 wildcard (`tls://*.dns.acme.test`, `sites: []`) via mock Cloudflare API
   backed by `pebble-challtestsrv` `/set-txt` + `/clear-txt`, verifying TXT cleanup and that
   `http_port` (port 80 equivalent) is NEVER opened when only DNS-01 is used.
"""

from contextlib import ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from benchmark import stop


class _ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_tcp_echo(stack: ExitStack, tag: bytes) -> int:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            while True:
                data = self.request.recv(4096)
                if not data:
                    break
                self.request.sendall(tag + b":" + data)

    srv = _ReusableTCPServer(("127.0.0.1", 0), Handler)
    stack.callback(srv.server_close)
    stack.callback(srv.shutdown)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def _start_tls_passthrough_echo(stack: ExitStack, cert_path: Path, key_path: Path) -> int:
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with srv_ctx.wrap_socket(self.request, server_side=True) as tls:
                data = tls.recv(4096)
                if data:
                    tls.sendall(b"passthrough:" + data)

    srv = _ReusableTCPServer(("127.0.0.1", 0), Handler)
    stack.callback(srv.server_close)
    stack.callback(srv.shutdown)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def _start_mock_cloudflare_for_challtestsrv(stack: ExitStack, dns_admin_addr: str):
    state = {"next_id": 1, "records": {}, "creates": 0, "deletes": 0}
    lock = threading.Lock()

    def chall_post(path: str, payload: dict):
        req = urllib.request.Request(
            f"http://{dns_admin_addr}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, obj: dict, status: int = 200):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            from urllib.parse import parse_qs, urlparse

            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if path == "/zones":
                q_name = qs.get("name", [None])[0]
                zones = (
                    [{"id": "z1", "name": "acme.test", "status": "active"}]
                    if q_name in (None, "acme.test")
                    else []
                )
                self._send({"success": True, "errors": [], "result": zones})
                return
            if path == "/zones/z1/dns_records":
                q_name = qs.get("name", [None])[0]
                with lock:
                    recs = [
                        r
                        for r in state["records"].values()
                        if q_name is None or r["name"].lower() == q_name.rstrip(".").lower()
                    ]
                self._send({"success": True, "errors": [], "result": recs})
                return
            self._send({"success": False, "errors": [], "result": None}, 404)

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode())
            if path == "/zones/z1/dns_records":
                fqdn = body["name"].rstrip(".") + "."
                value = body["content"]
                raw_txt = (
                    value[1:-1]
                    if len(value) >= 2 and value.startswith('"') and value.endswith('"')
                    else value
                )
                chall_post("/set-txt", {"host": fqdn, "value": raw_txt})
                with lock:
                    rid = f"rec-{state['next_id']}"
                    state["next_id"] += 1
                    state["creates"] += 1
                    rec = {
                        "id": rid,
                        "type": body.get("type", "TXT"),
                        "name": body["name"].rstrip("."),
                        "content": value,
                    }
                    state["records"][rid] = rec
                self._send({"success": True, "errors": [], "result": rec})
                return
            self._send({"success": False, "errors": [], "result": None}, 404)

        def do_DELETE(self):
            path = self.path.split("?", 1)[0]
            prefix = "/zones/z1/dns_records/"
            if path.startswith(prefix):
                rid = path[len(prefix):]
                with lock:
                    rec = state["records"].pop(rid, None)
                    state["deletes"] += 1
                if rec is not None:
                    chall_post("/clear-txt", {"host": rec["name"].rstrip(".") + "."})
                self._send({"success": True, "result": {"id": rid}})
                return
            self._send({"success": False, "result": None}, 404)

    class ReusableHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = ReusableHTTPServer(("127.0.0.1", 0), Handler)
    stack.callback(srv.server_close)
    stack.callback(srv.shutdown)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1], state


def main(binary: str, pebble: str, resolver: str):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        with ExitStack() as reserved:
            ports = []
            for _ in range(10):
                sock = reserved.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                ports.append(sock.getsockname()[1])
        (
            http_port,
            https_port,
            l4_port,
            shared_port,
            metrics_port,
            unused_http_port,
            l4_dns_port,
            directory,
            management,
            dns,
        ) = ports
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            dns_admin = s.getsockname()[1]

        address = lambda port: f"127.0.0.1:{port}"

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, capture_output=True, check=True)

        key_opts = ["-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
        openssl(
            "req", "-x509", *key_opts, "-days", "1", "-subj", "/CN=Test Root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign",
            "-keyout", "root.key", "-out", "root.pem",
        )
        openssl("req", "-new", *key_opts, "-subj", "/CN=localhost", "-keyout", "key", "-out", "csr")
        (root / "extensions").write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
            "extendedKeyUsage=serverAuth\n"
        )
        openssl(
            "x509", "-req", "-in", "csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-days", "1", "-set_serial", "1", "-extfile", "extensions", "-out", "cert",
        )

        # Generate distinct static & passthrough certificates so we can prove which TLS terminator answered.
        for name, san in [("static", "mux-static.acme.test"), ("pass", "mux-pass.acme.test")]:
            openssl(
                "req", "-x509", *key_opts, "-days", "2", "-subj", f"/CN={san}",
                "-addext", f"subjectAltName=DNS:{san}",
                "-keyout", f"{name}.key", "-out", f"{name}.crt",
            )

        echo1_port = _start_tcp_echo(stack, b"echo1")
        echo2_port = _start_tcp_echo(stack, b"echo2")
        pass_backend_port = _start_tls_passthrough_echo(stack, root / "pass.crt", root / "pass.key")
        cf_port, cf_state = _start_mock_cloudflare_for_challtestsrv(stack, address(dns_admin))

        env = {
            **os.environ,
            "SSL_CERT_FILE": str(root / "root.pem"),
            "RADDY_ACME_DNS_RESOLVER": address(dns),
            "PEBBLE_VA_NOSLEEP": "1",
            "PEBBLE_VA_ALWAYS_VALID": "0",
            "PEBBLE_WFE_NONCEREJECT": "0",
        }
        mgmt_ctx = ssl.create_default_context(cafile=str(root / "root.pem"))

        def launch(name, *command):
            log = stack.enter_context((root / (name + ".log")).open("w+"))
            p = subprocess.Popen(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
            stack.callback(stop, p)
            return p

        def wait(probe, process, name, timeout_secs=45):
            end = time.monotonic() + timeout_secs
            while True:
                try:
                    return probe()
                except (OSError, AssertionError, http.client.HTTPException):
                    if time.monotonic() >= end or process.poll() is not None:
                        print((root / (name + ".log")).read_text(), file=sys.stderr)
                        raise
                    time.sleep(0.1)

        launch(
            "dns", resolver,
            "-dnsserver", address(dns),
            "-management", address(dns_admin),
            "-defaultIPv4", "127.0.0.1",
            "-http01=", "-https01=", "-tlsalpn01=", "-doh=", "-defaultIPv6=",
        )
        (root / "ca.json").write_text(
            json.dumps(
                {
                    "pebble": {
                        "listenAddress": address(directory),
                        "managementListenAddress": address(management),
                        "certificate": "cert",
                        "privateKey": "key",
                        "httpPort": http_port,
                        "tlsPort": https_port,
                        "profiles": {"default": {"description": "test", "validityPeriod": 7776000}},
                    }
                }
            )
        )
        ca = launch("ca", pebble, "-config", "ca.json", "-dnsserver", address(dns))
        ca_root_url = f"https://127.0.0.1:{management}/roots/0"

        def get_root():
            with urllib.request.urlopen(ca_root_url, context=mgmt_ctx, timeout=2) as response:
                return response.read().decode()

        pebble_root_pem = wait(get_root, ca, "ca")

        def make_pebble_ctx(alpn=None):
            c = ssl.create_default_context(cadata=pebble_root_pem)
            if alpn:
                c.set_alpn_protocols(alpn)
            return c

        static_trust = ssl.create_default_context(cafile=str(root / "static.crt"))
        pass_trust = ssl.create_default_context(cafile=str(root / "pass.crt"))

        def get_metrics_text():
            conn = http.client.HTTPConnection("127.0.0.1", metrics_port, timeout=2)
            try:
                conn.request("GET", "/metrics")
                resp = conn.getresponse()
                assert resp.status == 200
                return resp.read().decode()
            finally:
                conn.close()

        # --- Phase 1: L4-only HTTP-01 (`sites: []`) ---
        cfg = root / "Raddyfile"
        store_dir = root / "store-http01"
        cfg.write_text(
            f"{{\n"
            f"    default_bind 127.0.0.1\n"
            f"    http_port {http_port}\n"
            f"    https_port {https_port}\n"
            f"    metrics_addr 127.0.0.1:{metrics_port}\n"
            f"    acme_ca https://127.0.0.1:{directory}/dir\n"
            f"    data_dir {store_dir}\n"
            f"}}\n"
            f"tls://vless.acme.test:{l4_port} {{\n"
            f"    tls acme\n"
            f"    tls_alpn h2 http/1.1\n"
            f"    proxy 127.0.0.1:{echo1_port}\n"
            f"}}\n"
        )
        subprocess.run([binary, "--config", str(cfg), "validate"], env=env, cwd=root, check=True)
        assert not store_dir.exists(), "raddy validate must run offline with zero data_dir writes"

        raddy_http01 = launch("raddy-http01", binary, "--config", str(cfg), "run", "--grace-period-secs", "0")
        pebble_h2_ctx = make_pebble_ctx(["h2", "http/1.1"])

        def check_l4_echo(port: int, host: str, tls_ctx: ssl.SSLContext, expected_prefix: bytes, expected_alpn=None):
            with socket.create_connection(("127.0.0.1", port), 2) as raw, tls_ctx.wrap_socket(
                raw, server_hostname=host
            ) as tls:
                if expected_alpn is not None:
                    assert tls.selected_alpn_protocol() == expected_alpn, (
                        f"expected ALPN {expected_alpn}, got {tls.selected_alpn_protocol()}"
                    )
                tls.sendall(b"vless-ping")
                reply = tls.recv(4096)
                assert reply == expected_prefix + b":vless-ping", f"unexpected L4 reply: {reply!r}"
                return tls.getpeercert(binary_form=True)

        vless_cert_der = wait(
            lambda: check_l4_echo(l4_port, "vless.acme.test", pebble_h2_ctx, b"echo1", "h2"),
            raddy_http01,
            "raddy-http01",
        )
        wait(
            lambda: (
                None
                if 'raddy_cert_expiry_seconds{host="vless.acme.test"}' in get_metrics_text()
                else (_ for _ in ()).throw(AssertionError("missing vless.acme.test cert expiry metric"))
            ),
            raddy_http01,
            "raddy-http01",
        )

        # Open a long-lived L4 TLS stream BEFORE testing failed & valid SIGUSR1 reloads.
        raw_live = stack.enter_context(socket.create_connection(("127.0.0.1", l4_port), 3))
        live_tls = stack.enter_context(pebble_h2_ctx.wrap_socket(raw_live, server_hostname="vless.acme.test"))
        live_tls.sendall(b"before-reload")
        assert live_tls.recv(4096) == b"echo1:before-reload"

        # --- Phase 2a: Failed SIGUSR1 reload (missing static cert) preserves live L4 stream & ACME state ---
        cfg.write_text(
            cfg.read_text()
            + f"\ntls://broken.acme.test:{l4_port} {{\n"
            f"    tls {root}/missing.crt {root}/missing.key\n"
            f"    proxy 127.0.0.1:{echo2_port}\n"
            f"}}\n"
        )
        raddy_http01.send_signal(signal.SIGUSR1)
        wait(
            lambda: (
                None
                if 'raddy_reloads_total{status="error"} 1' in get_metrics_text()
                else (_ for _ in ()).throw(AssertionError("waiting for failed reload metric"))
            ),
            raddy_http01,
            "raddy-http01",
        )
        live_tls.sendall(b"after-failed-reload")
        assert live_tls.recv(4096) == b"echo1:after-failed-reload"

        # --- Phase 2b: Valid SIGUSR1 reload adding a 2nd L4 ACME SNI + 4-way shared-port listener ---
        cfg.write_text(
            f"{{\n"
            f"    default_bind 127.0.0.1\n"
            f"    http_port {http_port}\n"
            f"    https_port {shared_port}\n"
            f"    metrics_addr 127.0.0.1:{metrics_port}\n"
            f"    acme_ca https://127.0.0.1:{directory}/dir\n"
            f"    data_dir {store_dir}\n"
            f"}}\n"
            f"tls://vless.acme.test:{l4_port} {{\n"
            f"    tls acme\n"
            f"    tls_alpn h2 http/1.1\n"
            f"    proxy 127.0.0.1:{echo1_port}\n"
            f"}}\n"
            f"tls://vless2.acme.test:{l4_port} {{\n"
            f"    tls admin@acme.test\n"
            f"    proxy 127.0.0.1:{echo2_port}\n"
            f"}}\n"
            f"tls://mux-acme.acme.test:{shared_port} {{\n"
            f"    tls acme\n"
            f"    proxy 127.0.0.1:{echo1_port}\n"
            f"}}\n"
            f"tls://mux-static.acme.test:{shared_port} {{\n"
            f"    tls {root}/static.crt {root}/static.key\n"
            f"    proxy 127.0.0.1:{echo2_port}\n"
            f"}}\n"
            f"tls://mux-pass.acme.test:{shared_port} {{\n"
            f"    proxy 127.0.0.1:{pass_backend_port}\n"
            f"}}\n"
            f"https://mux-web.acme.test:{shared_port} {{\n"
            f"    respond \"https-mux-ok\"\n"
            f"}}\n"
        )
        raddy_http01.send_signal(signal.SIGUSR1)

        pebble_plain_ctx = make_pebble_ctx()
        wait(
            lambda: check_l4_echo(l4_port, "vless2.acme.test", pebble_plain_ctx, b"echo2"),
            raddy_http01,
            "raddy-http01",
        )
        # Cached vless.acme.test cert must be preserved identically across reload, and pre-reload stream stays open!
        assert check_l4_echo(l4_port, "vless.acme.test", pebble_h2_ctx, b"echo1", "h2") == vless_cert_der
        live_tls.sendall(b"after-good-reload")
        assert live_tls.recv(4096) == b"echo1:after-good-reload"

        # Verify all 4 co-located modes on `shared_port`!
        wait(
            lambda: check_l4_echo(shared_port, "mux-acme.acme.test", pebble_plain_ctx, b"echo1"),
            raddy_http01,
            "raddy-http01",
        )
        check_l4_echo(shared_port, "mux-static.acme.test", static_trust, b"echo2")
        check_l4_echo(shared_port, "mux-pass.acme.test", pass_trust, b"passthrough")

        def check_https_mux():
            with socket.create_connection(("127.0.0.1", shared_port), 2) as raw, pebble_plain_ctx.wrap_socket(
                raw, server_hostname="mux-web.acme.test"
            ) as tls:
                tls.sendall(b"GET / HTTP/1.1\r\nHost: mux-web.acme.test\r\nConnection: close\r\n\r\n")
                with http.client.HTTPResponse(tls) as resp:
                    resp.begin()
                    assert (resp.status, resp.read()) == (200, b"https-mux-ok")

        wait(check_https_mux, raddy_http01, "raddy-http01")

        metrics_body = get_metrics_text()
        for expected_host in [
            "vless.acme.test",
            "vless2.acme.test",
            "mux-acme.acme.test",
            "mux-static.acme.test",
            "mux-web.acme.test",
        ]:
            assert f'raddy_cert_expiry_seconds{{host="{expected_host}"}}' in metrics_body, (
                f"missing raddy_cert_expiry_seconds for {expected_host} in:\n{metrics_body}"
            )

        live_tls.close()
        stop(raddy_http01)

        # --- Phase 3: L4-only DNS-01 wildcard (`sites: []`) does NOT bind `http_port` ---
        cf_token = "0123456789abcdef0123456789abcdef01234567"
        dns_cfg = root / "Raddyfile.dns01"
        dns_store = root / "store-dns01"
        dns_cfg.write_text(
            f"{{\n"
            f"    default_bind 127.0.0.1\n"
            f"    http_port {unused_http_port}\n"
            f"    https_port {https_port}\n"
            f"    metrics_addr off\n"
            f"    acme_ca https://127.0.0.1:{directory}/dir\n"
            f"    data_dir {dns_store}\n"
            f"    cloudflare {{\n"
            f"        api_token {cf_token}\n"
            f"        api_base http://127.0.0.1:{cf_port}\n"
            f"    }}\n"
            f"}}\n"
            f"tls://*.dns.acme.test:{l4_dns_port} {{\n"
            f"    tls {{\n"
            f"        dns cloudflare\n"
            f"    }}\n"
            f"    proxy 127.0.0.1:{echo1_port}\n"
            f"}}\n"
        )
        subprocess.run([binary, "--config", str(dns_cfg), "validate"], env=env, cwd=root, check=True)
        raddy_dns01 = launch("raddy-dns01", binary, "--config", str(dns_cfg), "run", "--grace-period-secs", "0")
        wild_cert_1 = wait(
            lambda: check_l4_echo(l4_dns_port, "edge1.dns.acme.test", pebble_plain_ctx, b"echo1"),
            raddy_dns01,
            "raddy-dns01",
        )
        wild_cert_2 = check_l4_echo(l4_dns_port, "edge2.dns.acme.test", pebble_plain_ctx, b"echo1")
        assert wild_cert_1 == wild_cert_2
        assert cf_state["creates"] >= 1 and cf_state["deletes"] >= 1, (
            f"expected DNS-01 TXT record create+cleanup, got {cf_state}"
        )

        # Verify `unused_http_port` was NOT opened because `sites` is empty and only DNS-01 is used!
        try:
            with socket.create_connection(("127.0.0.1", unused_http_port), 0.5):
                raise AssertionError(
                    f"HTTP port {unused_http_port} must NOT be bound for DNS-01-only L4 config with zero HTTP sites"
                )
        except ConnectionRefusedError:
            pass

        print(
            "Pebble L4 tls_terminate ACME HTTP-01, DNS-01 wildcard (no port 80), "
            "4-way shared-port multiplexing, cert expiry metrics, and SIGUSR1 reload preservation passed"
        )


if __name__ == "__main__":
    main(*(str(Path(s).resolve()) for s in sys.argv[1:]))
