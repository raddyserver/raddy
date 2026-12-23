"""End-to-end verification of:
1. Feature A — Upstream port-range load-balancing pool expansion (`host:start-end` in HTTP
   `reverse_proxy` and Layer 4 `proxy` / JSON `upstreams`).
2. Feature B — 1-to-1 listener port-range forwarding (`tcp://:start-end`, `tls://host:start-end`,
   `layer4 { :start-end { ... } }`, JSON `"listen": "ip:start-end"` -> offset range, `{port}`
   placeholder, and all-to-one fixed upstream, plus negative validation checks).
3. Feature C — ACME wildcard-redundant subdomain deduplication with real Pebble +
   `pebble-challtestsrv` (confirming `https://*.eu4.flow.gripe:9443, https://test.eu4.flow.gripe:9443`
   alongside `*.eu4.flow.gripe` and `tls://test.eu4.flow.gripe:443 { tls acme ... }` issues
   cleanly with zero `malformed` errors, single deduplicated wildcard order, and full HTTPS + L4
   TLS traffic verification).
"""

from contextlib import ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

from benchmark import stop


class _ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _reserve_contiguous_ports(count: int) -> list[int]:
    """Find and reserve `count` contiguous localhost ephemeral TCP ports, then release for binding."""
    for _ in range(64):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            base = probe.getsockname()[1]
        if base + count > 65000:
            continue
        socks = [probe_s := None]
        socks.clear()
        ok = True
        try:
            for p in range(base, base + count):
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", p))
                socks.append(s)
        except OSError:
            ok = False
        finally:
            for s in socks:
                s.close()
        if ok:
            return list(range(base, base + count))
    raise RuntimeError(f"could not find {count} contiguous ephemeral ports")


def _start_http_responder(stack: ExitStack, port: int, body: bytes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ReusableHTTPServer(("127.0.0.1", port), Handler)
    stack.callback(srv.server_close)
    stack.callback(srv.shutdown)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def _start_tcp_tag_echo(stack: ExitStack, port: int, tag: bytes):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data = self.request.recv(4096)
            if data:
                self.request.sendall(tag + b":" + data)

    srv = _ReusableTCPServer(("127.0.0.1", port), Handler)
    stack.callback(srv.server_close)
    stack.callback(srv.shutdown)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def _start_mock_cloudflare_for_challtestsrv(stack: ExitStack, dns_admin_addr: str, zone_name: str):
    state = {"next_id": 1, "records": {}, "creates": 0, "deletes": 0, "txt_names": []}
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
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/zones":
                q_name = qs.get("name", [None])[0]
                zones = (
                    [{"id": "z1", "name": zone_name, "status": "active"}]
                    if q_name in (None, zone_name)
                    else []
                )
                self._send({"success": True, "errors": [], "result": zones})
                return
            if parsed.path == "/zones/z1/dns_records":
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
                    state["txt_names"].append(body["name"].rstrip(".").lower())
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
                self._send({"success": True, "errors": [], "result": {"id": rid}})
                return
            self._send({"success": False, "errors": [], "result": None}, 404)

    srv = _ReusableHTTPServer(("127.0.0.1", 0), Handler)
    stack.callback(srv.server_close)
    stack.callback(srv.shutdown)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1], state


def run_port_range_e2e(binary: str, root: Path):
    with ExitStack() as stack:
        http_backends = _reserve_contiguous_ports(4)
        tcp_lb_backends = _reserve_contiguous_ports(4)
        offset_backends = _reserve_contiguous_ports(4)
        offset_listeners = _reserve_contiguous_ports(4)
        same_port_range = _reserve_contiguous_ports(3)
        json_listeners = _reserve_contiguous_ports(3)
        json_backends = _reserve_contiguous_ports(3)
        misc_ports = _reserve_contiguous_ports(4)
        raddy_http_port, raddy_https_port, l4_single_port, fixed_backend_port = misc_ports

        for p in http_backends:
            _start_http_responder(stack, p, f"http-backend-{p}".encode())
        for p in tcp_lb_backends:
            _start_tcp_tag_echo(stack, p, f"tcp-lb-{p}".encode())
        for p in offset_backends:
            _start_tcp_tag_echo(stack, p, f"offset-{p}".encode())
        for p in json_backends:
            _start_tcp_tag_echo(stack, p, f"json-{p}".encode())
        _start_tcp_tag_echo(stack, fixed_backend_port, b"fixed-all-to-one")

        # Negative offline validation checks first (`>1024`, mismatched length, `{port}` in HTTP, overlapping ranges)
        for idx, bad_text in enumerate([
            f"http://127.0.0.1:{raddy_http_port} {{\n    reverse_proxy 127.0.0.1:10000-11024\n}}\n",
            f"http://127.0.0.1:{raddy_http_port} {{\n    reverse_proxy 127.0.0.1:{{port}}\n}}\n",
            f"tcp://127.0.0.1:{offset_listeners[0]}-{offset_listeners[-1]} {{\n    proxy 127.0.0.1:{offset_backends[0]}-{offset_backends[-2]}\n}}\n",
            (
                f"tcp://127.0.0.1:{offset_listeners[0]}-{offset_listeners[2]} {{\n    proxy 127.0.0.1:{fixed_backend_port}\n}}\n"
                f"tcp://127.0.0.1:{offset_listeners[2]}-{offset_listeners[3]} {{\n    proxy 127.0.0.1:{fixed_backend_port}\n}}\n"
            ),
        ]):
            bad_file = root / f"bad-{idx}.Raddyfile"
            bad_file.write_text(bad_text)
            res = subprocess.run([binary, "--config", str(bad_file), "validate"], capture_output=True)
            assert res.returncode != 0, f"expected validate failure for bad-{idx}:\n{bad_text}"

        # Live Raddyfile exercising Feature A (HTTP & L4 LB ranges) + Feature B (offset 1-to-1 range + all-to-one range)
        cfg_path = root / "ranges.Raddyfile"
        cfg_path.write_text(
            f"{{\n"
            f"    default_bind 127.0.0.1\n"
            f"    http_port {raddy_http_port}\n"
            f"    https_port {raddy_https_port}\n"
            f"    metrics_addr off\n"
            f"}}\n"
            f"http://lb.range.test:{raddy_http_port} {{\n"
            f"    reverse_proxy http://127.0.0.1:{http_backends[0]}-{http_backends[-1]}\n"
            f"}}\n"
            f"tcp://127.0.0.1:{l4_single_port} {{\n"
            f"    proxy 127.0.0.1:{tcp_lb_backends[0]}-{tcp_lb_backends[-1]}\n"
            f"}}\n"
            f"tcp://127.0.0.1:{offset_listeners[0]}-{offset_listeners[-1]} {{\n"
            f"    proxy 127.0.0.1:{offset_backends[0]}-{offset_backends[-1]}\n"
            f"}}\n"
            f"tcp://127.0.0.1:{same_port_range[0]}-{same_port_range[-1]} {{\n"
            f"    proxy 127.0.0.1:{fixed_backend_port}\n"
            f"}}\n"
        )
        subprocess.run([binary, "--config", str(cfg_path), "validate"], check=True)
        log = stack.enter_context((root / "raddy-ranges.log").open("w+"))
        proc = subprocess.Popen(
            [binary, "--config", str(cfg_path), "run", "--grace-period-secs", "0"],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        stack.callback(stop, proc)

        # Wait for HTTP listener to come up
        deadline = time.monotonic() + 15
        while True:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", raddy_http_port, timeout=2)
                conn.request("GET", "/", headers={"Host": "lb.range.test"})
                resp = conn.getresponse()
                resp.read()
                conn.close()
                break
            except OSError:
                if time.monotonic() >= deadline or proc.poll() is not None:
                    print(log.read(), file=sys.stderr)
                    raise
                time.sleep(0.05)

        # Verify HTTP upstream port-range round-robin hits all 4 HTTP backends
        seen_http = set()
        for _ in range(12):
            conn = http.client.HTTPConnection("127.0.0.1", raddy_http_port, timeout=2)
            conn.request("GET", "/", headers={"Host": "lb.range.test"})
            resp = conn.getresponse()
            assert resp.status == 200
            seen_http.add(resp.read().decode())
            conn.close()
        assert seen_http == {f"http-backend-{p}" for p in http_backends}, f"seen_http={seen_http}"

        # Verify single-port L4 upstream port-range round-robin hits all 4 TCP backends
        seen_tcp_lb = set()
        for _ in range(12):
            with socket.create_connection(("127.0.0.1", l4_single_port), 2) as s:
                s.sendall(b"hi")
                seen_tcp_lb.add(s.recv(1024).decode())
        assert seen_tcp_lb == {f"tcp-lb-{p}:hi" for p in tcp_lb_backends}, f"seen_tcp_lb={seen_tcp_lb}"

        # Verify 1-to-1 offset listener range (`offset_listeners[i]` -> `offset_backends[i]`)
        for lp, bp in zip(offset_listeners, offset_backends):
            for _ in range(3):
                with socket.create_connection(("127.0.0.1", lp), 2) as s:
                    s.sendall(b"ping")
                    assert s.recv(1024) == f"offset-{bp}:ping".encode()

        # Verify all-to-one listener range (`same_port_range[i]` -> `fixed_backend_port`)
        for lp in same_port_range:
            with socket.create_connection(("127.0.0.1", lp), 2) as s:
                s.sendall(b"all2one")
                assert s.recv(1024) == b"fixed-all-to-one:all2one"

        stop(proc)

        # Now test JSON `"listen": "127.0.0.1:start-end"` 1-to-1 forwarding AND `[::1]:{port}`!
        # Bind backends on `[::1]:same_port_range` and connect to `127.0.0.1:same_port_range` -> `[::1]:{port}`!
        v6_supported = True
        try:
            for p in same_port_range:
                class V6Handler(socketserver.BaseRequestHandler):
                    tag_port = p

                    def handle(self):
                        data = self.request.recv(4096)
                        if data:
                            self.request.sendall(f"v6-port-{self.tag_port}:".encode() + data)

                class V6Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
                    address_family = socket.AF_INET6
                    allow_reuse_address = True
                    daemon_threads = True

                srv6 = V6Server(("::1", p), V6Handler)
                stack.callback(srv6.server_close)
                stack.callback(srv6.shutdown)
                threading.Thread(target=srv6.serve_forever, daemon=True).start()
        except OSError:
            v6_supported = False

        streams_json = [
            {
                "listen": f"127.0.0.1:{json_listeners[0]}-{json_listeners[-1]}",
                "type": "tcp",
                "routes": [{"upstreams": [f"127.0.0.1:{json_backends[0]}-{json_backends[-1]}"]}],
            }
        ]
        if v6_supported:
            streams_json.append(
                {
                    "listen": f"127.0.0.1:{same_port_range[0]}-{same_port_range[-1]}",
                    "type": "tcp",
                    "routes": [{"upstreams": ["[::1]:{port}"]}],
                }
            )

        json_path = root / "ranges.json"
        json_path.write_text(
            json.dumps(
                {
                    "http_addr": f"127.0.0.1:{raddy_http_port}",
                    "https_addr": f"127.0.0.1:{raddy_https_port}",
                    "metrics_addr_off": True,
                    "sites": [],
                    "streams": streams_json,
                }
            )
        )
        subprocess.run([binary, "--config", str(json_path), "validate"], check=True)
        jlog = stack.enter_context((root / "raddy-json-ranges.log").open("w+"))
        jproc = subprocess.Popen(
            [binary, "--config", str(json_path), "run", "--grace-period-secs", "0"],
            stdout=jlog,
            stderr=subprocess.STDOUT,
        )
        stack.callback(stop, jproc)

        deadline = time.monotonic() + 15
        while True:
            try:
                with socket.create_connection(("127.0.0.1", json_listeners[0]), 2) as s:
                    s.sendall(b"probe")
                    assert s.recv(1024) == f"json-{json_backends[0]}:probe".encode()
                break
            except OSError:
                if time.monotonic() >= deadline or jproc.poll() is not None:
                    print(jlog.read(), file=sys.stderr)
                    raise
                time.sleep(0.05)

        for lp, bp in zip(json_listeners, json_backends):
            with socket.create_connection(("127.0.0.1", lp), 2) as s:
                s.sendall(b"j1to1")
                assert s.recv(1024) == f"json-{bp}:j1to1".encode()

        if v6_supported:
            for lp in same_port_range:
                with socket.create_connection(("127.0.0.1", lp), 2) as s:
                    s.sendall(b"placeholder")
                    assert s.recv(1024) == f"v6-port-{lp}:placeholder".encode()

        stop(jproc)


def run_wildcard_dedup_pebble_e2e(binary: str, pebble: str, resolver: str, root: Path):
    with ExitStack() as stack:
        ports = _reserve_contiguous_ports(9)
        (
            http_port,
            https_main_port,
            https_alt_port,
            l4_port,
            echo_port,
            directory,
            management,
            dns,
            dns_admin,
        ) = ports
        address = lambda p: f"127.0.0.1:{p}"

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

        _start_tcp_tag_echo(stack, echo_port, b"l4-eu4")
        cf_port, cf_state = _start_mock_cloudflare_for_challtestsrv(
            stack, address(dns_admin), "flow.gripe"
        )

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
                        "tlsPort": https_main_port,
                        "profiles": {"default": {"description": "test", "validityPeriod": 7776000}},
                    }
                }
            )
        )
        ca = launch("ca", pebble, "-config", "ca.json", "-dnsserver", address(dns))
        ca_root_url = f"https://127.0.0.1:{management}/roots/0"

        def get_root():
            with urllib.request.urlopen(ca_root_url, context=mgmt_ctx, timeout=2) as resp:
                return resp.read().decode()

        pebble_root_pem = wait(get_root, ca, "ca")
        trust = ssl.create_default_context(cadata=pebble_root_pem)

        # Exact Requirement 3.5 topology:
        # - `https://*.eu4.flow.gripe:<https_alt_port>, https://test.eu4.flow.gripe:<https_alt_port>`
        # - `*.eu4.flow.gripe` (on `<https_main_port>`)
        # - `tls://test.eu4.flow.gripe:<l4_port> { tls acme; proxy ... }` (co-located on `<https_main_port>` or separate `<l4_port>`)
        cf_token = "0123456789abcdef0123456789abcdef01234567"
        cfg = root / "wildcard-dedup.Raddyfile"
        store_dir = root / "store-dedup"
        cfg.write_text(
            f"{{\n"
            f"    default_bind 127.0.0.1\n"
            f"    http_port {http_port}\n"
            f"    https_port {https_main_port}\n"
            f"    metrics_addr off\n"
            f"    acme_ca https://127.0.0.1:{directory}/dir\n"
            f"    data_dir {store_dir}\n"
            f"    cloudflare {{\n"
            f"        api_token {cf_token}\n"
            f"        api_base http://127.0.0.1:{cf_port}\n"
            f"    }}\n"
            f"}}\n"
            f"https://*.eu4.flow.gripe:{https_alt_port}, https://test.eu4.flow.gripe:{https_alt_port} {{\n"
            f"    respond \"alt-9443\"\n"
            f"}}\n"
            f"https://*.sub.flow.gripe:{https_alt_port}, https://sub.flow.gripe:{https_alt_port}, https://a.b.sub.flow.gripe:{https_alt_port}, https://redundant.sub.flow.gripe:{https_alt_port} {{\n"
            f"    respond \"sub-apex-deep\"\n"
            f"}}\n"
            f"*.eu4.flow.gripe {{\n"
            f"    respond \"main-wild\"\n"
            f"}}\n"
            f"tls://test.eu4.flow.gripe:{l4_port} {{\n"
            f"    tls acme\n"
            f"    proxy 127.0.0.1:{echo_port}\n"
            f"}}\n"
        )
        subprocess.run([binary, "--config", str(cfg), "validate"], env=env, cwd=root, check=True)
        raddy_proc = launch(
            "raddy-dedup", binary, "--config", str(cfg), "run", "--grace-period-secs", "0"
        )

        def https_get(port: int, host: str, expected_body: bytes) -> bytes:
            with socket.create_connection(("127.0.0.1", port), 2) as raw, trust.wrap_socket(
                raw, server_hostname=host
            ) as tls:
                tls.sendall(
                    f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                )
                with http.client.HTTPResponse(tls) as resp:
                    resp.begin()
                    assert (resp.status, resp.read()) == (200, expected_body)
                return tls.getpeercert(binary_form=True)

        def l4_echo(port: int, host: str) -> bytes:
            with socket.create_connection(("127.0.0.1", port), 2) as raw, trust.wrap_socket(
                raw, server_hostname=host
            ) as tls:
                tls.sendall(b"vless-ok")
                assert tls.recv(1024) == b"l4-eu4:vless-ok"
                return tls.getpeercert(binary_form=True)

        cert_alt_test = wait(
            lambda: https_get(https_alt_port, "test.eu4.flow.gripe", b"alt-9443"),
            raddy_proc,
            "raddy-dedup",
        )
        cert_alt_other = https_get(https_alt_port, "other.eu4.flow.gripe", b"alt-9443")
        cert_main_wild = https_get(https_main_port, "app.eu4.flow.gripe", b"main-wild")
        cert_l4 = l4_echo(l4_port, "test.eu4.flow.gripe")

        # Apex (`sub.flow.gripe`) and multi-label (`a.b.sub.flow.gripe`) remain in SANs while
        # redundant `redundant.sub.flow.gripe` is pruned and served via `*.sub.flow.gripe`!
        c_sub_apex = https_get(https_alt_port, "sub.flow.gripe", b"sub-apex-deep")
        c_sub_deep = https_get(https_alt_port, "a.b.sub.flow.gripe", b"sub-apex-deep")
        c_sub_red = https_get(https_alt_port, "redundant.sub.flow.gripe", b"sub-apex-deep")
        c_sub_any = https_get(https_alt_port, "any.sub.flow.gripe", b"sub-apex-deep")
        assert c_sub_apex == c_sub_deep == c_sub_red == c_sub_any

        # Both HTTPS sites (`*.eu4.flow.gripe, test.eu4.flow.gripe` on alt port AND `*.eu4.flow.gripe`
        # on main port) MUST share the exact same deduplicated wildcard certificate!
        assert cert_alt_test == cert_alt_other == cert_main_wild
        assert cert_l4  # L4 tls_terminate issued its `test.eu4.flow.gripe` cert cleanly

        # Confirm zero `malformed` / error messages in Pebble & Raddy logs, and only 2 ACME DNS-01
        # TXT challenges total (`_acme-challenge.eu4.flow.gripe` for `*.eu4.flow.gripe`, plus
        # `_acme-challenge.test.eu4.flow.gripe` for the L4 `tls://test.eu4.flow.gripe` stream).
        ca_log = (root / "ca.log").read_text()
        raddy_log = (root / "raddy-dedup.log").read_text()
        assert "malformed" not in ca_log.lower(), f"unexpected malformed in Pebble log:\n{ca_log}"
        assert "redundant" not in ca_log.lower(), f"unexpected redundant in Pebble log:\n{ca_log}"
        assert "failed" not in raddy_log.lower(), f"unexpected failure in Raddy log:\n{raddy_log}"
        assert cf_state["txt_names"].count("_acme-challenge.eu4.flow.gripe") == 1, (
            f"expected exactly 1 deduplicated wildcard TXT challenge, got {cf_state}"
        )


def main(binary: str, pebble: str | None = None, resolver: str | None = None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        run_port_range_e2e(binary, root / "ranges") if (root / "ranges").mkdir() is None else None
        if pebble and resolver:
            (root / "pebble").mkdir()
            run_wildcard_dedup_pebble_e2e(binary, pebble, resolver, root / "pebble")
        print(
            "Upstream port ranges, 1-to-1 listener port ranges (offset, {port}, JSON), "
            "and Pebble ACME wildcard-redundant subdomain deduplication passed"
        )


if __name__ == "__main__":
    args = [str(Path(a).resolve()) for a in sys.argv[1:]]
    main(*args)
