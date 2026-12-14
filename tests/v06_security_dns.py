"""Integration tests for Raddy v0.6.0-rc.3 security & DNS features:
- Multi-zone sliding-window rate_limit (order rate_limit, ipv6_prefix 64, header key,
  per-zone match, jitter, log_key, handle_errors 429 preserving Retry-After)
- Native waf & coraza_waf (order coraza_waf, preset owasp / load_owasp_crs, SQLi/XSS/LFI/RCE/
  scanner blocking, zero false positives + byte-for-byte JSON body replay, body SQLi & 413
  oversized body rejection in On mode, DetectionOnly logging/metrics without blocking,
  traversal-safe exclude_path, ProtectedPaths 404 for rules_file & SecLang Include,
  SIGUSR1 live WAF rule reload, WebSocket upgrade pass-through on inspect_body on)
- HostUp DNS-01 config validation (acme_dns hostup, dns hostup, tls { dns hostup },
  mixed Cloudflare + HostUp + HTTP-01, missing HOSTUP_API_KEY & malformed api_base rejection)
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


def start_echo_ws_backend(port, stop_event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    srv.settimeout(0.2)

    def handle_conn(conn):
        try:
            conn.settimeout(5.0)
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

            body_bytes = bytearray(rest)
            cl = int(headers.get("content-length", "0"))
            while len(body_bytes) < cl:
                chunk = conn.recv(cl - len(body_bytes))
                if not chunk:
                    break
                body_bytes.extend(chunk)
            body_bytes = bytes(body_bytes[:cl]) if cl else bytes(body_bytes)

            if path == "/app/echo-raw":
                # Echo exact received request body bytes back for byte-for-byte replay check
                conn.sendall(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/octet-stream\r\n"
                        f"Content-Length: {len(body_bytes)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + body_bytes
                )
                return

            payload = json.dumps(
                {
                    "method": method,
                    "path": path,
                    "body_len": len(body_bytes),
                    "body": body_bytes.decode("utf-8", errors="replace"),
                }
            ).encode("utf-8")
            conn.sendall(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + payload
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
    return t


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


def http_req(port, path, host, method="GET", headers=None, body=b""):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.settimeout(5.0)
        hdrs = {"Host": host, "Connection": "close"}
        if headers:
            hdrs.update(headers)
        if body:
            hdrs["Content-Length"] = str(len(body))
        lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body)
        resp = HTTPResponse(sock)
        resp.begin()
        resp_body = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, resp_body


def prom_value(metrics_port, metric_name):
    status, _, body = http_req(metrics_port, "/metrics", host="127.0.0.1")
    assert status == 200, (status, body)
    text = body.decode("utf-8")
    m = re.search(rf"^{re.escape(metric_name)}\s+(-?\d+(?:\.\d+)?)$", text, re.MULTILINE)
    assert m, f"metric {metric_name!r} not found in:\n{text}"
    val = m.group(1)
    return float(val) if "." in val else int(val)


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


def validate_cfg(binary, cfg_path, env_overrides=None, unset_keys=()):
    env = os.environ.copy()
    for k in unset_keys:
        env.pop(k, None)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [binary, "--config", str(cfg_path), "validate"],
        env=env,
        capture_output=True,
        text=True,
    )


def run_hostup_validation_checks(binary, root):
    # 1. Global acme_dns hostup <token> with wildcard
    p1 = root / "hostup_acme_dns.Raddyfile"
    p1.write_text(
        """{
    email admin@example.se
    acme_dns hostup test-hostup-token-123
}
example.se, *.example.se {
    respond "ok" 200
}
"""
    )
    r = validate_cfg(binary, p1, unset_keys=("HOSTUP_API_KEY", "CF_API_TOKEN"))
    assert r.returncode == 0, f"acme_dns hostup validate failed: {r.stderr}"

    # 2. Global dns hostup reading HOSTUP_API_KEY from env
    p2 = root / "hostup_dns_env.Raddyfile"
    p2.write_text(
        """{
    email admin@example.se
    dns hostup
}
*.env.example.se {
    respond "ok" 200
}
"""
    )
    r_ok = validate_cfg(
        binary,
        p2,
        env_overrides={"HOSTUP_API_KEY": "env-hostup-token-456"},
        unset_keys=("CF_API_TOKEN",),
    )
    assert r_ok.returncode == 0, f"dns hostup env validate failed: {r_ok.stderr}"

    # 3. Missing HOSTUP_API_KEY must be rejected
    r_miss = validate_cfg(binary, p2, unset_keys=("HOSTUP_API_KEY", "CF_API_TOKEN"))
    assert r_miss.returncode != 0, "expected missing HOSTUP_API_KEY to fail validation"

    # 4. Mixed Cloudflare + HostUp + HTTP-01 on the same instance
    p3 = root / "hostup_mixed.Raddyfile"
    p3.write_text(
        """{
    email admin@example.se
}
cf.example.com, *.cf.example.com {
    tls {
        dns cloudflare cf_test_scoped_token_1234567890abcdef1234
    }
    respond "cf" 200
}
hu.example.se, *.hu.example.se {
    tls {
        dns hostup {
            api_token hu-site-token-xyz
        }
    }
    respond "hu" 200
}
http01.example.org {
    respond "http01" 200
}
"""
    )
    r_mix = validate_cfg(binary, p3, unset_keys=("HOSTUP_API_KEY", "CF_API_TOKEN"))
    assert r_mix.returncode == 0, f"mixed providers validate failed: {r_mix.stderr}"

    # 5. Malformed HostUp api_base must be rejected
    p4 = root / "hostup_bad_base.Raddyfile"
    p4.write_text(
        """{
    email admin@example.se
    hostup {
        api_token test-token
        api_base "https://bad host/v2"
    }
}
bad.example.se {
    respond "ok" 200
}
"""
    )
    r_bad = validate_cfg(binary, p4, unset_keys=("HOSTUP_API_KEY",))
    assert r_bad.returncode != 0, "expected malformed HostUp api_base to fail validation"


def main(binary):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="raddy-sec-")))
        stop_event = threading.Event()
        stack.callback(stop_event.set)

        # Part A: HostUp DNS-01 config validation checks
        run_hostup_validation_checks(binary, root)

        # Part B: Live multi-zone rate_limit + native waf + coraza_waf server
        http_port, metrics_port, echo_port = reserve_ports(3)
        start_echo_ws_backend(echo_port, stop_event)

        pub = root / "public"
        pub.mkdir()
        (pub / "ok.txt").write_text("public-ok")
        waf_rules_file = pub / "custom.waf"
        waf_rules_file.write_text(
            'SecRule REQUEST_URI "@contains /v1-secret" "id:99001,phase:1,deny,status:403,msg:\'v1\'"\n'
        )
        seclang_inc_file = pub / "seclang.conf"
        seclang_inc_file.write_text(
            'SecRule REQUEST_URI "@contains /detect-me" "id:99101,phase:1,deny,status:403,msg:\'detect\'"\n'
        )

        cfg_path = root / "Raddyfile"
        cfg_path.write_text(
            f"""{{
    auto_https off
    default_bind 127.0.0.1
    http_port {http_port}
    metrics_addr 127.0.0.1:{metrics_port}
    order rate_limit first
    order coraza_waf first
    trusted_proxies 127.0.0.1/32
    client_ip_headers CF-Connecting-IP X-Forwarded-For
}}

http://rl.test:{http_port} {{
    rate_limit {{
        zone ipv6_subnet {{
            match {{
                path /v6*
            }}
            key {{client_ip}}
            ipv6_prefix 64
            events 2
            window 10s
        }}
        zone api_keys {{
            match {{
                path /api/*
            }}
            key {{http.request.header.X-API-Key}}
            events 2
            window 10s
        }}
        jitter 0.1
        log_key
    }}
    handle_errors 429 {{
        respond "custom-429" 429
    }}
    respond "rl-ok" 200
}}

http://waf.test:{http_port} {{
    waf {{
        mode on
        preset owasp
        anomaly_threshold 5
        inspect_body on
        max_body_bytes 256
        body_limit_action reject
        exclude_path /xhttp/*
        rules_file {waf_rules_file}
    }}
    handle_errors 403 {{
        respond "waf-blocked-403" 403
    }}
    handle_errors 413 {{
        respond "waf-body-too-large" 413
    }}
    handle /app/* {{
        reverse_proxy http://127.0.0.1:{echo_port}
    }}
    handle /xhttp/* {{
        reverse_proxy http://127.0.0.1:{echo_port}
    }}
    handle /ws {{
        reverse_proxy http://127.0.0.1:{echo_port}
    }}
    handle {{
        root * {pub}
        file_server
    }}
}}

http://coraza.test:{http_port} {{
    coraza_waf {{
        load_owasp_crs
        directives `
            SecRuleEngine DetectionOnly
            SecRequestBodyAccess On
            SecRequestBodyLimit 128
            SecRequestBodyLimitAction Reject
        `
        include {seclang_inc_file}
    }}
    handle /app/* {{
        reverse_proxy http://127.0.0.1:{echo_port}
    }}
    handle {{
        root * {pub}
        file_server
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
        wait_port(http_port, proc, log_path)
        wait_port(metrics_port, proc, log_path)

        # 1. Multi-zone sliding-window rate_limit:
        #    (a) IPv6 /64 prefix shares quota across 2001:db8:abcd::1 & ::99
        assert http_req(http_port, "/v6", "rl.test", headers={"CF-Connecting-IP": "2001:db8:abcd::1"})[0] == 200
        assert http_req(http_port, "/v6", "rl.test", headers={"CF-Connecting-IP": "2001:db8:abcd::99"})[0] == 200
        st, hdrs, body = http_req(
            http_port, "/v6", "rl.test", headers={"CF-Connecting-IP": "2001:db8:abcd::42"}
        )
        assert st == 429 and body == b"custom-429", (st, body)
        assert "retry-after" in hdrs and int(hdrs["retry-after"]) >= 1, hdrs
        # Different /64 gets its own bucket
        assert http_req(http_port, "/v6", "rl.test", headers={"CF-Connecting-IP": "2001:db8:9999::1"})[0] == 200

        #    (b) Per-zone match + custom header key {http.request.header.X-API-Key}
        assert http_req(http_port, "/api/v1", "rl.test", headers={"X-API-Key": "key-alpha"})[0] == 200
        assert http_req(http_port, "/api/v1", "rl.test", headers={"X-API-Key": "key-alpha"})[0] == 200
        st, hdrs, body = http_req(http_port, "/api/v1", "rl.test", headers={"X-API-Key": "key-alpha"})
        assert st == 429 and body == b"custom-429" and int(hdrs.get("retry-after", "0")) >= 1, (st, hdrs, body)
        assert http_req(http_port, "/api/v1", "rl.test", headers={"X-API-Key": "key-beta"})[0] == 200
        # Unmatched path is not limited by either zone
        for _ in range(4):
            assert http_req(http_port, "/other", "rl.test")[0] == 200

        # 2. Native WAF (On mode, preset owasp):
        blocked_before = prom_value(metrics_port, "raddy_waf_blocked_total")
        probes = [
            ("/app/item?id=1+UNION+SELECT+username,password+FROM+users", {}),
            ("/app/search?q=%3Cscript%3Ealert(1)%3C/script%3E", {}),
            ("/app/file?p=../../../../etc/passwd", {}),
            ("/app/run?cmd=foo;cat+/etc/passwd", {}),
            ("/app/ping", {"User-Agent": "sqlmap/1.7"}),
        ]
        for path, hdrs in probes:
            st, _, body = http_req(http_port, path, "waf.test", headers=hdrs)
            assert st == 403 and body == b"waf-blocked-403", (path, st, body)
        blocked_after = prom_value(metrics_port, "raddy_waf_blocked_total")
        assert blocked_after - blocked_before >= len(probes), (blocked_before, blocked_after)

        # Normal queries & form/JSON payloads pass with zero false positives + byte-for-byte body replay
        st, _, _ = http_req(http_port, "/app/list?page=1&id=42&cat=books&onchange=1", "waf.test")
        assert st == 200, f"false positive on benign query: {st}"

        clean_json = b'{"name":"alice","id":123,"note":"Dog & cat","ok":true}'
        st, _, echoed = http_req(
            http_port,
            "/app/echo-raw",
            "waf.test",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=clean_json,
        )
        assert st == 200 and echoed == clean_json, (st, echoed)

        # SQLi in JSON body blocked with 403
        sqli_json = b'{"query":"1 UNION SELECT username,password FROM users"}'
        st, _, body = http_req(
            http_port,
            "/app/echo-raw",
            "waf.test",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=sqli_json,
        )
        assert st == 403 and body == b"waf-blocked-403", (st, body)

        # Oversized body rejected with 413 in On mode (max_body_bytes = 256)
        big_json = b'{"pad":"' + (b"a" * 300) + b'"}'
        st, _, body = http_req(
            http_port,
            "/app/echo-raw",
            "waf.test",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=big_json,
        )
        assert st == 413 and body == b"waf-body-too-large", (st, body)

        # exclude_path /xhttp/* allows normal excluded path but blocks dot-segment traversal
        assert http_req(http_port, "/xhttp/ok?q=1+UNION+SELECT+1+FROM+users", "waf.test")[0] == 200
        assert (
            http_req(http_port, "/xhttp/../admin?q=1+UNION+SELECT+1+FROM+users", "waf.test")[0]
            == 403
        )

        # WebSocket upgrade (101) passes unbuffered on inspect_body on site
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        with socket.create_connection(("127.0.0.1", http_port), timeout=5.0) as ws:
            ws.settimeout(5.0)
            ws.sendall(
                (
                    "GET /ws HTTP/1.1\r\n"
                    "Host: waf.test\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                chunk = ws.recv(4096)
                assert chunk, "ws closed"
                raw.extend(chunk)
            head = bytes(raw).split(b"\r\n\r\n", 1)[0].decode("latin1")
            assert "101 Switching Protocols" in head and expected_accept in head, head
            ws.sendall(b"waf-ws-ok")
            assert ws.recv(16) == b"waf-ws-ok"

        # ProtectedPaths: custom.waf & seclang.conf return 404 via file_server while ok.txt returns 200
        assert http_req(http_port, "/ok.txt", "waf.test")[0] == 200
        assert http_req(http_port, "/custom.waf", "waf.test")[0] == 404
        assert http_req(http_port, "/seclang.conf", "coraza.test")[0] == 404

        # 3. coraza_waf DetectionOnly mode: allows SQLi + oversized body (preserved intact) & counts detections
        det_before = prom_value(metrics_port, "raddy_waf_detected_total")
        st, _, _ = http_req(
            http_port, "/app/item?id=1+UNION+SELECT+username,password+FROM+users", "coraza.test"
        )
        assert st == 200, f"DetectionOnly must not block SQLi: {st}"
        st, _, _ = http_req(http_port, "/app/detect-me", "coraza.test")
        assert st == 200, f"DetectionOnly must not block included SecRule: {st}"

        over_detect = b'{"data":"' + (b"z" * 180) + b'"}'
        st, _, echoed_det = http_req(
            http_port,
            "/app/echo-raw",
            "coraza.test",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=over_detect,
        )
        assert st == 200 and echoed_det == over_detect, (st, len(echoed_det), len(over_detect))
        det_after = prom_value(metrics_port, "raddy_waf_detected_total")
        assert det_after - det_before >= 3, (det_before, det_after)

        # 4. SIGUSR1 live reload of external WAF rules_file
        assert http_req(http_port, "/app/v1-secret", "waf.test")[0] == 403
        assert http_req(http_port, "/app/v2-secret", "waf.test")[0] == 200

        waf_rules_file.write_text(
            'SecRule REQUEST_URI "@contains /v2-secret" "id:99002,phase:1,deny,status:403,msg:\'v2\'"\n'
        )
        proc.send_signal(signal.SIGUSR1)

        def waf_reloaded():
            return (
                http_req(http_port, "/app/v2-secret", "waf.test")[0] == 403
                and http_req(http_port, "/app/v1-secret", "waf.test")[0] == 200
            )

        wait_until(waf_reloaded, timeout=5.0, message="SIGUSR1 WAF rules_file reload did not take effect")

        print(
            json.dumps(
                {
                    "hostup_validate": "ok",
                    "multizone_rate_limit": "ok",
                    "waf_owasp_and_body_replay": "ok",
                    "waf_exclude_traversal_and_ws": "ok",
                    "coraza_detection_only": "ok",
                    "waf_protected_and_sigusr1_reload": "ok",
                }
            )
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <raddy-binary>")
    main(sys.argv[1])
