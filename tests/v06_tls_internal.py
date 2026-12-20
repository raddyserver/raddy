#!/usr/bin/env python3
"""End-to-end integration tests for Caddy-style `tls internal` and 2-tier Local PKI."""

import json
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time


def free_port(family=socket.AF_INET, bind_addr="127.0.0.1"):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((bind_addr, 0))
        return s.getsockname()[1]


def has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def wait_tcp(host, port, timeout=10.0, family=socket.AF_INET):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                s.connect((host, port))
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {host}:{port}")


def run_curl(args, expect_code=200):
    cmd = [
        "curl",
        "-sS",
        "--max-time",
        "5",
        "-w",
        "\n%{http_code}",
        *args,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise AssertionError(
            f"curl failed (rc={proc.returncode}): {' '.join(cmd)}\nstderr: {proc.stderr}"
        )
    body, _, code_str = proc.stdout.rpartition("\n")
    code = int(code_str.strip())
    if code != expect_code:
        raise AssertionError(
            f"expected HTTP {expect_code}, got {code} for {' '.join(cmd)}; body={body!r}"
        )
    return body


def start_tcp_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def accept_loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                try:
                    data = conn.recv(1024)
                    if data:
                        conn.sendall(b"ECHO:" + data)
                except OSError:
                    pass

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    return port, stop, srv


def main():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <path-to-raddy>", file=sys.stderr)
        sys.exit(2)
    raddy_bin = os.path.abspath(sys.argv[1])
    assert os.path.isfile(raddy_bin), f"missing raddy binary: {raddy_bin}"
    assert shutil.which("curl"), "curl is required for v06_tls_internal.py"

    ipv6_ok = has_ipv6_loopback()
    tmp_root = tempfile.mkdtemp(prefix="raddy-tls-internal-")
    echo_port, echo_stop, echo_srv = start_tcp_echo_server()
    proc = None
    proc_json = None
    proc_ro = None

    try:
        # 1. Offline `raddy validate` with read-only RADDY_DATA_DIR must succeed with zero side effects.
        ro_parent = os.path.join(tmp_root, "ro-validate")
        os.makedirs(ro_parent, mode=0o555)
        ro_data_dir = os.path.join(ro_parent, "must-not-exist")
        val_caddyfile = os.path.join(tmp_root, "validate.Raddyfile")
        with open(val_caddyfile, "w", encoding="utf-8") as f:
            f.write(
                """
{
    http_port 28080
    https_port 28443
    metrics_addr off
}
example.local, *.example.local {
    tls internal
    respond "ok"
}
:28444 {
    tls internal {
        on_demand
    }
    respond "catchall"
}
tls://l4.local:29443 {
    tls internal
    proxy 127.0.0.1:9000
}
"""
            )
        env_val = os.environ.copy()
        env_val["RADDY_DATA_DIR"] = ro_data_dir
        res = subprocess.run(
            [raddy_bin, "--config", val_caddyfile, "validate"],
            env=env_val,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"raddy validate failed:\n{res.stdout}\n{res.stderr}"
        assert not os.path.exists(ro_data_dir), "raddy validate must not create RADDY_DATA_DIR"

        # 2. Live `raddy run` covering named, wildcard, IPv4, IPv6, mixed http+https, catchall on-demand,
        #    L4 tls_terminate (tls://, tcp://, layer4), metrics, webroot protection, and SIGUSR1 reload.
        webroot = os.path.join(tmp_root, "www")
        data_dir = os.path.join(webroot, "raddy-state")
        os.makedirs(webroot, exist_ok=True)
        with open(os.path.join(webroot, "public.txt"), "w", encoding="utf-8") as f:
            f.write("static-ok")

        http_port = free_port()
        https_port = free_port()
        catchall_port = free_port()
        ipv6_port = free_port(socket.AF_INET6, "::1") if ipv6_ok else None
        l4_sni_port = free_port()
        l4_tcp_port = free_port()
        metrics_sock = os.path.join(tmp_root, "metrics.sock")

        ipv6_block = (
            f"""
https://[::1]:{ipv6_port} {{
    bind ::1
    tls internal
    respond "ipv6-ok"
}}
"""
            if ipv6_ok
            else ""
        )

        live_caddyfile = os.path.join(tmp_root, "live.Raddyfile")

        def write_live_config(tag_label):
            with open(live_caddyfile, "w", encoding="utf-8") as f:
                f.write(
                    f"""
{{
    data_dir "{data_dir}"
    http_addr 127.0.0.1:{http_port}
    https_addr 127.0.0.1:{https_port}
    metrics_addr unix/{metrics_sock}
}}

http://localhost:{http_port}, https://localhost:{https_port} {{
    tls internal
    respond "mixed-{tag_label}"
}}

example.local:{https_port}, *.example.local:{https_port} {{
    tls internal
    root * "{webroot}"
    file_server
}}

https://127.0.0.1:{https_port} {{
    tls internal
    respond "ipv4-{tag_label}"
}}

{ipv6_block}

:{catchall_port} {{
    bind 127.0.0.1
    tls internal {{
        on_demand
    }}
    respond "catchall-{tag_label}"
}}

tls://l4.example.local:{l4_sni_port} {{
    bind 127.0.0.1
    tls internal
    tls_alpn h2 http/1.1
    proxy 127.0.0.1:{echo_port}
}}

tcp://127.0.0.1:{l4_tcp_port} {{
    tls internal
    proxy 127.0.0.1:{echo_port}
}}
"""
                )

        write_live_config("v1")
        log_path = os.path.join(tmp_root, "raddy.log")
        log_file = open(log_path, "w+", encoding="utf-8")
        proc = subprocess.Popen(
            [raddy_bin, "--config", live_caddyfile, "run"],
            stdout=log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )

        wait_tcp("127.0.0.1", https_port)
        wait_tcp("127.0.0.1", catchall_port)
        wait_tcp("127.0.0.1", l4_sni_port)
        wait_tcp("127.0.0.1", l4_tcp_port)
        if ipv6_ok:
            wait_tcp("::1", ipv6_port, family=socket.AF_INET6)

        root_crt = os.path.join(data_dir, "pki", "local", "root.crt")
        root_key = os.path.join(data_dir, "pki", "local", "root.key")
        inter_crt = os.path.join(data_dir, "pki", "local", "intermediate.crt")
        inter_key = os.path.join(data_dir, "pki", "local", "intermediate.key")
        for p, expected_mode in [
            (root_crt, 0o644),
            (inter_crt, 0o644),
            (root_key, 0o600),
            (inter_key, 0o600),
        ]:
            assert os.path.isfile(p), f"missing PKI file {p}"
            actual_mode = stat.S_IMODE(os.stat(p).st_mode)
            assert (
                actual_mode == expected_mode
            ), f"{p} expected mode {oct(expected_mode)}, got {oct(actual_mode)}"

        with open(root_crt, "rb") as f:
            root_crt_bytes_v1 = f.read()

        # Verify INFO log mentions root.crt path.
        log_file.flush()
        with open(log_path, encoding="utf-8") as lf:
            logs = lf.read()
        assert "root.crt" in logs, f"expected root.crt path in INFO logs, got:\n{logs}"

        # Verify curl --cacert root.crt across all HTTP/HTTPS modes!
        assert run_curl([f"http://localhost:{http_port}/"]) == "mixed-v1"
        assert (
            run_curl(
                [
                    "--cacert",
                    root_crt,
                    "--resolve",
                    f"localhost:{https_port}:127.0.0.1",
                    f"https://localhost:{https_port}/",
                ]
            )
            == "mixed-v1"
        )
        assert (
            run_curl(
                [
                    "--cacert",
                    root_crt,
                    "--resolve",
                    f"example.local:{https_port}:127.0.0.1",
                    f"https://example.local:{https_port}/public.txt",
                ]
            )
            == "static-ok"
        )
        assert (
            run_curl(
                [
                    "--cacert",
                    root_crt,
                    "--resolve",
                    f"deep.example.local:{https_port}:127.0.0.1",
                    f"https://deep.example.local:{https_port}/public.txt",
                ]
            )
            == "static-ok"
        )
        # Webroot protection: private key inside data_dir under webroot must return 404!
        run_curl(
            [
                "--cacert",
                root_crt,
                "--resolve",
                f"example.local:{https_port}:127.0.0.1",
                f"https://example.local:{https_port}/raddy-state/pki/local/root.key",
            ],
            expect_code=404,
        )
        # IPv4 literal (no SNI sent by curl!)
        assert (
            run_curl(["--cacert", root_crt, f"https://127.0.0.1:{https_port}/"])
            == "ipv4-v1"
        )
        if ipv6_ok:
            assert (
                run_curl(["-g", "--cacert", root_crt, f"https://[::1]:{ipv6_port}/"])
                == "ipv6-ok"
            )

        # Catchall hostless on-demand SNI + raw IP fallback
        for dyn_host in ["tenant-a.dev.local", "tenant-b.corp.internal"]:
            assert (
                run_curl(
                    [
                        "--cacert",
                        root_crt,
                        "--resolve",
                        f"{dyn_host}:{catchall_port}:127.0.0.1",
                        f"https://{dyn_host}:{catchall_port}/",
                    ]
                )
                == "catchall-v1"
            )
        assert (
            run_curl(["--cacert", root_crt, f"https://127.0.0.1:{catchall_port}/"])
            == "catchall-v1"
        )

        # Layer 4 tls_terminate verification (both named SNI tls:// and catchall tcp://)
        ctx = ssl.create_default_context(cafile=root_crt)
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", l4_sni_port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="l4.example.local") as tls_sock:
                assert tls_sock.selected_alpn_protocol() == "h2"
                tls_sock.sendall(b"hello-sni")
                assert tls_sock.recv(64) == b"ECHO:hello-sni"

        ctx_l4_any = ssl.create_default_context(cafile=root_crt)
        for target_host in ["on-demand-l4.internal", "127.0.0.1"]:
            with socket.create_connection(("127.0.0.1", l4_tcp_port), timeout=5) as raw:
                with ctx_l4_any.wrap_socket(raw, server_hostname=target_host) as tls_sock:
                    tls_sock.sendall(b"hello-tcp")
                    assert tls_sock.recv(64) == b"ECHO:hello-tcp"

        # Metrics check via Unix domain socket
        metrics_body = run_curl(
            ["--unix-socket", metrics_sock, "http://localhost/metrics"]
        )
        assert 'raddy_cert_expiry_seconds{host="example.local"}' in metrics_body
        assert 'raddy_cert_expiry_seconds{host="l4.example.local"}' in metrics_body

        # SIGUSR1 reload preserves root.crt and serves updated responses without interruption!
        write_live_config("v2")
        proc.send_signal(signal.SIGUSR1)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            body = run_curl(
                [
                    "--cacert",
                    root_crt,
                    "--resolve",
                    f"tenant-a.dev.local:{catchall_port}:127.0.0.1",
                    f"https://tenant-a.dev.local:{catchall_port}/",
                ]
            )
            if body == "catchall-v2":
                break
            time.sleep(0.1)
        assert body == "catchall-v2", f"expected reloaded response, got {body!r}"
        with open(root_crt, "rb") as f:
            assert f.read() == root_crt_bytes_v1, "root.crt changed across SIGUSR1 reload!"

        proc.terminate()
        proc.wait(timeout=10)
        proc = None

        # 3. JSON config parity (`"tls_internal": true` / `"internal": true`) reusing persisted root.crt!
        json_https_port = free_port()
        json_http_port = free_port()
        json_cfg_path = os.path.join(tmp_root, "internal.json")
        with open(json_cfg_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "data_dir": data_dir,
                    "http_addr": f"127.0.0.1:{json_http_port}",
                    "https_addr": f"127.0.0.1:{json_https_port}",
                    "metrics_addr_off": True,
                    "sites": [
                        {
                            "hosts": ["json.example.local"],
                            "tls": True,
                            "tls_internal": True,
                            "responses": [
                                {"path": "/", "status": 200, "body": "json-internal-ok"}
                            ],
                        }
                    ],
                },
                f,
            )
        proc_json = subprocess.Popen(
            [raddy_bin, "--config", json_cfg_path, "run"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        wait_tcp("127.0.0.1", json_https_port)
        assert (
            run_curl(
                [
                    "--cacert",
                    root_crt,
                    "--resolve",
                    f"json.example.local:{json_https_port}:127.0.0.1",
                    f"https://json.example.local:{json_https_port}/",
                ]
            )
            == "json-internal-ok"
        )
        proc_json.terminate()
        proc_json.wait(timeout=10)
        proc_json = None

        # 4. Read-only storage ephemeral in-memory CA fallback test (when not running as root).
        if os.geteuid() != 0:
            ro_http = free_port()
            ro_https = free_port()
            ro_cfg = os.path.join(tmp_root, "ro.Raddyfile")
            with open(ro_cfg, "w", encoding="utf-8") as f:
                f.write(
                    f"""
{{
    http_addr 127.0.0.1:{ro_http}
    https_addr 127.0.0.1:{ro_https}
    metrics_addr off
}}
ephemeral.local:{ro_https} {{
    tls internal
    respond "ephemeral-ok"
}}
"""
                )
            env_ro = os.environ.copy()
            env_ro["RADDY_DATA_DIR"] = ro_data_dir
            proc_ro = subprocess.Popen(
                [raddy_bin, "--config", ro_cfg, "run"],
                env=env_ro,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            wait_tcp("127.0.0.1", ro_https)
            assert (
                run_curl(
                    [
                        "-k",
                        "--resolve",
                        f"ephemeral.local:{ro_https}:127.0.0.1",
                        f"https://ephemeral.local:{ro_https}/",
                    ]
                )
                == "ephemeral-ok"
            )
            proc_ro.terminate()
            out_ro, _ = proc_ro.communicate(timeout=10)
            proc_ro = None
            assert "falling back to ephemeral in-memory CA" in out_ro

        print("v06_tls_internal.py: ALL TESTS PASSED")
    finally:
        for p in (proc, proc_json, proc_ro):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait(timeout=5)
        echo_stop.set()
        echo_srv.close()
        try:
            os.chmod(os.path.join(tmp_root, "ro-validate"), 0o755)
        except OSError:
            pass
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
