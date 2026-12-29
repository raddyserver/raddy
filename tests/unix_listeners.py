#!/usr/bin/env python3
"""End-to-end tests for Raddy Unix domain socket site listeners (HTTP, HTTPS, PROXY v1/v2, SIGUSR1, SIGUSR2)."""

import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(predicate, timeout: float = 10.0, desc: str = "condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {desc}")


def unix_http_get(sock_path: Path, host: str, path: str = "/", prefix: bytes = b"") -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(prefix + req)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def tcp_http_get(port: int, host: str, path: str = "/") -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def main() -> None:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path-to-raddy>", file=sys.stderr)
        sys.exit(2)
    binary = os.path.abspath(sys.argv[1])

    with tempfile.TemporaryDirectory(prefix="raddy-unix-e2e-") as tmp:
        root = Path(tmp)
        data_dir = root / "data"
        www_dir = root / "www"
        data_dir.mkdir()
        www_dir.mkdir()
        (www_dir / "index.txt").write_text("unix-static-body\n")

        sock_plain = root / "plain.sock"
        sock_pp = root / "fallback.sock"
        sock_tls = root / "internal-tls.sock"
        metrics_sock = root / "metrics.sock"
        http_port = pick_free_port()
        l4_tls_port = pick_free_port()

        cfg_path = root / "Raddyfile"
        cfg_v1 = f"""{{
    data_dir {data_dir}
    metrics_addr unix/{metrics_sock}
    http_addr 127.0.0.1:{http_port}
    profile nginx-1.28-openssl-3
}}

http://unix.app.test {{
    bind unix/{sock_plain}|0666
    handle_path /static/* {{
        root * {www_dir}
        file_server
    }}
    handle {{
        respond "plain-unix-v1 host={{host}}" 200
    }}
}}

unix/{sock_pp}|0660 {{
    proxy_protocol v2
    respond "pp-unix client={{client_ip}} remote={{remote_host}}" 200
}}

https://unix/{sock_tls}|0600 {{
    tls internal
    respond "tls-unix-v1" 200
}}

tls://l4.example.local:{l4_tls_port} {{
    bind 127.0.0.1
    tls internal
    proxy unix/{sock_pp} {{
        proxy_protocol v2
    }}
}}

:80 {{
}}
""".replace(":80 {\n}\n", f"http://tcp.app.test:{http_port} {{\n    respond \"tcp-only\" 200\n}}\n")
        cfg_path.write_text(cfg_v1)

        # 1. Offline CLI validation (Caddyfile + JSON)
        subprocess.run([binary, "--config", str(cfg_path), "validate"], check=True)

        json_cfg = root / "unix.json"
        json_cfg.write_text(
            f"""{{
  "sites": [
    {{
      "unix_listen": "{sock_plain}",
      "unix_mode": "0666",
      "proxy_protocol": true,
      "hosts": ["*"],
      "tls": false,
      "responses": [{{"status": 200, "body": "ok"}}]
    }}
  ]
}}"""
        )
        subprocess.run([binary, "--config", str(json_cfg), "validate"], check=True)

        # 2. Spawn Raddy and verify sockets, modes, isolation, L4 -> Unix PROXY v2, and Unix TLS
        log_path = root / "raddy.log"
        log_f = open(log_path, "wb")
        proc = subprocess.Popen(
            [binary, "--config", str(cfg_path), "run", "--grace-period-secs", "2"],
            stdout=log_f,
            stderr=subprocess.STDOUT,
        )
        child_pid = None
        try:
            wait_for(
                lambda: sock_plain.exists() and sock_pp.exists() and sock_tls.exists(),
                desc="Unix site sockets bound",
            )
            assert stat.S_IMODE(sock_plain.lstat().st_mode) == 0o666
            assert stat.S_IMODE(sock_pp.lstat().st_mode) == 0o660
            assert stat.S_IMODE(sock_tls.lstat().st_mode) == 0o600
            plain_ino_v1 = sock_plain.lstat().st_ino

            # Plain HTTP + static files over Unix socket
            resp = unix_http_get(sock_plain, "unix.app.test", "/hello")
            assert b"HTTP/1.1 200 " in resp and b"plain-unix-v1 host=unix.app.test" in resp, resp
            assert b"Server: nginx\r\n" in resp, resp

            static_resp = unix_http_get(sock_plain, "unix.app.test", "/static/index.txt")
            assert b"HTTP/1.1 200 " in static_resp and static_resp.endswith(b"unix-static-body\n"), static_resp

            # Route isolation between TCP and Unix
            wait_for(
                lambda: _try_tcp(http_port),
                desc="TCP HTTP listener ready",
            )
            assert b"tcp-only" in tcp_http_get(http_port, "tcp.app.test")
            assert b"HTTP/1.1 404 " in tcp_http_get(http_port, "unix.app.test")
            assert b"HTTP/1.1 404 " in unix_http_get(sock_plain, "tcp.app.test")

            # Direct PROXY v1 over Unix socket
            pp_v1 = b"PROXY TCP4 203.0.113.77 198.51.100.1 54321 443\r\n"
            pp_resp = unix_http_get(sock_pp, "any.test", "/", prefix=pp_v1)
            assert b"pp-unix client=203.0.113.77 remote=203.0.113.77" in pp_resp, pp_resp

            # Layer 4 TLS termination -> outgoing PROXY v2 -> Raddy Unix site listener in one process
            root_ca = data_dir / "pki" / "local" / "root.crt"
            wait_for(lambda: root_ca.is_file(), desc="internal root.crt")
            ctx = ssl.create_default_context(cafile=str(root_ca))
            with socket.create_connection(("127.0.0.1", l4_tls_port), timeout=5.0) as raw:
                with ctx.wrap_socket(raw, server_hostname="l4.example.local") as tls_sock:
                    tls_sock.sendall(
                        b"GET / HTTP/1.1\r\nHost: l4.example.local\r\nConnection: close\r\n\r\n"
                    )
                    l4_out = b""
                    while True:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            break
                        l4_out += chunk
            assert b"pp-unix client=127.0.0.1 remote=127.0.0.1" in l4_out, l4_out

            # HTTPS (`tls internal`) directly over Unix domain socket
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw_u:
                raw_u.settimeout(5.0)
                raw_u.connect(str(sock_tls))
                with ctx.wrap_socket(raw_u, server_hostname="internal.unix.local") as tls_u:
                    tls_u.sendall(
                        b"GET / HTTP/1.1\r\nHost: internal.unix.local\r\nConnection: close\r\n\r\n"
                    )
                    u_tls_out = b""
                    while True:
                        chunk = tls_u.recv(4096)
                        if not chunk:
                            break
                        u_tls_out += chunk
            assert b"HTTP/1.1 200 " in u_tls_out and u_tls_out.endswith(b"tls-unix-v1"), u_tls_out

            # 3. SIGUSR1 live reload: keep sock_plain open (same inode, chmod -> 0600, new body), remove sock_tls & TCP
            cfg_v2 = f"""{{
    data_dir {data_dir}
    metrics_addr unix/{metrics_sock}
}}

unix/{sock_plain}|0600 {{
    respond "plain-unix-v2-reloaded" 200
}}
"""
            cfg_path.write_text(cfg_v2)
            os.kill(proc.pid, signal.SIGUSR1)
            def _reloaded_ok() -> bool:
                if sock_tls.exists():
                    return False
                try:
                    return b"plain-unix-v2-reloaded" in unix_http_get(sock_plain, "unix.app.test")
                except OSError:
                    return False

            wait_for(_reloaded_ok, desc="SIGUSR1 reload applied")
            assert sock_plain.lstat().st_ino == plain_ino_v1, "kept Unix socket inode must not change on SIGUSR1"
            assert stat.S_IMODE(sock_plain.lstat().st_mode) == 0o600

            # 4. SIGUSR2 zero-downtime binary upgrade inheriting active Unix site listener FD
            os.kill(proc.pid, signal.SIGUSR2)
            wait_for(lambda: proc.poll() is not None, timeout=15.0, desc="parent exit after SIGUSR2 drain")
            # Discover replacement child PID from log immediately (before any assertions) so finally: always cleans it up
            log_text = re.sub(r"\x1b\[[0-9;]*m", "", log_path.read_text(errors="replace"))
            m = re.search(r"spawned replacement process for SIGUSR2 upgrade\s+pid=(\d+)", log_text)
            if m:
                child_pid = int(m.group(1))
            assert child_pid is not None, f"could not find replacement child pid in log:\n{log_text}"
            assert sock_plain.exists(), "upgraded child must keep Unix site socket alive"
            assert sock_plain.lstat().st_ino == plain_ino_v1, "SIGUSR2 upgrade must inherit exact Unix socket inode"
            assert b"plain-unix-v2-reloaded" in unix_http_get(sock_plain, "unix.app.test")

            os.kill(child_pid, signal.SIGTERM)
            wait_for(lambda: not _pid_alive(child_pid) and not sock_plain.exists(), desc="child shutdown & socket unlink")
            child_pid = None
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if child_pid is not None and _pid_alive(child_pid):
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except OSError:
                    pass
            log_f.close()

    print("unix_listeners.py: all checks passed")


def _try_tcp(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


if __name__ == "__main__":
    main()
