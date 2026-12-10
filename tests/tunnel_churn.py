"""Linux integration: real TLS echo or WSS upgrade, SIGUSR1, churn and backend FIN."""
import concurrent.futures as cf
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
from contextlib import contextmanager, ExitStack

from benchmark import distinct_ports, stop
from ws_half_close import REQUEST, REPLY, header


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError('incomplete echo')
        data.extend(part)
    return bytes(data)


def wait_for(probe, seconds):
    end = time.monotonic() + seconds
    while not probe():
        if time.monotonic() >= end:
            raise TimeoutError(f'condition still false after {seconds}s')
        time.sleep(.025)


class Origin(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128


@contextmanager
def fixture(binary, mode, root, upstream='127.0.0.1', env=None, implementation='raddy'):
    key, cert = root/'key', root/'cert'
    subprocess.run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], check=True, capture_output=True)
    client = ssl.create_default_context(cafile=cert)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    half_times = []
    ws = mode == 'wss'

    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with (self.request if ws else server.wrap_socket(self.request, server_side=True)) as conn:
                conn.settimeout(25)
                if ws:
                    assert header(conn).startswith(b'GET /ws ')
                    conn.sendall(REPLY)
                while True:
                    start = conn.recv(1)
                    if not start:
                        return
                    if ws:
                        assert start == b'\x82' and exact(conn, 1) == b'\xc0'
                        mask = exact(conn, 4)
                        data = bytes(v ^ mask[i % 4] for i, v in enumerate(exact(conn, 64)))
                    else:
                        data = start + exact(conn, 63)
                    conn.sendall((b'\x82\x40' if ws else b'') + data)
                    if data.startswith(b'HALF'):
                        when = time.monotonic()
                        conn.shutdown(socket.SHUT_WR)
                        while conn.recv(4096):
                            pass
                        half_times.append(time.monotonic() - when)
                        return

    with ExitStack() as stack:
        origin = stack.enter_context(Origin(('127.0.0.1', 0), Echo))
        # TLS unwrapping isn't needed to observe the raw TCP EOF after backend FIN.
        origin_port = origin.server_address[1]
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        http, port = distinct_ports(origin_port)
        config = root/'Raddyfile'
        settings = f'{{\n default_bind 127.0.0.1\n http_port {http}\n https_port {port}\n}}\n'
        if ws:
            site = f'https://localhost {{\n tls {cert} {key}\n reverse_proxy {upstream}:{origin_port}\n}}\n'
        else:
            site = f'tls://localhost:{port} {{\n idle_timeout 4s\n proxy {upstream}:{origin_port}\n}}\n'
        config.write_text(settings + site)
        log = root/'proxy.log'
        output = stack.enter_context(log.open('w'))
        args = [binary, '--config', config, 'run']
        if implementation == 'pingap':
            config = root/'pingap.toml'
            config.write_text(f'[basic]\nthreads = 1\npid_file = "{root}/pingap.pid"\n'
                              f'[upstreams.origin]\naddrs = ["{upstream}:{origin_port}"]\n'
                              f'[streams.tls]\naddr = "127.0.0.1:{port}"\n'
                              'sni_routes = {"localhost" = "origin"}\n')
            args = [binary, '--strict', '-c', config]
        proc = subprocess.Popen(args, cwd=root, stdout=output, stderr=output, env=env)
        stack.callback(stop, proc)
        def ready():
            if proc.poll() is not None:
                raise RuntimeError(log.read_text())
            if implementation == 'pingap':
                with socket.socket() as probe:
                    return probe.connect_ex(('127.0.0.1', port)) == 0
            return 'listener ready' in log.read_text()
        wait_for(ready, 8)
        def connect():
            raw = socket.create_connection(('127.0.0.1', port), 5)
            conn = client.wrap_socket(raw, server_hostname='localhost')
            if ws:
                conn.sendall(REQUEST)
                assert header(conn).startswith(b'HTTP/1.1 101 ')
            return conn
        def echo(conn, data):
            assert len(data) == 64
            if ws:
                mask = os.urandom(4)
                conn.sendall(b'\x82\xc0' + mask + bytes(v ^ mask[i % 4] for i, v in enumerate(data)))
                assert exact(conn, 2) == b'\x82\x40'
            else:
                conn.sendall(data)
            assert exact(conn, 64) == data
        yield proc, log, connect, echo, half_times


def check(binary, mode, root):
    with fixture(binary, mode, root) as (proc, log, connect, echo, half_times):
        fd = Path(f'/proc/{proc.pid}/fd')
        def fds(): return len(list(fd.iterdir()))
        baseline = fds()
        finish = threading.Event()
        live_count, half_count, churn_count = 32, 16, 8
        gate = threading.Barrier(live_count + 1, timeout=12)
        def live(i):
            with connect() as sock:
                seq = 0
                gate.wait()
                while not finish.is_set():
                    payload = i.to_bytes(4, 'big') + seq.to_bytes(8, 'big') + os.urandom(52)
                    echo(sock, payload)
                    seq += 1
                    time.sleep(.015)
                return seq
        def churn():
            n = 0
            while not finish.is_set():
                with connect() as sock:
                    echo(sock, os.urandom(64))
                n += 1
                time.sleep(.012)
            return n
        with cf.ThreadPoolExecutor(live_count + churn_count) as pool, ExitStack() as held:
            try:
                steady = [pool.submit(live, i) for i in range(live_count)]
                gate.wait()
                changing = [pool.submit(churn) for _ in range(churn_count)]
                for _ in range(half_count):
                    sock = held.enter_context(connect())
                    echo(sock, b'HALF' + os.urandom(60))
                interval = float(os.environ.get('TUNNEL_RELOAD_INTERVAL', '0.45'))
                for i in range(3):
                    proc.send_signal(signal.SIGUSR1)
                    wait_for(lambda: log.read_text().count('configuration reloaded') >= i + 1, 5)
                    time.sleep(interval)
                wait_for(lambda: len(half_times) == half_count, 15)
                assert max(half_times) <= (12 if mode == 'wss' else 6)
            finally:
                finish.set()
            counts = [f.result() for f in steady]
            churned = sum(f.result() for f in changing)
            assert min(counts) > 3 and churned > 0
            wait_for(lambda: fds() <= baseline, 8)
            print(json.dumps(dict(mode=mode, live=live_count, half_closed=half_count, reloads=3, echoes=sum(counts), churn=churned, max_half_seconds=round(max(half_times),3), baseline_fd=baseline, final_fd=fds())), flush=True)


if __name__ == '__main__':
    for mode in ('tls', 'wss'):
        with tempfile.TemporaryDirectory() as temp:
            check(str(Path(sys.argv[1]).resolve()), mode, Path(temp))
