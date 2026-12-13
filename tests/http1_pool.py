"""Exercise default HTTP/1 pooling with an origin that labels each TCP connection."""
import concurrent.futures
import http.client
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from benchmark import distinct_ports, stop


class OriginServer(ThreadingHTTPServer):
    request_queue_size = 128


class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        with self.server.lock:
            self.server.count += 1
            self.number = self.server.count

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == '/stale-retry':
            with self.server.lock:
                drop = self.server.drop_next_get
                self.server.drop_next_get = False
            if drop:
                self.close_connection = True
                return
        self.serve(b'expected')

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        with self.server.lock:
            self.server.posts.append(data)
        if self.path == '/post-drop':
            self.close_connection = True
            return
        self.serve(data)

    def serve(self, data):
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Origin', str(self.number))
        self.end_headers()
        if self.path in ('/hold', '/cut', '/abort'):
            self.wfile.write(data[:1])
            self.wfile.flush()
            if self.path == '/cut':
                self.close_connection = True
                return
            self.server.release.wait(4)
            data = data[1:]
        self.wfile.write(data)
        if self.path == '/close':
            self.close_connection = True


def main(binary):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        origin = stack.enter_context(OriginServer(('127.0.0.1', 0), Origin))
        origin.lock = threading.Lock()
        origin.count, origin.posts, origin.release = 0, [], threading.Event()
        origin.drop_next_get = False
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        port, tls = distinct_ports(origin.server_port)
        cfg = root/'Raddyfile'
        cfg.write_text(f'{{\n http_port {port}\n https_port {tls}\n default_bind 127.0.0.1\n}}\n'
                       f'http://:{port} {{ reverse_proxy 127.0.0.1:{origin.server_port} }}\n')
        proxy = subprocess.Popen([binary, '--config', cfg, 'run'], cwd=root)
        stack.callback(stop, proxy)
        end = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(('127.0.0.1', port), .2):
                    break
            except ConnectionRefusedError:
                assert proxy.poll() is None and time.monotonic() < end
                time.sleep(.02)

        def get(path='/', payload=None):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                c.request('GET' if payload is None else 'POST', path, body=payload)
                r = c.getresponse()
                body = r.read()
                assert (r.status, body) == (200, payload if payload is not None else b'expected'), (path, r.status, body)
                return r.getheader('X-Origin')
            finally:
                c.close()

        first = get()
        assert [get() for _ in range(10)] == [first]*10
        get('/close')
        assert get() != first
        try:
            get('/cut')
        except http.client.IncompleteRead as error:
            assert error.partial == b'e'
        else:
            raise AssertionError('truncated body accepted')
        get()
        slow = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        slow.request('GET', '/hold')
        held = slow.getresponse()
        assert held.read(1) == b'e'
        busy_id = held.getheader('X-Origin')
        with concurrent.futures.ThreadPoolExecutor(8) as workers:
            ids = list(workers.map(lambda _: get(), range(40)))
        assert busy_id not in ids
        origin.release.set()
        assert held.read() == b'xpected'
        slow.close()
        origin.release.clear()
        aborted = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        aborted.request('GET', '/abort')
        response = aborted.getresponse()
        assert response.read(1) == b'e'
        response.close()
        aborted.close()
        get()
        origin.release.set()
        with concurrent.futures.ThreadPoolExecutor(8) as workers:
            payloads = [os.urandom(256) for _ in range(32)]
            list(workers.map(lambda data: get('/', data), payloads))
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        c.request('POST', '/post-drop', body=b'side-effect')
        assert c.getresponse().status == 502
        c.close()
        assert sorted(origin.posts) == sorted([*payloads, b'side-effect'])
        # Simulate a stale keep-alive socket closing mid-GET: pool must transparently retry on a fresh socket.
        get()
        with origin.lock:
            origin.drop_next_get = True
        assert get('/stale-retry') != first
        # High-concurrency GET burst with larger backlog must succeed cleanly.
        with concurrent.futures.ThreadPoolExecutor(16) as workers:
            burst = list(workers.map(lambda _: get(), range(80)))
        assert len(burst) == 80
        print('HTTP/1 pool reuse, stale connection, held/aborted/truncated responses and POST replay checks passed')


if __name__ == '__main__':
    main(str(Path(sys.argv[1]).resolve()))
