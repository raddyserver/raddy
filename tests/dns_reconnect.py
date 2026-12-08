"""Run inside a private Debian network and mount namespace (see --help)."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import socketserver
import struct
import tempfile
import threading
import time

from tunnel_churn import fixture


def main():
    parser = argparse.ArgumentParser(description='Reconnect benchmark with a counting loopback DNS responder. Bind private resolv.conf (nameserver 127.0.0.1) and nsswitch.conf (hosts: files dns) before running.')
    parser.add_argument('binary', type=Path)
    parser.add_argument('--implementation', choices=('raddy', 'pingap'), default='raddy')
    parser.add_argument('--rate', type=int, default=100)
    parser.add_argument('--samples', type=int, default=1000)
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    assert Path('/etc/resolv.conf').read_text().strip() == 'nameserver 127.0.0.1'
    counts = Counter()

    class Dns(socketserver.BaseRequestHandler):
        def handle(self):
            packet, sock = self.request
            offset = 12
            labels = []
            while packet[offset]:
                length = packet[offset]
                labels.append(packet[offset+1:offset+1+length])
                offset += 1 + length
            assert b'.'.join(labels).lower() == b'origin.raddy.test'
            end = offset + 5
            kind, cls = struct.unpack('!HH', packet[offset+1:end])
            counts[kind] += 1
            answer = b''
            if kind == 1 and cls == 1:
                answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes((127, 0, 0, 1))
            sock.sendto(packet[:2] + struct.pack('!HHHHH', 0x8180, 1, bool(answer), 0, 0) + packet[12:end] + answer, self.client_address)

    with socketserver.UDPServer(('127.0.0.1', 53), Dns) as dns:
        threading.Thread(target=dns.serve_forever, daemon=True).start()
        for backend in ['127.0.0.1', 'origin.raddy.test.', 'origin.raddy.test.', '127.0.0.1', '127.0.0.1', 'origin.raddy.test.']:
            counts.clear()
            with tempfile.TemporaryDirectory() as temp, fixture(binary, 'tls', Path(temp), backend, implementation=args.implementation) as (_, _, connect, echo, _):
                def one():
                    payload = os.urandom(64)
                    start = time.perf_counter()
                    with connect() as sock:
                        echo(sock, payload)
                        return 1000 * (time.perf_counter() - start)
                for _ in range(30):
                    one()
                warmup_queries = dict(counts)
                counts.clear()
                with ThreadPoolExecutor(32) as workers:
                    start = time.perf_counter()
                    futures = []
                    for i in range(args.samples):
                        time.sleep(max(0, start + i / args.rate - time.perf_counter()))
                        futures.append(workers.submit(one))
                    elapsed = time.perf_counter() - start
                    latencies = sorted(f.result() for f in futures)
                if backend.endswith('.'):
                    assert warmup_queries.get(1, 0), warmup_queries
                else:
                    assert not warmup_queries and not counts, counts
                print(json.dumps(dict(implementation=args.implementation, backend=backend, warmup_queries=warmup_queries, samples=len(latencies), rate=round((args.samples-1)/elapsed, 1), p50_ms=round(latencies[math.ceil(.5*len(latencies))-1],3), p99_ms=round(latencies[math.ceil(.99*len(latencies))-1],3), A=counts[1], AAAA=counts[28])), flush=True)
        dns.shutdown()


if __name__ == '__main__':
    main()
