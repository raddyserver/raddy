import argparse
import json
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent

sys.path.insert(0, str(ROOT.parent))
from pingap_bench import command as pingap_command

VERSIONS = ('v0.5.1', 'v0.5.2')
SIZES = (1000, 5000, 10000, 20000)
LUA = '''
request = function() return wrk.format() end
done = function(summary, latency, requests)
  local e = summary.errors
  print(string.format("DATA %d %d %.0f %.0f %.0f %d %d %d %d %d", summary.requests,
    summary.duration, latency:percentile(50), latency:percentile(95), latency:percentile(99),
    e.connect, e.read, e.write, e.status, e.timeout))
end
'''


@contextmanager
def process(*args, **kwargs):
    proc = subprocess.Popen(args, **kwargs)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def await_listener(port, proc):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and proc.poll() is None:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f'Listener failed on port {port}, status: {proc.poll()}')


def sample(pid):
    root = Path('/proc') / str(pid)
    status = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines())
    stat = (root / 'stat').read_text().rsplit(')', 1)[1].split()
    return {'rss_mib': int(status['VmRSS'].split()[0]) / 1024,
            'fds': len(list((root / 'fd').iterdir())),
            'cpu': (int(stat[11]) + int(stat[12])) / os.sysconf('SC_CLK_TCK')}


def emit(**values):
    print(json.dumps(values), flush=True)


def command(cores, *args):
    return ['taskset', '-c', cores, *map(str, args)]


def allocate_ports():
    sockets = [socket.socket() for _ in range(3)]
    try:
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def run_http(proxy, root, cores, http, https, version, round_no):
    cases = (
        ('http-keepalive', 'http', http, ''),
        ('https-keepalive', 'https', https, ''),
        ('https-reconnect', 'https', https, 'wrk.headers["Connection"] = "close"\n'),
        ('https-post', 'https', https, 'wrk.method = "POST"\nwrk.body = string.rep("a", 1024)\n'),
    )
    for name, scheme, port, options in cases:
        script = root / f'{name}.lua'
        script.write_text(options + LUA)
        base = command(cores, 'wrk', '-t1', '-c32', '--timeout', '3s', '-s', script)
        url = f'{scheme}://localhost:{port}/sample'
        subprocess.run([*base, '-d2s', url], check=True, capture_output=True, timeout=12)
        before = sample(proxy.pid)
        result = subprocess.check_output([*base, '-d6s', url], text=True, timeout=16)
        after = sample(proxy.pid)
        requests, us, p50, p95, p99, *errors = map(int, re.search(r'^DATA (.+)$', result, re.M)[1].split())
        assert requests and not any(errors), result
        emit(suite='http', version=version, round=round_no, case=name, requests=requests,
             rps=requests * 1e6 / us, p50_us=p50, p95_us=p95, p99_us=p99, errors=errors,
             cpu_us_per_request=(after['cpu'] - before['cpu']) * 1e6 / requests)


def run_wss(proxy, root, cores, https, version):
    for target in SIZES:
        before = sample(proxy.pid)
        start = time.monotonic()
        with process(*command(cores, ROOT / 'bin/stable_load', 'client', https, target, root / 'cert.pem'),
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as client:
            if not select.select([client.stdout], [], [], 120)[0]:
                raise TimeoutError(f'{version}: timeout opening {target} tunnels')
            raw = client.stdout.readline().strip()
            if not raw:
                if version.startswith('pingap '):
                    emit(suite='wss', version=version, target=target, status='failed_during_setup',
                         error='load generator exited before reaching target; see stderr')
                    break
                raise RuntimeError(f'{version}: load generator exited without connection count')
            opened_count = int(raw)
            elapsed = time.monotonic() - start
            time.sleep(2)
            opened = sample(proxy.pid)
            assert opened['fds'] - before['fds'] == 2 * opened_count, (before, opened, opened_count)
            client.stdin.write('\n')
            client.stdin.flush()
            assert client.wait(timeout=10) == 0
        time.sleep(20)
        after = sample(proxy.pid)
        assert after['fds'] == before['fds'], (before, after)
        emit(suite='wss', version=version, target=target, connections=opened_count, open_seconds=elapsed,
             before=before, opened=opened, closed_20s=after)
        if opened_count < target:
            break


def order_physical_cpus(cpus):
    primary, siblings, seen = [], [], set()
    for cpu in sorted(cpus):
        topo = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology')
        try:
            key = (
                int((topo / 'physical_package_id').read_text().strip()),
                int((topo / 'core_id').read_text().strip()),
            )
        except OSError:
            key = (0, cpu)
        (siblings if key in seen else primary).append(cpu)
        seen.add(key)
    return primary + siblings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pingap', type=Path, help='Include a Pingap binary')
    parser.add_argument('--only-pingap', action='store_true', help='Collect supplemental results')
    parser.add_argument('--binary', action='append', default=[], metavar='LABEL=PATH',
                        help='Include an explicit raddy binary (repeatable; overrides default VERSIONS when --only-binaries is set)')
    parser.add_argument('--only-binaries', action='store_true', help='Run only --binary entries (and --pingap if passed)')
    parser.add_argument('--suite', choices=('http', 'wss'), help='Run a single suite')
    args = parser.parse_args()
    if args.only_pingap and not args.pingap:
        parser.error('--only-pingap requires --pingap')
    if args.only_binaries and not args.binary and not args.pingap:
        parser.error('--only-binaries requires at least one --binary or --pingap')
    custom_binaries = {}
    for spec in args.binary:
        if '=' not in spec:
            parser.error(f'invalid --binary {spec!r}: expected LABEL=PATH')
        label, raw_path = spec.split('=', 1)
        custom_binaries[label] = Path(raw_path).resolve()
    versions = [] if (args.only_pingap or args.only_binaries) else list(VERSIONS)
    for label in custom_binaries:
        if label not in versions:
            versions.append(label)
    if args.pingap:
        args.pingap = args.pingap.resolve()
        pingap_version = subprocess.check_output([args.pingap, '--version'], text=True).strip()
        versions.append(pingap_version)
    cpu0, cpu1, cpu2, cpu3, *_ = order_physical_cpus(os.sched_getaffinity(0))
    proxy_cores = f'{cpu0},{cpu1}'
    load_cores = f'{cpu2},{cpu3}'
    emit(suite='environment', machine=os.uname().machine, kernel=os.uname().release,
         libc=os.confstr('CS_GNU_LIBC_VERSION'), proxy_cores=proxy_cores, load_cores=load_cores)
    origin, http, https = allocate_ports()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-noenc', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', root / 'key.pem', '-out',
                        root / 'cert.pem'], check=True, capture_output=True)
        config = root / 'Raddyfile'
        config.write_text(f'''{{
    default_bind 127.0.0.1
    http_port {http}
    https_port {https}
    auto_https disable_redirects
}}
http://localhost, https://localhost {{
    tls {root}/cert.pem {root}/key.pem
    reverse_proxy http://127.0.0.1:{origin}
}}
''')
        proxy_env = dict(os.environ, RUST_LOG='error', TOKIO_WORKER_THREADS='2')
        for key in ('_RJEM_MALLOC_CONF', 'MALLOC_CONF', 'MALLOC_ARENA_MAX', 'GLIBC_TUNABLES', 'LD_PRELOAD'):
            proxy_env.pop(key, None)
        for suite in ((args.suite,) if args.suite else ('http', 'wss')):
            backend_cores = str(cpu3) if suite == 'http' else load_cores
            with process(*command(backend_cores, ROOT / 'bin/stable_load', 'origin', origin),
                         env=dict(os.environ, GOMAXPROCS='2')) as backend:
                await_listener(origin, backend)
                for round_no in range(1, 4 if suite == 'http' else 2):
                    for version in (versions if round_no % 2 else reversed(versions)):
                        if args.pingap and version == pingap_version:
                            cmd = pingap_command(args.pingap, root, http, https, origin, origin, threads=2)
                        else:
                            bin_path = custom_binaries.get(version, ROOT / 'bin' / version)
                            cmd = [bin_path, '--config', config, 'run', '--grace-period-secs', 0]
                        with process(*command(proxy_cores, *cmd), cwd=root, env=proxy_env) as proxy:
                            await_listener(http, proxy)
                            await_listener(https, proxy)
                            if suite == 'http':
                                run_http(proxy, root, str(cpu2), http, https, version, round_no)
                            else:
                                time.sleep(0.5)
                                run_wss(proxy, root, load_cores, https, version)


if __name__ == '__main__':
    main()
