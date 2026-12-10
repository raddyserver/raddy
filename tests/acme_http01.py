"""Offline ACME integration with Pebble and its DNS-only test resolver."""

import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from contextlib import ExitStack

from benchmark import stop


def main(binary, pebble, resolver):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        with ExitStack() as reserved:
            ports = []
            for _ in range(6):
                sock = reserved.enter_context(socket.socket())
                sock.bind(('127.0.0.1', 0))
                ports.append(sock.getsockname()[1])
        http_port, https, directory, management, dns, dns_admin = ports
        http_port = int(os.environ.get('HTTP01_TEST_PORT', http_port))
        address = lambda port: f'127.0.0.1:{port}'
        def openssl(*args):
            subprocess.run(['openssl', *args], cwd=root, capture_output=True, check=True)
        key_opts = ['-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256']
        openssl('req', '-x509', *key_opts, '-days', '1', '-subj', '/CN=Test Root',
                '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
                '-keyout', 'root.key', '-out', 'root.pem')
        openssl('req', '-new', *key_opts, '-subj', '/CN=localhost', '-keyout', 'key', '-out', 'csr')
        (root / 'extensions').write_text('basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
        openssl('x509', '-req', '-in', 'csr', '-CA', 'root.pem', '-CAkey', 'root.key',
                '-days', '1', '-set_serial', '1', '-extfile', 'extensions', '-out', 'cert')
        env = {**os.environ, 'SSL_CERT_FILE': str(root / 'root.pem'), 'PEBBLE_VA_NOSLEEP': '1',
               'PEBBLE_VA_ALWAYS_VALID': '0', 'PEBBLE_WFE_NONCEREJECT': '0'}
        ctx = ssl.create_default_context(cafile=str(root / 'root.pem'))

        def launch(name, *command):
            log = stack.enter_context((root / (name + '.log')).open('w+'))
            p = subprocess.Popen(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
            stack.callback(stop, p)
            return p

        def wait(probe, process, name):
            end = time.monotonic() + 45
            while True:
                try:
                    return probe()
                except (OSError, AssertionError, http.client.HTTPException):
                    if time.monotonic() >= end or process.poll() is not None:
                        print((root / (name + '.log')).read_text(), file=sys.stderr)
                        raise
                    time.sleep(0.1)

        launch('dns', resolver, '-dnsserver', address(dns), '-management', address(dns_admin),
               '-http01=', '-https01=', '-tlsalpn01=', '-doh=', '-defaultIPv6=')
        (root / 'ca.json').write_text(json.dumps({'pebble': {
            'listenAddress': address(directory), 'managementListenAddress': address(management),
            'certificate': 'cert', 'privateKey': 'key', 'httpPort': http_port, 'tlsPort': https,
            'profiles': {'default': {'description': 'test', 'validityPeriod': 7776000}}}}))
        ca = launch('ca', pebble, '-config', 'ca.json', '-dnsserver', address(dns))
        ca_root_url = f'https://127.0.0.1:{management}/roots/0'
        def get_root():
            with urllib.request.urlopen(ca_root_url, context=ctx, timeout=2) as response:
                return response.read().decode()
        trust = ssl.create_default_context(cadata=wait(get_root, ca, 'ca'))
        cfg = root / 'Raddyfile'
        first, second = 'first.acme.test', 'second.acme.test'
        def configure(hosts):
            cfg.write_text(f'{{\n default_bind 127.0.0.1\n http_port {http_port}\n https_port {https}\n'
                           f' acme_ca https://127.0.0.1:{directory}/dir\n data_dir {root}/store\n}}\n' +
                           ''.join(f'{n} {{ respond ok }}\n' for n in hosts))
        def https_check(host):
            with socket.create_connection(('127.0.0.1', https), 2) as raw, trust.wrap_socket(raw, server_hostname=host) as tls:
                tls.sendall(f'GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    assert (response.status, response.read()) == (200, b'ok')
                return tls.getpeercert(binary_form=True)
        configure([first])
        subprocess.run([binary, '--config', cfg, 'validate'], env=env, cwd=root, check=True)
        command = [binary, '--config', cfg, 'run', '--grace-period-secs', '0']
        p = launch('first', *command)
        original = wait(lambda: https_check(first), p, 'first')
        conn = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
        try:
            conn.request('GET', '/normal?q=1', headers={'Host': first})
            response = conn.getresponse()
            assert (response.status, response.getheader('Location')) == (308, f'https://{first}:{https}/normal?q=1')
        finally:
            conn.close()
        configure([first, second]); p.send_signal(signal.SIGUSR1)
        wait(lambda: https_check(second), p, 'first')
        assert https_check(first) == original
        stop(p); stop(ca)
        p = launch('restart', *command)
        assert wait(lambda: https_check(first), p, 'restart') == original
        https_check(second)
        print('Pebble HTTP-01 issuance, trusted HTTPS, normal redirect, reload issuance and offline cache restart passed')


if __name__ == '__main__':
    main(*(str(Path(s).resolve()) for s in sys.argv[1:]))
