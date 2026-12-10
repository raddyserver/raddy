"""Exercise inbound TLS preference negotiation and reload with a real client."""
import platform
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from benchmark import distinct_ports, stop


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        http, port = distinct_ports()
        subprocess.run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt',
                        'ec_paramgen_curve:P-256', '-days', '1', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost', '-keyout', 'key.pem',
                        '-out', 'cert.pem'], cwd=root, check=True, capture_output=True)
        context = ssl.create_default_context(cafile=str(root / 'cert.pem'))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        config = root / 'Raddyfile'

        def configure(policy):
            config.write_text(f'{{\n default_bind 127.0.0.1\n http_port {http}\n https_port {port}\n'
                              + (f' tls_cipher_preference {policy}\n' if policy else '')
                              + '}\nhttps://localhost {\n tls cert.pem key.pem\n respond ok\n}\n')

        configure(None)
        log_path = root / 'proxy.log'
        with log_path.open('w') as log:
            proc = subprocess.Popen([binary, '--config', config, 'run'], cwd=root, stdout=log, stderr=log)
        reloads = 0
        try:
            client_default = context.get_ciphers()[0]['name']
            default = client_default
            if sys.platform == 'linux' and platform.machine() == 'x86_64':
                flags = next(line for line in Path('/proc/cpuinfo').read_text().splitlines()
                             if line.startswith('flags')).split(':', 1)[1].split()
                if not {'aes', 'pclmulqdq'}.issubset(flags):
                    default = 'TLS_CHACHA20_POLY1305_SHA256'
            for policy, expected in [(None, default), ('chacha20', 'TLS_CHACHA20_POLY1305_SHA256'),
                                     ('aes128', 'TLS_AES_128_GCM_SHA256'), ('client', client_default), ('auto', default)]:
                if policy:
                    configure(policy)
                    proc.send_signal(signal.SIGUSR1)
                    reloads += 1
                    end = time.monotonic() + 5
                    while log_path.read_text().count('configuration reloaded') < reloads:
                        assert proc.poll() is None and time.monotonic() < end, log_path.read_text()
                        time.sleep(.02)
                end = time.monotonic() + 5
                while True:
                    try:
                        with socket.create_connection(('127.0.0.1', port), 2) as raw:
                            with context.wrap_socket(raw, server_hostname='localhost') as client:
                                actual = client.cipher()[0]
                                if actual == expected:
                                    break
                    except ConnectionRefusedError:
                        actual = None
                    assert proc.poll() is None and time.monotonic() < end, (policy, actual, expected)
                    time.sleep(.03)
                if policy == 'chacha20':
                    fallback = subprocess.run(['openssl', 's_client', '-connect', f'127.0.0.1:{port}',
                                               '-servername', 'localhost', '-tls1_3', '-ciphersuites',
                                               'TLS_AES_256_GCM_SHA384', '-brief', '-CAfile', 'cert.pem',
                                               '-verify_return_error'], cwd=root, input=b'', capture_output=True,
                                              timeout=5, check=True)
                    assert b'Ciphersuite: TLS_AES_256_GCM_SHA384' in fallback.stderr, fallback.stderr
        finally:
            stop(proc)


if __name__ == '__main__':
    main(str(Path(sys.argv[1]).resolve()))
