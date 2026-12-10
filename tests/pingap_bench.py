def command(binary, root, plain, secure, backend, origin=None, tls_origin=None, threads=1):
    cfg = root / 'pingap.toml'
    config = f'''[basic]
threads = {threads}
pid_file = "{root}/pingap.pid"
'''
    if tls_origin is not None:
        config += f'''[upstreams.plain]
addrs = ["127.0.0.1:{origin}"]
[upstreams.tls]
addrs = ["127.0.0.1:{tls_origin}"]
[streams.plain]
addr = "127.0.0.1:{plain}"
upstream = "plain"
[streams.tls]
addr = "127.0.0.1:{secure}"
sni_routes = {{ "localhost" = "tls" }}
'''
    else:
        files = 'upstream = "files"' if origin else 'plugins = ["files"]'
        config += f'''[locations.files]
path = "/"
{files}
[upstreams.echo]
addrs = ["127.0.0.1:{backend}"]
[locations.echo]
path = "= /proxy"
upstream = "echo"
[certificates.local]
tls_cert = "{root}/cert.pem"
tls_key = "{root}/key.pem"
is_default = true
[servers.http]
addr = "127.0.0.1:{plain}"
locations = ["files", "echo"]
[servers.https]
addr = "127.0.0.1:{secure}"
locations = ["files", "echo"]
global_certificates = true
tls_min_version = "tlsv1.3"
'''
        if origin:
            config += f'[upstreams.files]\naddrs = ["127.0.0.1:{origin}"]\n'
        else:
            config += f'[plugins.files]\ncategory = "directory"\npath = "{root}/public"\n'
    cfg.write_text(config)
    return [str(binary), '--strict', '-c', str(cfg)]
