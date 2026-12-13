# Configuring Raddy

[Русский](CONFIGURATION.ru.md) · [Home](../README.md) · [Changelog](../CHANGELOG.md) · [Sample Raddyfile](../Raddyfile) · [Sample JSON](../raddy.example.json)

## Configuration file

Without `--config`, Raddy looks for `raddy.json`, `Raddyfile`, and `Caddyfile` in that order. A `.json` file uses JSON; other files use Caddyfile syntax. To run from source (Rust 1.94 or newer):

```sh
cargo build --locked --release
./target/release/raddy --config Raddyfile validate
./target/release/raddy --config Raddyfile run
```

### Multiple addresses in a site block

A trailing comma continues an HTTP(S) site address list on the next line. Comments and blank lines are allowed between addresses. Each address keeps its own port; the handlers and any `bind` apply to all of them.

```caddyfile
https://*.edge.example.com:9443,
https://one.example.com,
two.example.com {
    respond "OK"
}
```

If only `:9443` should bind to loopback, put it in a separate block. `tcp://` and `tls://` take one address per block.

## Docker Compose (Linux host networking)

Save `compose.yaml` next to your `Raddyfile`:

```yaml
services:
  raddy:
    image: ghcr.io/rawtls/raddy:v0.5.3
    container_name: raddy
    restart: unless-stopped
    stop_grace_period: 35s
    network_mode: host
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      - CF_API_TOKEN
    volumes:
      - ./Raddyfile:/etc/raddy/Raddyfile:ro
      - raddy-data:/data

volumes:
  raddy-data:
```

Prebuilt images are published for `linux/amd64` and `linux/arm64` under `ghcr.io/rawtls/raddy:v0.5.3` (and `:latest` tracks the newest stable release). Images can also be loaded from the release archives with `docker load`. To build from a checkout instead, replace `image:` with `build: .` and run `docker compose build`.

With host networking, omit `ports:`. Raddy binds directly on the host: make sure the ports are free and restrict access to internal listeners with `bind` or a firewall. An upstream such as `127.0.0.1:10001` reaches a service (such as Xray) running on the same Linux host. The mounted configuration and any mounted certificates must be readable by UID `10001`.

### Automatic HTTPS (HTTP-01)

A named HTTPS site without PEM files or a Cloudflare token uses **ACME HTTP-01** automatically—no Cloudflare token or extra directives are required. Point its `A`/`AAAA` records at the server, make TCP port `80` reachable from the Internet, and persist `data_dir`. On first start, HTTPS for a new name becomes available after the CA validates the challenge. Subsequent restarts load valid cached certificates immediately before serving HTTPS. Wildcard certificates require DNS-01 or existing PEM files.

### Inbound HTTPS cipher preference

The global `tls_cipher_preference` setting defaults to `auto`:

- On **x86-64**, `auto` prefers ChaCha20-Poly1305 when AES-NI and PCLMULQDQ are not both available; otherwise it honors the client's cipher order.
- On **aarch64**, `auto` prefers ChaCha20-Poly1305 when AES and PMULL are not both available; otherwise it honors the client's cipher order.
- On other architectures, `auto` honors the client's cipher order.

Set `client`, `chacha20`, or `aes128` to override the automatic selection. An explicit server preference puts that TLS 1.3 suite first while retaining other supported suites as fallback. The setting applies to new HTTPS connections after reload.

### Cloudflare DNS-01

For automatic HTTPS via Cloudflare DNS-01 (including wildcard certificates such as `*.example.com`), put `.env` next to `compose.yaml` and run Docker Compose from that directory:

```dotenv
CF_API_TOKEN=your_cloudflare_token
```

Use a scoped API token with **Zone:Read** and **DNS:Edit** for the relevant zones. To split permissions, set `zone_token` to a separate **Zone:Read** token and leave only **DNS:Edit** on `api_token`. Do not commit `.env`. A value exported in your shell overrides `.env`. If you only need HTTP-01 or custom PEM certificates, omit the token.

Example `Raddyfile`:

```caddyfile
{
    data_dir /data/raddy-data
    cloudflare {
        api_token {env.CF_API_TOKEN}
    }
}

app.example.com, *.app.example.com {
    reverse_proxy http://127.0.0.1:10001
}
```

```sh
docker compose run --rm raddy validate
docker compose up -d
```

Validation compiles the HTTP handlers, checks their filesystem roots, and validates configured PEM files. It neither binds ports nor contacts the certificate authority. Before deploying, test issuance against ACME staging (`acme_ca https://acme-staging-v02.api.letsencrypt.org/directory`) and keep a backup of `data_dir` outside the source tree. To use existing PEM files instead of ACME, set `tls /path/to/cert.pem /path/to/key.pem` in the site block.

Automatic DNS-01 issuance creates all required TXT records in two phases before waiting for propagation—avoiding recursive-cache collisions on combined apex + wildcard orders—and verifies visibility directly against authoritative nameservers before notifying the CA. Certificates renew automatically when remaining lifetime drops below `min(30 days, validity / 3)` (supporting both 90-day and short-lived ACME profiles). Pending DNS-01 TXT cleanup is journaled to `data_dir` (stored with `0700` directories and `0600` secret bundles) and retried on start and renewal when Cloudflare credentials are configured. Certificate caches are isolated by ACME directory URL.

## Routing, TLS passthrough, and PROXY protocol

**WebSocket handling:** `reverse_proxy http://...` supports HTTP/1.1 WebSocket upgrades (`wss://` behind Raddy TLS termination) with no extra directives. After `101 Switching Protocols`, an upgraded connection has **no idle timeout** and uses a zero-heap-when-idle relay (`WsRelay`). Once Raddy reads EOF from either peer, the other direction has up to **10 seconds** of half-close grace to finish draining before both sockets close. This does not change TCP or TLS passthrough or the `stream_idle_timeout` setting.

**gRPC and XHTTP over `h2c://`:** Use `reverse_proxy h2c://...` for cleartext HTTP/2 (prior knowledge) upstreams such as gRPC or XHTTP behind Raddy TLS termination. Raddy pools multiple HTTP/2 connections per upstream and scales automatically under high concurrent stream loads while preserving `:authority`, paths, and response trailers.

`handle` keeps the matched path; `handle_path` strips the matched prefix.

```caddyfile
tls://pass.example.com:443 {
    proxy {
        to 127.0.0.1:10002 127.0.0.1:10003
    }
}

*.example.com {
    respond "HTTPS terminated by Raddy"
}

tcp://:443 {
    proxy 127.0.0.1:10004
}
```

Configure Cloudflare DNS-01 or existing PEM files for the wildcard HTTPS site. `tls://` inspects ClientHello for SNI and forwards the original TLS bytes end-to-end without terminating TLS (suitable for Xray REALITY and other mTLS/passthrough backends).

Inside `proxy` (in `tls://`, `tcp://`, and `layer4`), multiple upstreams can be listed inline (`proxy addr1 addr2`) or inside a block with `to` / `upstream` directives (`proxy { to addr1 addr2 }` or repeated `to` lines). L4 upstreams use round-robin balancing with automatic failover to the next backend on connect error, a TTL-respecting DNS cache for hostname upstreams, and `SO_KEEPALIVE` (`60s` idle / `15s` interval) on client and upstream sockets. `max_handshake_bytes` defaults to `16384` and can be raised up to `65536` for large post-quantum ClientHello handshakes.

Matching order on a shared port is exact SNI, single-label wildcard, `tls://*:port`, then the optional `tcp://` fallback. HTTPS and passthrough cannot use the same SNI pattern, and listeners sharing a port must use the same bind address. SNI is routing information, not authentication.

Enable outgoing `proxy_protocol v1` or `proxy_protocol v2` inside `proxy` or `reverse_proxy` only if the upstream expects it. For HTTP reverse proxying, outgoing PROXY protocol disables upstream connection pooling across requests. Incoming `proxy_protocol_accept` is a per-port setting: configure it only behind a trusted load balancer and list its IP addresses or CIDRs (IPv4-mapped IPv6 entries are canonicalized automatically). In strict mode, clients without a PROXY header or from an untrusted address are rejected.

**Mixed TLS listener (`from_trusted`):** In the global options block, `proxy_protocol_accept 443 from_trusted 192.0.2.10` requires a PROXY v1/v2 header from the listed TCP peers and accepts plain TLS handshakes (no PROXY header) from everyone else on port 443. Trust is determined by the actual socket peer, never by a header or SNI. A direct client keeps its socket IP and cannot use the raw TCP fallback, even when one is configured on the same port. Trusted peers retain full routing after a valid header. This is a port policy, not a site access rule; direct clients may access any matching HTTPS/passthrough site unless separately restricted. Use a TLS-capable listener and do not combine strict and mixed declarations on the same port. The JSON equivalent is `"proxy_protocol_accept": {"443": {"from_trusted": ["192.0.2.10"]}}`; a plain list selects strict mode.

### HTTP/1.1 connection pooling, fast path, and per-route timeouts

```caddyfile
reverse_proxy http://127.0.0.1:10001 {
    http1_pool on
    connect_timeout 10s
    response_header_timeout 30s
    stream_idle_timeout 5m
}
```

By default (`http1_pool on`), `reverse_proxy` reuses plain HTTP/1.1 backend connections through a dedicated per-upstream pool (up to 128 idle connections per upstream for 90 seconds) and serves eligible HTTP/1.1 keep-alive routes over a direct single-task reverse proxy fast path. HTTPS and `h2c` upstreams, WebSocket upgrades, `CONNECT`, requests to `*`, and outgoing PROXY protocol automatically use their respective transports. To fall back to Hyper's standard client pool for a route, set `http1_pool off` inside `reverse_proxy` or `"http1_pool": false` in the JSON `proxy` object.

Per-route timeout options take positive whole-second durations:

- `connect_timeout`: TCP dial timeout (default `10s`, not a TLS handshake timeout).
- `response_header_timeout`: Wait limit for upstream response headers across attempts; upload progress extends it.
- `stream_idle_timeout`: Idle limit between response frames after headers; request-body activity on **the same HTTP exchange** also extends it. It does not combine activity from separate XHTTP requests or apply to WebSocket tunnels after Upgrade.

Without a route override, the global `request_timeout` applies. In JSON, use `connect_timeout_secs`, `response_header_timeout_secs`, and `stream_idle_timeout_secs` in `proxy`.

## Operating Raddy

On HTTPS termination listeners, connections closed before TLS completes, invalid TLS record types, and handshake timeouts are logged individually at `debug` level. At `info` level, a nonempty `TLS handshake summary` reports counts per listener every minute (and on configuration drain). Other handshake failures and post-handshake decryption errors are logged as rate-limited warnings. No client IP or SNI is included in the summary.

- **Multiple HTTPS ports:** Raddy supports multiple HTTPS ports with independent bind addresses, SNI certificates, and HTTP routes. For example, `*.example.com` and `https://*.example.com:9443` with `bind 127.0.0.1` in the latter block use independent handlers. An exact `tls://pass.example.com:443` passthrough route affects only port 443. JSON HTTPS sites can set `listen` to an `IP:port`, defaulting to `https_addr`. Duplicate host patterns are rejected on the same endpoint, not across ports. One bind address per HTTPS port and one plain HTTP listener are supported. Automatic HTTP redirects only target sites on the configured default HTTPS endpoint; a secondary-only host is not redirected to a private port.
- **Static serving:** In Caddyfile syntax, `root` sets a directory but does not serve it on its own—add `file_server`. In the JSON site format, `root` enables static serving directly.
- **Global `request_timeout`:** Limits the wait for origin headers while upload progress is idle, then the pause between response frames. An active upload can take longer than this setting. Before origin headers, an idle timeout produces `504`; after headers it ends the response stream.
- **Zero-downtime `SIGUSR1` reload:** On Unix, send `SIGUSR1` to reload configuration and imported files (`docker compose kill -s SIGUSR1 raddy`). If validation, certificate provisioning, or port binding fails, the old configuration stays active. In-flight TLS handshakes, active HTTP requests, and established TCP, TLS passthrough, and WebSocket tunnels are preserved across reload.
- **Graceful shutdown:** On `SIGTERM` or `SIGINT`, Raddy stops accepting new connections and gives active traffic up to 30 seconds to finish by default. Use `run --grace-period-secs` to adjust this and give the container a longer `stop_grace_period`. A second `SIGINT`/`SIGTERM` exits immediately.
- **Connection limits:** The global `max_connections` option limits accepted client TCP connections across ports (`0` disables the limit). It does not limit HTTP/2 streams or account for upstream file descriptors. Set host file-descriptor limits and load-test with your expected workload.
- **Static file cache:** Static files support conditional requests (`ETag`, `Last-Modified`) and single byte ranges (`206`, `416`, `If-Range`). On Unix, cached entries can hold small file bodies up to 16 KiB (default 1,024 entries, 30-second TTL) with a process-wide file-descriptor budget; large files stream via zero-copy `sendfile` on Linux/macOS. Set `static_cache_ttl 0s` in the global block to reopen paths on every request.
- **Security:** Keep production configuration, tokens, certificates, and ACME storage outside your static file root. Without a trusted `proxy_protocol_accept` listener, Raddy sets `X-Forwarded-For` from the immediate socket peer rather than trusting client-supplied chains.

Linux builds use jemalloc with `background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:0` to release unused pages after bursts of connections. Set `_RJEM_MALLOC_CONF` in the process or container environment to override these settings at startup (for example, `_RJEM_MALLOC_CONF=confirm_conf:true` logs the effective startup options).

## Validation and tests

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
python3 tests/network.py target/release/raddy
python3 -B tests/http_proxy.py target/release/raddy
# With Caddy 2.10.2 on PATH:
python3 tests/caddy_parity.py target/release/raddy
```

## Compatibility

Raddy supports common Caddyfile directives including `respond`, `reverse_proxy`, `root`, `file_server`, `handle`, `handle_path`, `route`, `rewrite`, `try_files`, `header`, `handle_errors`, and `import`, as well as `tls://`, `tcp://`, and `layer4` blocks, but full Caddy parity is not guaranteed. Unsupported directives are rejected at configuration time. There is no Caddy admin API, plugin loading, HTTP/3, UDP proxying, `file_server browse`, internal or on-demand TLS, or ACME TLS-ALPN-01. WebSocket upgrades use HTTP/1.1; extended `CONNECT` over HTTP/2 (RFC 8441) is not supported. See the [detailed compatibility notes (Russian)](CONFIGURATION.ru.md#границы-совместимости).
