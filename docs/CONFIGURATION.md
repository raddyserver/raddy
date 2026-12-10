# Configuring Raddy

[Русский](CONFIGURATION.ru.md) · [Home](../README.md) · [Sample Raddyfile](../Raddyfile) · [Sample JSON](../raddy.example.json)

## Configuration file

Without `--config`, Raddy looks for `raddy.json`, `Raddyfile`, and `Caddyfile` in that order. A `.json` file uses JSON; other files use Caddyfile syntax. To run from source (Rust 1.94 or newer):

```sh
cargo build --locked --release
./target/release/raddy --config Raddyfile validate
./target/release/raddy --config Raddyfile run
```

### Multiple addresses in a site block (v0.5.1)

A trailing comma continues an HTTP(S) site address list on the next line. Comments and blank lines are allowed between addresses. Each address keeps its own port; the handlers and any `bind` apply to all of them.

```caddyfile
https://*.edge.example.com:9443,
https://one.example.com,
two.example.com {
    respond "OK"
}
```

If only `:9443` should bind to loopback, put it in a separate block. `tcp://` and `tls://` still take one address per block. On v0.5.0 keep the list on one line.

## Docker Compose (Linux host networking)

Save `compose.yaml` next to your `Raddyfile`:

```yaml
services:
  raddy:
    image: ghcr.io/rawtls/raddy:v0.5.1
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

The image is available for `linux/amd64` and `linux/arm64`. Images can also be loaded from the release archives with `docker load`. To build from a checkout instead, replace `image:` with `build: .` and run `docker compose build`.

With host networking, omit `ports:`. Raddy binds directly on the host: make sure the ports are free and restrict access to internal listeners with `bind` or a firewall. An upstream such as `127.0.0.1:10001` can reach Xray running on the same Linux host. The mounted configuration and any mounted certificates must be readable by UID `10001`.

### Automatic HTTPS without a Cloudflare token

In this checkout, a named HTTPS site without PEM files or a Cloudflare token uses ACME HTTP-01. Point its A/AAAA records at the server, make TCP port 80 reachable from the Internet, and persist `data_dir`. On first start, HTTPS for a new name becomes available after the CA validates the challenge. A restart loads valid cached certificates before serving HTTPS. Wildcard certificates require DNS-01 or existing PEM files. The published v0.5.2 image supports DNS-01 only for automatic issuance.

### Inbound HTTPS cipher preference

The global `tls_cipher_preference` setting defaults to `auto`. On x86-64, it prefers ChaCha20 when AES and PCLMULQDQ CPU features are not both available; otherwise it honors the client's cipher order. On other architectures it honors client order. Set `client`, `chacha20` or `aes128` to override the choice. An explicit server preference puts that TLS 1.3 suite first while retaining other supported suites as fallback. The setting applies to new HTTPS connections after reload.

### Cloudflare DNS-01

For automatic HTTPS, put `.env` next to `compose.yaml` and run Docker Compose from that directory:

```dotenv
CF_API_TOKEN=your_cloudflare_token
```

Use a token scoped to the relevant zones, with **Zone:Read** and **DNS:Edit**. To split permissions, set `zone_token` to a separate **Zone:Read** token and leave only **DNS:Edit** on `api_token`. Do not commit `.env`. A value exported in your shell overrides `.env`. If you do not use Cloudflare DNS-01, omit the token.

For example, use this `Raddyfile`, replacing `app.example.com` and the upstream with your own:

```caddyfile
{
    data_dir /data/raddy-data
    cloudflare {
        api_token {env.CF_API_TOKEN}
    }
}

app.example.com {
    reverse_proxy http://127.0.0.1:10001
}
```

```sh
docker compose run --rm raddy validate
docker compose up -d
```

Validation compiles the HTTP handlers, checks their filesystem roots and validates configured PEM files. It neither binds ports nor contacts the certificate authority. Before deploying, test issuance against ACME staging and keep a backup of `data_dir` outside the source tree. To use existing PEM files instead of ACME, set `tls /path/to/cert.pem /path/to/key.pem` in the site block.

Automatic certificate caches are isolated by ACME directory URL. Bundles from versions without that separation are not used automatically; the first start after upgrading can require fresh issuance. Raddy records pending DNS‑01 TXT cleanup in `data_dir` and retries it on start and during renewal when Cloudflare credentials are configured.

## Routing, TLS passthrough, and PROXY protocol

**WebSocket close handling (v0.5.1):** An upgraded connection has no idle timeout. Once Raddy reads EOF from either peer, the other direction has up to 10 seconds to finish before Raddy drops both sockets. This does not change TCP or TLS passthrough or the `stream_idle_timeout` setting.

Use `reverse_proxy http://…` for HTTP/1.1 upstreams, including WebSocket upgrades. Use `reverse_proxy h2c://…` for an unencrypted HTTP/2 upstream, such as a gRPC service behind Raddy TLS termination. `handle` keeps the path; `handle_path` strips the matched prefix.

```caddyfile
tls://pass.example.com:443 {
    proxy 127.0.0.1:10002
}

*.example.com {
    respond "HTTPS terminated by Raddy"
}

tcp://:443 {
    proxy 127.0.0.1:10003
}
```

Configure Cloudflare DNS-01 or existing PEM files for the HTTPS site. `tls://` inspects ClientHello for SNI and forwards the original TLS bytes to the upstream; it does not terminate TLS. Matching order on a shared port is exact SNI, single-label wildcard, `tls://*:port`, then the optional TCP fallback. HTTPS and passthrough cannot use the same SNI pattern, and listeners sharing a port must use the same bind address. SNI is routing information, not authentication.

Enable outgoing `proxy_protocol v1` or `proxy_protocol v2` inside `proxy` or `reverse_proxy` only if the upstream expects it. For HTTP reverse proxying, it prevents pooling upstream connections across requests. Incoming `proxy_protocol_accept` is a per-port setting: configure it only behind a trusted load balancer and list its IP addresses or CIDRs. In strict mode, clients without a PROXY header or from an untrusted address are rejected.

**Mixed TLS listener (v0.5.2-rc.2):** In the global options block, `proxy_protocol_accept 443 from_trusted 192.0.2.10` requires a PROXY v1/v2 header from the listed TCP peers and accepts plain TLS handshakes (no PROXY header) from everyone else on port 443. Trust is determined by the actual socket peer, never by a header or SNI. A direct client keeps its socket IP; it cannot use the raw TCP fallback, even when one is configured on the same port. Trusted peers retain existing routing after a valid header. This is a port policy, not a site access rule; direct clients may access any matching HTTPS/passthrough site unless separately restricted. Use a TLS-capable listener and do not combine strict and mixed declarations on the same port. The JSON equivalent is `"proxy_protocol_accept": {"443": {"from_trusted": ["192.0.2.10"]}}`; a plain list still selects strict mode.

### Per-route HTTP proxy timeouts

```caddyfile
reverse_proxy http://127.0.0.1:10001 {
    connect_timeout 10s
    response_header_timeout 30s
    stream_idle_timeout 5m
}
```

On the `dev` branch, `reverse_proxy` automatically reuses plain HTTP/1.1 backend connections through a dedicated pool for each configured upstream. The pool keeps up to 128 idle connections per upstream for 90 seconds. HTTPS and h2c upstreams, WebSocket upgrades, CONNECT, requests to `*`, and outgoing PROXY protocol use their respective transports. To select the Hyper client pool for this route, use `http1_pool off` inside `reverse_proxy` or `"http1_pool": false` in the JSON `proxy` object.

These Raddy-specific timeout options take positive whole-second durations. `connect_timeout` sets the TCP dial timeout (default 10s, not a TLS handshake timeout). `response_header_timeout` bounds the wait for upstream headers across attempts; upload progress extends it. `stream_idle_timeout` limits idle time waiting for response frames after the headers; request-body activity on **the same HTTP exchange** also extends it. It does not combine activity from separate XHTTP requests or change WebSocket tunnels after Upgrade. Without a route override the global `request_timeout` still applies as before. In JSON use `connect_timeout_secs`, `response_header_timeout_secs`, `stream_idle_timeout_secs` in `proxy`. Available since v0.4.1.

## Operating Raddy

On HTTPS termination listeners, connections closed before TLS completes, invalid TLS record types, and handshake timeouts are logged individually at debug level. At info level a nonempty `TLS handshake summary` reports counts per listener every minute (and on configuration drain). Other handshake failures and post-handshake decryption errors remain warnings. No client IP or SNI is included in the summary.

- Starting with v0.5.0: Raddy supports multiple HTTPS ports with independent bind addresses, SNI certificates and HTTP routes. For example, `*.example.com` and `https://*.example.com:9443` with `bind 127.0.0.1` in the latter block can use different handlers. An exact `tls://pass.example.com:443` passthrough route affects only port 443. JSON HTTPS sites can set `listen` to an `IP:port`, defaulting to `https_addr`. Duplicate host patterns are rejected on the same endpoint, not across ports. One bind address per HTTPS port and one plain HTTP listener are supported. With multiple HTTPS ports, automatic HTTP redirects only target sites on the configured default HTTPS endpoint; a secondary-only host is not redirected to a private port.
- In Caddyfile syntax, `root` sets a directory but does not serve it on its own: add `file_server`. In the legacy JSON site format, `root` still enables static serving.
- The proxy's `request_timeout` limits the wait for origin headers while upload progress is idle, then the pause between response frames. An active upload can take longer than this setting. Before origin headers, an idle timeout produces `504`; after headers it ends the response stream.
- On Unix, send `SIGUSR1` to reload configuration and imported files (`docker compose kill -s SIGUSR1 raddy`). If the reload fails, the old configuration remains active. Established TCP, TLS passthrough, and WebSocket tunnels are preserved during reload.
- On `SIGTERM` or `SIGINT`, Raddy stops accepting new connections and gives active traffic up to 30 seconds to finish by default. Use `run --grace-period-secs` to adjust this and give the container a longer `stop_grace_period`.
- The global `max_connections` option limits accepted client TCP connections across ports (`0` disables the limit). It does not limit HTTP/2 streams or account for upstream file descriptors. Set host file-descriptor limits and load-test with your expected workload.
- Static files support conditional requests and single byte ranges. On Unix, file cache entries can hold file bodies up to 16 KiB; the default cache stores up to 1,024 entries, with a 30-second TTL. Small files can stay cached after replacement or deletion until that TTL expires. Large files are streamed. To reopen paths for every request, set `static_cache_ttl 0s` in the global block.
- Keep production configuration, tokens, certificates, and ACME storage outside your static file root. Without a trusted PROXY protocol listener, Raddy uses the immediate peer address for `X-Forwarded-For`, not a chain supplied by the client.

Linux builds use jemalloc with `background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:0` to release unused pages after bursts of connections. Set `_RJEM_MALLOC_CONF` in the process or container environment to override these settings at startup. For example, `_RJEM_MALLOC_CONF=confirm_conf:true` logs the effective startup options.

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

Raddy supports common Caddyfile directives including `respond`, `reverse_proxy`, `root`, `file_server`, `handle`, `handle_path`, `route`, `rewrite`, `try_files`, `header`, and `import`, but their full Caddy semantics are not guaranteed. Unsupported directives are rejected at configuration time. There is no Caddy admin API, plugin loading, HTTP/3, UDP proxying, `file_server browse`, internal or on-demand TLS, or ACME TLS-ALPN-01. WebSocket upgrades use HTTP/1.1; extended CONNECT over HTTP/2 is not supported. See the [detailed compatibility notes](CONFIGURATION.ru.md#границы-совместимости).
