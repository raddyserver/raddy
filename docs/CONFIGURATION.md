# Configuring Raddy

[Русский](CONFIGURATION.ru.md) · [Home](../README.md) · [Changelog](../CHANGELOG.md) · [Sample Raddyfile](../Raddyfile) · [Sample JSON](../raddy.example.json)

## Configuration file

Without `--config`, Raddy looks for `raddy.json`, `Raddyfile`, and `Caddyfile` in that order. A `.json` file uses JSON; other files use Caddyfile syntax. To run from source (Rust 1.94 or newer):

```sh
cargo build --locked --release
# Optional for the sample Cloudflare DNS-01 block in Raddyfile:
# export CF_API_TOKEN='your-scoped-api-token'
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

### Unix domain socket site listeners (`bind unix//...`)

HTTP and HTTPS sites can listen on Unix domain sockets instead of TCP ports—useful for zero-port local handoff behind Xray `fallbacks` (`"dest": "/dev/shm/raddy-fallback.sock", "xver": 2`), Layer 4 SNI routers (`proxy unix//...`), HAProxy, or shared container volumes:

```caddyfile
# Shorthand catchall HTTP site on a Unix socket with custom octal permissions (default 0660)
# and inbound PROXY protocol v1/v2 parsing (e.g. Xray fallback with "xver": 2):
unix//run/raddy/fallback.sock|0666 {
    proxy_protocol v2
    root * /srv/decoy
    file_server
}

# Virtual-hosted HTTP site on a Unix socket coexisting cleanly with TCP :80:
http://*.app.example.com {
    bind unix//run/raddy/app.sock|0660
    reverse_proxy http://127.0.0.1:9001
}

:80 {
    respond 301 {
        header Location https://{host}{uri}
    }
}

# Internal HTTPS termination over a Unix socket:
https://unix//run/raddy/internal-tls.sock|0600 {
    tls internal
    respond "TLS over Unix socket" 200
}
```

- **Address formats & permissions:** Accepts `unix//abs/path.sock`, `unix:///abs/path.sock`, `unix:/abs/path.sock`, and `unix/rel/path.sock` (resolved relative to the config file), with an optional Caddy-compatible `|<octal_mode>` suffix such as `|0666` or `|0600` (default `0660`). Prebuilt Docker images include `/run/raddy` (`0755`, owned by UID/GID `10001`), and `deploy/raddy.service` sets `RuntimeDirectoryMode=0755` so local services outside the `raddy` group (such as `xray.service`) can traverse `/run/raddy` to reach explicit `|0666` sockets while default `0660` sockets remain group-private; in Docker Compose, bind-mount `/run/raddy:/run/raddy` (or a shared volume) when sharing Unix sockets with host or sibling containers. Sockets are staged atomically in a private `0700` directory before `rename(2)` so looser permissions are never exposed, stale sockets are replaced safely while active listeners are never hijacked, and sockets are unlinked automatically on reload removal or shutdown (`SIGUSR2` binary upgrades inherit active Unix site FDs seamlessly).
- **Complete isolation from TCP `:80` / `:443`:** Unix-bound sites never conflict with TCP `bind` addresses and their routes are strictly isolated from TCP listeners. When a configuration contains only Unix-bound sites (and no HTTP-01 ACME challenge), Raddy does not open TCP `:80` or `:443` at all.
- **Protocols & inbound `proxy_protocol`:** Supports HTTP/1.1 (including `profile nginx-1.28-openssl-3` and the HTTP/1.1 reverse-proxy fast path), cleartext HTTP/2 (`h2c` prior knowledge), WebSocket upgrades, `file_server`, WAF, `rate_limit`, and TLS (`tls internal`, static PEMs, or ACME). Adding `proxy_protocol` (or `proxy_protocol on | v1 | v2`) inside a Unix-bound site block parses an inbound PROXY protocol v1 or v2 header per connection and propagates the client IP to `X-Forwarded-For`, `@matcher remote_ip` / `client_ip`, `rate_limit`, WAF, `max_connections_per_ip`, and access logs.
- **JSON equivalent:** Set `"unix_listen": "/run/raddy/fallback.sock"` (or `"unix//..."`), optional `"unix_mode": "0666"`, and optional `"proxy_protocol": true` on an entry in `"sites"`.

## Docker Compose (Linux host networking)

Save `compose.yaml` next to your `Raddyfile`:

```yaml
services:
  raddy:
    image: ghcr.io/raddyserver/raddy:v0.6.1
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

Prebuilt images are published for `linux/amd64` and `linux/arm64` on both Docker Hub (`raddyserver/raddy:v0.6.1`) and GHCR (`ghcr.io/raddyserver/raddy:v0.6.1`), with `:latest` tracking the newest stable release. Images can also be loaded from the release archives with `docker load`. To build from a checkout instead, replace `image:` with `build: .` and run `docker compose build`.

With host networking, omit `ports:`. Raddy binds directly on the host: make sure the ports are free and restrict access to internal listeners with `bind` or a firewall. An upstream such as `127.0.0.1:10001` reaches a service (such as Xray) running on the same Linux host. The mounted configuration and any mounted certificates must be readable by UID `10001`.

### Automatic HTTPS (HTTP-01)

A named HTTPS site without PEM files or a Cloudflare token uses **ACME HTTP-01** automatically—no Cloudflare token or extra directives are required. Point its `A`/`AAAA` records at the server, make TCP port `80` reachable from the Internet, and persist `data_dir`. On first start, HTTPS for a new name becomes available after the CA validates the challenge. Subsequent restarts load valid cached certificates immediately before serving HTTPS. Wildcard certificates require DNS-01 or existing PEM files.

### Inbound HTTPS TLS, catchall SNI, and probe parity

- **`profile default | nginx-1.28-openssl-3` (default `default`):** Composite wire-parity preset. `nginx-1.28-openssl-3` configures `tls_alpn_mode nginx`, `tls_cipher_preference nginx` (`tls_prefer_server_ciphers on`), `http1_profile nginx` (`Server: nginx`, Title-Case headers in nginx order, byte-identical nginx HTML `400`/`404`/`408`/`413`/`414`/`494`/`497` error pages, TCP close after `400`), `h2_profile nginx` (`SETTINGS 3=128, 4=65536, 5=16777215` without ID 6 and `SETTINGS → WINDOW_UPDATE(2147418112) → SETTINGS ACK` frame order), `client_header_timeout 60s`, and `keepalive_timeout 75s`. Any individual knob can still be overridden explicitly.
- **`tls_cipher_preference` (default `auto`):**
  - On **x86-64** and **aarch64**, `auto` prefers ChaCha20-Poly1305 when hardware AES+PMULL/PCLMULQDQ is absent; otherwise honors client order.
  - Set `client`, `chacha20`, `aes128`, or `nginx` (OpenSSL 3 / nginx ordering for both TLS 1.3 and TLS 1.2).
  - Use **`tls_ciphers <suite1:suite2...>`** and **`tls_prefer_server_ciphers on | off`** to define an explicit server-preferred TLS 1.2 / TLS 1.3 cipher suite order.
- **`tls_min_version 1.2 | 1.3` (default `1.2`):** Set `tls_min_version 1.3` to disable TLS 1.2 completely.
- **`tls_session_tickets on | off` (default `on`):** Set `off` to disable TLS 1.3 `NewSessionTicket` messages and TLS 1.2 session resumption (matching `nginx` `ssl_session_tickets off`).
- **`tls_alpn_mode strict | nginx | permissive` (default `strict`):** Both `strict` and `nginx` send a fatal `no_application_protocol` alert on unknown ALPN lists and succeed when the client sends no ALPN (matching nginx 1.21.4+); `nginx` additionally accepts `http/1.0` and `http/0.9`. Set `permissive` to accept unknown ALPN lists without an alert and fall back to HTTP/1.1.
- **HTTP/1 parity & timeouts:** `http1_profile default | nginx`, `server_header <value|off>`, `client_header_timeout <dur|off>`, `keepalive_timeout <dur|off>`, and `h2c_retry_stale_get on | off` (global and per-`reverse_proxy`).
- **Catchall TLS fallback (`https://*` / `https://*:443` / `:8443`):** Adding a `*` HTTPS site with a PEM certificate (`tls cert.pem key.pem`) or `tls internal` serves HTTPS for any unknown SNI or SNI-less connection on the listener—matching `nginx` `default_server`—while still letting exact/wildcard Layer 4 TLS passthrough routes on the same port take precedence. With `tls internal`, catchall/hostless sites automatically mint per-SNI leaf certificates on demand.
- **Global `tcp_keepalive`, `log_level`, `blocking_telemetry`, and `SIGUSR2` upgrades:**
  - `tcp_keepalive off | <idle> [<interval> [<retries>]]` (default `60s 15s 4`, e.g., `tcp_keepalive 300s 30s 4`) across client and upstream TCP sockets.
  - `log_level <trace|debug|info|warn|error|filter>` accepts full `EnvFilter` expressions (e.g., `raddy=debug,hyper=warn`), applied when `RUST_LOG` is unset and reloadable on `SIGUSR1`.
  - `blocking_telemetry { asn_db <GeoLite2-ASN.mmdb>; top_asns 50; small_drop_min_bytes 14KiB; small_drop_max_bytes 64KiB; failed_hello_ring 256 }` exports bounded-cardinality `/24`/`/48` + ASN censorship/blocking metrics to `/metrics` and anonymized diagnostics to `/debug/failed-hellos` and `/debug/blocking` (see `deploy/prometheus-blocking-alerts.yml`).
  - `upgrade_timeout 30s` & `upgrade_drain_timeout 3600s` control zero-downtime `SIGUSR2` binary upgrades via listening socket FD handoff (with automatic rollback on child failure and `raddy_draining_connections` gauge).
  - Layer 4 `proxy { ... }` supports `lb_policy round_robin | least_conn | lowest_latency | ip_hash`, active `health_check_type tcp | tls | xhttp`, `health_tls_sni`, `health_http_path`, `health_rise`, `health_fall`, and exports per-backend `raddy_l4_backend_*` Prometheus metrics.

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

Automatic DNS-01 issuance creates all required TXT records in two phases before waiting for propagation—avoiding recursive-cache collisions on combined apex + wildcard orders—and verifies visibility directly against authoritative nameservers before notifying the CA. If a site lists both a wildcard (such as `*.example.com`) and single-label subdomains already covered by that wildcard (such as `test.example.com`), Raddy automatically deduplicates the redundant single-label subdomains out of the ACME order (avoiding Let's Encrypt `urn:ietf:params:acme:error:malformed` wildcard-redundancy rejections and sharing cached `*.example.com` certificates) while keeping apex (`example.com`) and deeper multi-label (`a.b.example.com`) SANs intact. Certificates renew automatically when remaining lifetime drops below `min(30 days, validity / 3)` (supporting both 90-day and short-lived ACME profiles). Pending DNS-01 TXT cleanup is journaled to `data_dir` (stored with `0700` directories and `0600` secret bundles) and retried on start and renewal when DNS provider credentials are configured. Certificate caches are isolated by ACME directory URL.

### HostUp DNS-01

Raddy includes a native **HostUp API v2** DNS-01 provider (`https://cloud.hostup.se/api/v2`, Bearer token with `read:dns` and `write:dns`, falling back to `HOSTUP_API_KEY` when no inline token is given). It supports cursor-paginated zone discovery, per-zone mutex serialization so combined apex + wildcard challenges (`example.com` + `*.example.com`) coexist safely, TTL clamping to `60..=86400` seconds, RFC 7807 Problem Details errors, `Retry-After` retries, and crash-safe provider-tagged cleanup journals.

Configure HostUp globally (`acme_dns hostup`, `dns hostup`, or `hostup { ... }`) or per site (`tls { dns hostup ... }`). A single Raddy instance can freely mix Cloudflare DNS-01, HostUp DNS-01, and HTTP-01 sites:

```caddyfile
{
    # Global default (reads HOSTUP_API_KEY from env if token omitted):
    acme_dns hostup
    # Or explicit token / custom env var:
    # hostup {
    #     api_token {env.HOSTUP_API_KEY}
    #     api_token_env HOSTUP_API_KEY
    # }
}

app.example.se, *.app.example.se {
    tls {
        dns hostup {
            api_token {env.HOSTUP_API_KEY}
        }
    }
    reverse_proxy http://127.0.0.1:10001
}
```

In JSON, configure top-level `"hostup": {"api_token": "...", "api_token_env": "HOSTUP_API_KEY"}`, optional `"default_dns_provider": "hostup"`, and per-site `"dns_provider": "hostup" | "cloudflare"`.

### Internal CA (`tls internal`)

For local development, private LAN/VPN endpoints, IP-only nodes, or internal microservices without public DNS or ACME, set **`tls internal`** (or `tls internal { on_demand }` / `tls { issuer internal; on_demand }`):

```caddyfile
# Named domains, wildcards, and mixed HTTP + HTTPS site blocks:
example.local, *.example.local {
    tls internal
    reverse_proxy http://127.0.0.1:8080
}

http://localhost, https://localhost {
    tls internal
    respond "Hello from local HTTPS"
}

# IPv4 / IPv6 literals (no SNI required):
https://127.0.0.1:8443, https://[::1]:8443 {
    tls internal
    respond "IP literal TLS"
}

# Catchall / hostless HTTPS (automatic per-SNI on-demand minting + IP fallback):
:9443 {
    tls internal
    respond "On-demand internal TLS"
}

# Layer 4 TLS termination (`tls://`, `tcp://`, or `layer4`):
tls://l4.example.local:10443 {
    tls internal
    tls_alpn h2 http/1.1
    proxy 127.0.0.1:9000
}
```

In JSON, set `"tls_internal": true` (alias `"internal": true`) and optional `"tls_on_demand": true` (alias `"on_demand": true`) on any HTTPS entry in `"sites"` or `"type": "tls_terminate"` entry in `"streams"`.

- **2-tier ECDSA P-256 Local PKI:** Raddy maintains a 10-year Root CA (`Raddy Local Authority - ECC Root`) and a 60-day auto-rotated Intermediate CA (`Raddy Local Authority - ECC Intermediate`), serving full `leaf + intermediate` chains (`BasicConstraints: CA:FALSE`, `DigitalSignature`, `ServerAuth`, `SanType::IpAddress` for IPs, `SanType::DnsName` for hosts/wildcards).
- **Storage & offline validation:** Persisted under `<data_dir>/pki/local/{root.crt,root.key,intermediate.crt,intermediate.key}` (`0644` certificates, `0600` private keys), resolving `<data_dir>` from `RADDY_DATA_DIR`, explicit `data_dir`, `$STATE_DIRECTORY` / `/var/lib/raddy` (systemd), `/data` (Docker), or `~/.local/share/raddy`. `raddy validate` runs completely offline with zero filesystem writes, and `raddy run` automatically falls back to an in-memory ephemeral CA if storage is read-only. Raddy logs the `root.crt` path at `INFO` when `tls internal` activates.
- **On-demand SNI, reloads & observability:** Catchall (`https://*`, `:8443`, `tcp://:port { tls internal }`) and `tls internal { on_demand }` listeners mint per-SNI leaf certificates on the fly in a bounded `1,024`-entry LRU cache (serving a `localhost` / `127.0.0.1` / `::1` fallback leaf when no SNI is sent). `SIGUSR1` reloads preserve the Root/Intermediate CA and valid cached leaves, background tasks renew leaves and the Intermediate CA before expiry, `/metrics` exports `raddy_cert_expiry_seconds`, and `file_server` blocks webroot access to `<data_dir>/pki/local`.
- **Trusting `root.crt`:**
  - **curl:** `curl --cacert /var/lib/raddy/pki/local/root.crt https://example.local/`
  - **Debian / Ubuntu:** `sudo cp /var/lib/raddy/pki/local/root.crt /usr/local/share/ca-certificates/raddy-local-root.crt && sudo update-ca-certificates`
  - **macOS:** `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.local/share/raddy/pki/local/root.crt`

## Routing, TLS passthrough, and PROXY protocol

**WebSocket handling:** `reverse_proxy http://...` (and `unix//...`) supports HTTP/1.1 WebSocket upgrades (`wss://` behind Raddy TLS termination) with no extra directives. After `101 Switching Protocols`, an upgraded connection has **no idle timeout** and uses a zero-heap-when-idle relay (`WsRelay`). Once Raddy reads EOF from either peer, the other direction has up to **10 seconds** of half-close grace to finish draining before both sockets close. This does not change TCP or TLS passthrough or the `stream_idle_timeout` setting.

**gRPC and XHTTP over `h2c`:** Use `reverse_proxy h2c://...`, `h2c+unix//...`, or Caddy-style `transport http { versions h2c }` (as well as `versions h2c 2` / `versions 2 h2c`) for cleartext HTTP/2 (prior knowledge) upstreams such as gRPC or Xray/Ferrum XHTTP behind Raddy TLS termination. By default (`max_streams_per_conn 1`), each active stream gets a dedicated upstream `h2c` connection with warm keepalive reuse (up to 256 idle connections, 90s idle TTL, unbounded active concurrency—matching nginx keepalive semantics) to eliminate HTTP/2 connection-level flow-control head-of-line blocking in both download and upload directions while preserving `:authority`, paths, and response trailers. Set `max_streams_per_conn auto` (or `<N>`) to opt into multi-stream multiplexing. Note on Xray-core interop: Xray-core's Go HTTP/1.1 XHTTP server does not enable full-duplex HTTP/1.1, so Xray `stream-up` / `stream-one` inbounds must be proxied over `h2c://` or `h2c+unix//` (whereas `packet-up` works over both `http://` and `h2c://`); also avoid pairing `"fingerprint": "chrome"` with `"alpn": ["http/1.1"]` on Xray clients where uTLS still offers `h2` in ClientHello.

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

Configure Cloudflare DNS-01 or existing PEM files for the wildcard HTTPS site. Without a `tls` directive inside the block, `tls://` inspects ClientHello for SNI and forwards the original TLS bytes end-to-end without terminating TLS (suitable for Xray REALITY and other mTLS/passthrough backends).

**Layer 4 TLS termination (`tls_terminate`) & native Layer 4 ACME:** Inside `tls://host:port`, `tcp://:port`, or `layer4` listeners, add **`tls acme`**, **`tls <email@domain>`**, **`tls { dns cloudflare [token] }`**, **`tls { dns hostup [token] }`**, `tls internal`, or one or more `tls <cert.pem> <key.pem>` directives (plus optional `tls_alpn <proto...>`) to terminate TLS at Layer 4 and forward decrypted raw TCP bytes (with optional `proxy_protocol v1|v2`) to TCP or Unix-socket upstreams—analogous to nginx `stream { listen 443 ssl; proxy_pass ...; }` with built-in automatic ACME issuance and zero-drop hot renewal:

```caddyfile
# Automatic ACME HTTP-01 (or global DNS-01 if `cloudflare` / `hostup` / `acme_dns` is configured):
tls://vless.example.com:443 {
    tls acme
    tls_alpn h2 http/1.1
    proxy 127.0.0.1:10001
}

# Explicit DNS-01 wildcard at Layer 4 (no port 80 listener needed when `sites` is empty):
tls://*.edge.example.com:443 {
    tls {
        dns cloudflare {env.CF_API_TOKEN}
    }
    proxy 127.0.0.1:10002
}
```

In JSON, set `"type": "tls_terminate"` with `"tls_acme": true` (alias `"acme": true`) and optional `"dns_provider": "cloudflare" | "hostup"` on the stream entry or on individual entries in `"routes"` (allowing ACME routes, static `"certificates"` routes, and `"tls_internal": true` routes to share one port, alongside `https://` sites and `tls://` passthrough routes). ACME L4 routes require an explicit DNS SNI (catchall `*` and IP literals are rejected; `*.example.com` wildcards require DNS-01). When L4 HTTP-01 is active and `"sites"` is empty, Raddy automatically opens `http_addr` (`:80`) solely to serve `/.well-known/acme-challenge/<token>`; when `"sites"` is empty and only DNS-01 is used, port `80` is not bound. Renewed certificates swap atomically in memory without restarting listeners or dropping active L4 streams and update `raddy_cert_expiry_seconds{host="<sni>"}` automatically.

Inside `proxy` (in `tls://`, `tcp://`, and `layer4`), multiple upstreams can be listed inline (`proxy addr1 addr2`) or inside a block with `to` / `upstream` directives (`proxy { to addr1 addr2 }` or repeated `to` lines). L4 upstreams use round-robin balancing with automatic failover to the next backend on connect error, a TTL-respecting DNS cache for hostname upstreams, and TCP `SO_KEEPALIVE` (`60s` idle / `15s` interval / `4` retries on Linux/macOS) on client and upstream sockets. `idle_timeout` defaults to `300s` (`5m`) and accepts `off` / `0s` (`idle_timeout_secs: 0` in JSON, also accepted by global `stream_idle_timeout`) to disable the L4 idle timer for long-lived quiet tunnels while relying on TCP keepalive to clean up half-open peers. `max_handshake_bytes` defaults to `16384` and can be raised up to `65536` for large post-quantum ClientHello handshakes.

**Upstream & 1-to-1 listener port ranges (`host:start-end` & `{port}`, up to `1,024` ports per range):**

- **Upstream load-balancer pool ranges:** Both HTTP `reverse_proxy` / `to` / `upstream` (`http://`, `https://`, `h2c://`, or bare `host:start-end`, including IPv6 `[::1]:10000-10009` and domains `backend.local:10000-10009`, in Raddyfile and JSON `upstreams`) and single-port Layer 4 `proxy` (`tcp://`, `tls://`, `udp://`, `quic://`, `layer4`) expand `host:start-end` into individual load-balanced backends (`1..=65535`, `start <= end`, max `1,024` ports). Hyphenated hostnames (`my-app-1.local:8080`) and Unix socket paths (`unix//dev/shm/xray-1.sock`) are unaffected.
- **1-to-1 Layer 4 listener port ranges:** `tcp://:10000-10009`, `tcp://127.0.0.1:10000-10009`, `tcp://[::]:10000-10009`, `tls://app.example.com:10000-10009`, `udp://:20000-20099`, `quic://hy2.example.com:20000-20009`, `layer4 { :10000-10009 { ... } udp/:20000-20009 { ... } }`, and JSON `"listen": "0.0.0.0:10000-10009"` bind every port in the range (`<= 1,024` ports, checked for listener overlaps within each protocol namespace) and map route upstreams per port:
  - **Equal-length upstream range** (`proxy 127.0.0.1:10000-10009` or offset `proxy 127.0.0.1:20000-20009`, including multiple equal-length range backends): **1-to-1** (`listen_start + i` → `up_start + i`; mismatched range lengths are rejected at validation time).
  - **`{port}` placeholder** (`proxy 127.0.0.1:{port}` / `[::1]:{port}` / `backend.local:{port}`): **1-to-1** (`listen_port` → `host:listen_port`; rejected on HTTP `reverse_proxy`).
  - **Single fixed upstream** (`proxy 127.0.0.1:9000`, or `unix//...` on TCP/TLS): **all-to-one** across every port in the listener range (e.g. Hysteria2 UDP port hopping `udp://:20000-20099 { proxy 127.0.0.1:10010 }`).

### Layer 4 UDP proxy (`udp://`) and QUIC SNI passthrough (`quic://`)

TCP and UDP port namespaces are completely independent: `quic://...:443` and `udp://:443` coexist on the same port number `443` alongside HTTPS sites, `tls://` passthrough/termination, and `tcp://` streams (and `udp://:80` coexists with `http_addr` `:80`).

```caddyfile
# Multiple QUIC upstreams (Hysteria2, TUIC, Xray XHTTP/H3, HTTP/3) multiplexed by SNI on UDP :443
quic://hy2.example.com:443 {
    idle_timeout 60s
    max_sessions 4096
    handle remote_ip 10.0.0.0/8 {
        proxy 127.0.0.1:10011
    }
    proxy {
        to 127.0.0.1:10010 127.0.0.1:10012
        lb_policy ip_hash
        fail_duration 10s
        max_fails 2
    }
}

quic://*.tuic.example.com:443 {
    proxy 127.0.0.1:10020
}

# Optional fallback for QUIC Initial packets with any other SNI (or no SNI)
quic://*:443 {
    proxy 127.0.0.1:10030
}

# Optional non-QUIC UDP fallback on the SAME UDP :443 port (e.g. WireGuard / Salamander)
udp://:443 {
    proxy 127.0.0.1:51820
}

# Hysteria2 UDP port hopping (all-to-one range) & 1-to-1 UDP port range forwarding
udp://:20000-20099 {
    proxy 127.0.0.1:10010
}

udp://:21000-21009 {
    proxy 127.0.0.1:{port}
}
```

- **QUIC Initial decryption & SNI routing (`quic://`, JSON `"type": "quic_passthrough"`):** Raddy decrypts QUIC v1 (`0x00000001`, RFC 9000 / RFC 9001) and QUIC v2 (`0x6b3343cf`, RFC 9369) Initial packets in memory (supporting coalesced packets and bounded multi-packet `CRYPTO` reassembly up to `16 KiB` / `8` packets / `2s` TTL for fragmented Post-Quantum `X25519MLKEM768` `ClientHello`s), matches `exact SNI > *.wildcard > *` (with `handle remote_ip` / `remote_ip_file` evaluated ahead of unconditional routes in each tier), and forwards the **original untouched UDP datagrams** end-to-end over a dedicated per-client ephemeral upstream UDP socket. Non-QUIC datagrams (or unmatched QUIC SNIs when no `quic://*` catch-all is configured) fall through to `udp://` on the same UDP port if present, or are dropped.
- **Session lifecycle, flood protection & options:**
  - `idle_timeout <duration>` (JSON: `"idle_timeout_secs"`, default `60s` for UDP/QUIC): closes idle per-client UDP sessions and releases ephemeral sockets when no packets flow in either direction. Because UDP has no `FIN`/`RST`, `idle_timeout off` / `0s` is rejected on UDP and QUIC streams.
  - `max_sessions <N>` (JSON: `"max_sessions"`, default `4096`, range `1..=1000000`): bounds concurrent active sessions per UDP listener port; when full, Raddy sweeps expired sessions first and drops excess new sessions while incrementing `raddy_udp_sessions_dropped_total`.
  - `proxy` supports `to` / `upstream` (including port ranges and `{port}`), `lb_policy round_robin|least_conn|lowest_latency|ip_hash`, passive `fail_duration` / `max_fails` (tripped on DNS failures or ICMP `ECONNREFUSED`), and `bind <ip>`. TCP-only options (`proxy_protocol`, `tls` termination, `unix//` upstreams, `connect_timeout`, `handshake_timeout`, `max_handshake_bytes`, and active TCP/TLS/XHTTP health checks) are rejected on UDP/QUIC streams.
  - In `{ layer4 { ... } }`, use `udp/:443 { ... }` or `udp://:443 { ... }` (and port ranges) with `@name { quic sni ...; remote_ip ... }`. Prometheus `/metrics` and `/metrics?format=json` export per-route `mode="udp"` and `mode="quic_passthrough"` counters automatically, and `SIGUSR1` reloads routes without dropping unchanged active sessions.

For multi-backend Layer 4 routes (TCP or Unix upstreams), `proxy` also supports passive circuit-breaker cooldown and optional active connect health checks:

- `fail_duration <duration>|off` (JSON: `fail_duration_secs`): cooldown duration after `max_fails` consecutive connect failures before retrying a failed backend (default `10s` when multiple upstreams are configured; `0s` / `off` disables cooldown). If every upstream is in cooldown, Raddy still falls back to round-robin across all upstreams so recovery is immediate.
- `max_fails <N>` (JSON: `max_fails`, default `1`): consecutive connect failures required to trip the passive cooldown.
- `health_interval <duration>` / `health_timeout <duration>` (JSON: `health_interval_secs` / `health_timeout_secs`, timeout defaults to `3s` and requires `health_interval`): periodic concurrent TCP/Unix connect probes that take dead backends out of rotation and restore them cleanly on reload/recovery.

Matching order on a shared port is exact SNI, single-label wildcard, `tls://*:port`, then the optional `tcp://` fallback. Within each SNI tier, IP-filtered routes (`handle remote_ip` / `remote_ip_file`) are checked in declaration order ahead of the unconditional route. HTTPS and unconditional passthrough cannot use the same SNI pattern, while an IP-filtered `tls://` passthrough route can share an SNI with an HTTPS site so non-matching IPs fall through cleanly to HTTPS termination (taking the zero-peek direct HTTPS path when no passthrough or TCP route can match the peer IP). Listeners sharing a port must use the same bind address. SNI is routing information, not authentication.

Enable outgoing `proxy_protocol v1` or `proxy_protocol v2` inside `proxy` or `reverse_proxy` only if the upstream expects it (supported over both TCP and Unix domain sockets). For HTTP reverse proxying, outgoing PROXY protocol disables upstream connection pooling across requests; when the peer is in `trusted_proxies`, the outgoing header carries the resolved real `client_ip`. Incoming `proxy_protocol_accept` is a per-port setting: configure it only behind a trusted load balancer and list its IP addresses or CIDRs (IPv4-mapped IPv6 entries are canonicalized automatically). In strict mode, clients without a PROXY header or from an untrusted address are rejected.

**Mixed TLS listener (`from_trusted`):** In the global options block, `proxy_protocol_accept 443 from_trusted 192.0.2.10` requires a PROXY v1/v2 header from the listed TCP peers and accepts plain TLS handshakes (no PROXY header) from everyone else on port 443. Trust is determined by the actual socket peer, never by a header or SNI. A direct client keeps its socket IP and cannot use the raw TCP fallback, even when one is configured on the same port. Trusted peers retain full routing after a valid header. This is a port policy, not a site access rule; direct clients may access any matching HTTPS/passthrough site unless separately restricted. Use a TLS-capable listener and do not combine strict and mixed declarations on the same port. The JSON equivalent is `"proxy_protocol_accept": {"443": {"from_trusted": ["192.0.2.10"]}}`; a plain list selects strict mode.

### HTTP/1.1 connection pooling, fast path, and per-route timeouts

```caddyfile
reverse_proxy http://127.0.0.1:10001 {
    http1_pool on
    connect_timeout 10s
    response_header_timeout 60s
    stream_idle_timeout off
    flush_interval -1
}
```

By default (`http1_pool on`), `reverse_proxy` reuses plain HTTP/1.1 backend connections through a dedicated per-upstream pool (up to 128 idle connections per upstream for 90 seconds) and serves eligible HTTP/1.1 keep-alive routes over a direct single-task reverse proxy fast path. HTTPS and `h2c` upstreams, WebSocket upgrades, `CONNECT`, requests to `*`, and outgoing PROXY protocol automatically use their respective transports. To fall back to Hyper's standard client pool for a route, set `http1_pool off` inside `reverse_proxy` or `"http1_pool": false` in the JSON `proxy` object.

Per-route timeout and streaming options inside `reverse_proxy`:

- `connect_timeout`: Positive whole-second TCP dial timeout (default `10s`, not a TLS handshake timeout).
- `response_header_timeout`: Wait limit for upstream response headers across attempts (defaults to global `request_timeout`, i.e., `60s`; also accepts `off` / `0s`, or `0` in JSON, to disable). Active upload progress extends it.
- `stream_idle_timeout`: Idle limit between response frames after headers. Defaults to **`off`** (disabled once upstream response headers arrive, matching Caddy so quiet XHTTP, gRPC, and SSE tunnels never disconnect at 60s). When set to a positive whole-second duration, active upload traffic on **the same HTTP exchange** also extends it (it does not combine activity from separate XHTTP requests or apply to WebSocket tunnels after Upgrade).
- `flush_interval`: Caddy v2 portability directive accepting `-1`, `0`, or `0s` as a no-op (Raddy always streams responses without buffering; positive buffered intervals are rejected).
- `max_streams_per_conn <1|auto|0|N>` (also accepted inside `transport http { ... }`; JSON: `h2c_max_streams_per_conn` or alias `max_streams_per_conn` inside `proxy`): Controls per-connection stream concurrency on `h2c://` and `h2c+unix//` upstreams:
  - **`1` (default):** Dedicated upstream `h2c` connection per active stream with warm keepalive reuse (up to 256 idle connections, 90s idle TTL, unbounded active concurrency—nginx-style keepalive). Completely eliminates HTTP/2 connection-level flow-control head-of-line blocking in both download and upload directions when slow or stalled XHTTP/gRPC streams coexist with active tunnels.
  - **`auto` / `0`:** Multiplex streams up to the upstream's advertised `SETTINGS_MAX_CONCURRENT_STREAMS`, scaling out automatically up to 1,024 connections with a `512 MiB` connection receive window.
  - **`<N>` (`>= 2`):** Multiplex up to `min(N, peer SETTINGS_MAX_CONCURRENT_STREAMS)` streams per connection.
- `fail_duration <duration>|off` (JSON: `fail_duration_secs`): Passive failover cooldown for multi-upstream `reverse_proxy` routes (default `10s` when `upstreams.len() > 1`; `0s` / `off` disables cooldown). Triggered on both upstream transport errors and response-header/dial timeouts (`504`), immediately skipping the unhealthy backend while another healthy upstream is available (falling back to all upstreams if every backend is in cooldown).

In JSON, use `connect_timeout_secs`, `response_header_timeout_secs` (`0` disables), and `stream_idle_timeout_secs` (omitted/`null`/`0` disables) inside `proxy`.

### Unix domain socket upstreams

On Unix platforms (Linux/macOS), Raddy supports Unix domain socket upstreams across HTTP/1.1, WebSocket, `h2c` (Xray XHTTP/gRPC), health checks, and Layer 4 (`tls://`, `tcp://`, `layer4`), including multi-upstream `to` lists and outgoing `proxy_protocol v1|v2`:

- **HTTP/1.1, WebSocket, and Layer 4 syntax:** `unix//abs/path.sock`, `unix:///abs/path.sock`, `unix:/abs/path.sock`, or relative `unix/rel.sock` (`unix:./rel.sock`, `unix:../rel.sock`).
- **`h2c` (HTTP/2 cleartext) syntax:** `h2c+unix//abs/path.sock`, `h2c://unix//abs/path.sock` (or any `unix` form above), or Caddy-style `transport http { versions h2c }` (and `versions h2c 2` / `versions 2 h2c`) inside `reverse_proxy` (which converts `unix//...` to `h2c+unix//...` and `http://...` to `h2c://...`, both at site level and inside `handle` / `handle_path` / `route` blocks).
- **`Host` / `:authority` preservation:** Unix upstreams preserve the client's `Host` / `:authority` header by default (falling back to `localhost` only when absent, such as HTTP/1.0 or active health checks; override explicitly with `header_up Host ...`).

```caddyfile
tls://reality.example.com:443 {
    proxy unix//run/xray/reality.sock {
        proxy_protocol v2
    }
}

app.example.com {
    handle /xhttp/* {
        reverse_proxy unix//run/xray/xhttp.sock {
            transport http {
                versions h2c
            }
        }
    }

    handle /ws/* {
        reverse_proxy unix//run/xray/ws.sock {
            proxy_protocol v2
        }
    }

    handle {
        reverse_proxy unix//run/app/http.sock
    }
}
```

### Source-IP CIDR routing

Raddy compiles inline IPs/CIDRs and external CIDR files into merged-interval `IpSet` tables with `O(log N)` zero-allocation lookups and automatic IPv4-mapped IPv6 (`::ffff:0:0/96`–`/128`) canonicalization. Built-in presets `cloudflare` (official published IPv4 + IPv6 ranges) and `private_ranges` (RFC 1918, loopback, link-local, CGNAT `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`) are accepted anywhere a CIDR is allowed.

- **HTTP matchers:** Inside named `@matcher` blocks, use `remote_ip <cidrs...>` / `remote_ip_file <path>` (direct socket or `proxy_protocol_accept` peer IP) and `client_ip <cidrs...>` / `client_ip_file <path>` (resolved real client IP when behind `trusted_proxies`, otherwise equal to `remote_ip`). Both are evaluated on the HTTP/1.1 fast path as well as the full HTTP router.
- **Layer 4 (`tls://`, `tcp://`, `layer4`):** Inside `tls://` and `tcp://`, use `handle remote_ip <cidrs...> { proxy ... }`, `handle remote_ip_file <path> { proxy ... }`, or `handle { remote_ip ...; remote_ip_file ...; proxy ... }` ahead of an optional top-level fallback `proxy`. Inside `layer4`, combine `@name { tls { sni ... }; remote_ip ...; remote_ip_file ... }`. Priority is SNI specificity (`exact > wildcard > *`) → IP-filtered routes (in order) → unconditional catch-all.
- **CIDR files & reload:** Regular files up to 16 MiB with `#` full-line/inline comments, blank lines, CRLF, and optional UTF-8 BOM. Relative paths resolve against the referencing Caddyfile or JSON config directory. `SIGUSR1` reloads modified CIDR files off the async worker threads, and all referenced CIDR files are automatically protected against static file serving (`ProtectedPaths`).

```caddyfile
tls://edge.example.com:443 {
    handle remote_ip_file /etc/raddy/mobile-asns.cidr {
        proxy unix//run/xray/mobile.sock
    }
    proxy unix//run/xray/default.sock
}

app.example.com {
    @mobile {
        client_ip_file /etc/raddy/mobile-asns.cidr
    }
    handle @mobile {
        reverse_proxy unix//run/xray/mobile-http.sock
    }
    handle {
        reverse_proxy unix//run/xray/default-http.sock
    }
}
```

In JSON, set `remote_ip` / `remote_ip_file` / `client_ip` / `client_ip_file` inside HTTP route `matcher` objects, and `remote_ip` / `remote_ip_file` inside `streams[].routes[]`.

### Trusted proxies and real client IP

When Raddy sits behind Cloudflare or another reverse proxy, configure `trusted_proxies` / `trusted_proxies_file` and `client_ip_headers` in the global options block (or inside a Caddy v2-compatible `{ servers { ... } }` block, or as top-level JSON fields of the same name):

```caddyfile
{
    servers {
        trusted_proxies static cloudflare
        # Or load from a file:
        # trusted_proxies_file /etc/raddy/trusted-proxies.cidr
        client_ip_headers CF-Connecting-IP X-Forwarded-For
    }
}

app.example.com {
    reverse_proxy http://127.0.0.1:10001 {
        header_up X-Real-IP {client_ip}
        header_up X-Forwarded-For {client_ip}
    }
}
```

- **Right-to-left anti-spoofing & validation:** Client IP headers are consulted **only** when the direct TCP peer (or accepted `proxy_protocol_accept` source) belongs to `trusted_proxies`. Header chains are walked right-to-left across multiple headers and comma-separated values (supporting bare IPs, `IP:port`, and `[IPv6]:port`), stopping at the first untrusted IP or malformed token so client-injected prefixes cannot spoof `client_ip`. Validation rejects `client_ip_headers` when both `trusted_proxies` and `trusted_proxies_file` are empty, and rejects wildcard `/0` CIDRs (including `::ffff:0:0/96` and split `/1` pairs covering all IPv4 or IPv6 addresses) in both inline `trusted_proxies` and `trusted_proxies_file`.
- **Untrusted header stripping, `X-Forwarded-For` synthesis, and `X-Forwarded-Proto`:**
  - When `trusted_proxies` is configured and a request arrives from an **untrusted** direct peer, Raddy **strips** all configured `client_ip_headers` (such as `CF-Connecting-IP`) before forwarding upstream and overwrites `X-Forwarded-For` with the direct peer IP.
  - When a **trusted** proxy sends an existing `X-Forwarded-For`, Raddy appends the direct peer IP; when it sends a configured `client_ip_headers` value (e.g., `CF-Connecting-IP`) **without** `X-Forwarded-For`, Raddy synthesizes `X-Forwarded-For: <client_ip>, <peer_ip>`.
  - For a **trusted** proxy: when an authoritative non-XFF `client_ip_header` (such as `CF-Connecting-IP`) resolves `client_ip`, Raddy rebuilds `X-Forwarded-For` cleanly as `<client_ip>, <peer_ip>` so client-spoofed `X-Forwarded-For` prefixes never leak to the upstream. When only `X-Forwarded-For` is present, Raddy appends `<peer_ip>` to the trusted chain (rebuilding cleanly if any incoming entry contains non-ASCII `obs-text`).
  - A valid single incoming `X-Forwarded-Proto` (`http` or `https`) from a trusted proxy is preserved; requests from untrusted peers or with invalid/absent values have `X-Forwarded-Proto` set to the listener scheme.
- **Upstream HTTPS TLS options (`reverse_proxy` / `transport http`):** `tls_insecure_skip_verify` disables certificate verification for self-signed local backends (`https://127.0.0.1:8443`), `tls_trusted_ca_certs <path>` trusts a custom PEM CA bundle (reloaded on `SIGUSR1`), and `tls_server_name <name|{http.request.host}|{host}>` overrides outbound TLS SNI (matching `nginx` `proxy_ssl_verify off; proxy_ssl_name $host`).
- **`respond` headers & `{request_id}`:** `respond` blocks support `header <Name> <Value>` and expand `{request_id}` / `{http.request.uuid}` (a unique 16-hex request ID shared across headers and body), `{host}`, `{method}`, `{client_ip}`, `{remote_ip}`, `{uri}`, `{path}`, and `{query}`—useful for S3-style `403` XML `AccessDenied` responses with `x-amz-request-id`.
- **Dynamic `header_up` / `header_down` placeholders, CEL, and outgoing `proxy_protocol`:** `header_up` and `header_down` expand dynamic placeholders across HTTP/1.1, `h2c`, and WebSocket upgrades (unknown or unterminated `{...}` tokens are rejected at config load): `{client_ip}`, `{http.vars.client_ip}`, `{remote_host}`, `{http.request.remote.host}`, `{host}`, `{http.request.host}`, `{scheme}`, `{http.request.scheme}`, `{method}`, `{http.request.method}`, `{path}`, `{http.request.uri.path}`, `{query}`, `{http.request.uri.query}`, `{uri}`, `{http.request.uri}`, `{upstream_hostport}`, `{http.reverse_proxy.upstream.hostport}`, and `{http.request.header.<Name>}`. `{client_ip}` and `{remote_host}` in `header_up` stay on the `http1_proxy_fast` path. When `reverse_proxy` emits `proxy_protocol v1|v2` for a trusted-proxy request, the outgoing PROXY header carries the resolved `client_ip` (preserving IPv6 clients behind IPv4 or dual-stack listeners). Default `client_ip_headers` is `X-Forwarded-For`.

### HTTP/2 tuning

Configure HTTP/2 keepalive, frame size, profile, and flow-control windows in the global options block:

```caddyfile
{
    h2_keepalive_interval off
    h2_keepalive_timeout 10s
    h2_max_frame_size 16384
    # Optional nginx SETTINGS profile or explicit overrides:
    # h2_profile nginx
    # h2_max_concurrent_streams 512
    # h2_initial_stream_window_size 4MiB
    # h2_initial_connection_window_size 16MiB
    # h2c_initial_stream_window_size 4MiB
    # h2c_initial_connection_window_size 512MiB
}
```

- `h2_keepalive_interval`: `off` / `0` / `0s` (default `off`; JSON `null` or `0`) or a positive whole-second duration (e.g., `30s`). Leaving it disabled sends **zero unsolicited HTTP/2 `PING` frames**, which is mobile-friendly (avoids waking mobile radios and avoids unnecessary traffic on idle XHTTP/gRPC tunnels). When enabled, periodic PINGs apply to TCP HTTP/2 connections (skipped on local Unix socket `h2c` pools).
- `h2_keepalive_timeout`: Positive whole-second timeout waiting for a `PING ACK` when `h2_keepalive_interval` is enabled (default `10s`).
- `h2_max_frame_size`: RFC 9113 `SETTINGS_MAX_FRAME_SIZE` in bytes (`16384..=16777215`, default `16384`), applied to both inbound HTTP/2 servers and outbound HTTP/2 / `h2c` clients.
- `h2_profile default | nginx` & window/stream overrides: `default` advertises `max_concurrent_streams = 512`, `4 MiB` inbound stream window, and `16 MiB` inbound connection window; `nginx` advertises exact nginx 1.28 SETTINGS (`3=128`, `4=65536`, `5=16777215`, omitting ID 6) and emits `SETTINGS → WINDOW_UPDATE(2147418112) → SETTINGS ACK` in nginx order. Explicit `h2_max_concurrent_streams`, `h2_initial_stream_window_size`, `h2_initial_connection_window_size`, `h2c_initial_stream_window_size` (default `4 MiB`), and `h2c_initial_connection_window_size` (default `512 MiB`) override the profile defaults. Combined with the default `max_streams_per_conn 1` on `h2c`, stalled streams cannot freeze sibling tunnels in either direction.

### Observability, rate limiting, and per-IP protection

```caddyfile
{
    metrics_addr 127.0.0.1:9100
    max_connections_per_ip 128
    access_log off
}

app.example.com {
    handle /api/* {
        rate_limit 100 1m
        reverse_proxy {
            to unix//run/app/a.sock unix//run/app/b.sock
            fail_duration 10s
        }
    }
    handle {
        reverse_proxy unix//run/app/web.sock
    }
}
```

- **Prometheus + JSON metrics, `/healthz`, and `/readyz` (`metrics_addr`):** By default (when `metrics_addr` is omitted), Raddy binds a Unix domain socket at `$RUNTIME_DIRECTORY/metrics.sock` under systemd (or `<config_dir>/metrics.sock`, falling back to `/run/raddy/metrics.sock` when `<config_dir>` is read-only) with mode `0660` so co-located agents in group `raddy` can scrape metrics without exposing a TCP port. Set `metrics_addr off` (or `none`) to disable metrics, `metrics_addr unix:///path/to/metrics.sock` for an explicit Unix socket, or `metrics_addr 127.0.0.1:9100` for TCP; CLI `--metrics-addr` and `RADDY_METRICS_ADDR` override config:
  - `GET /metrics` — Prometheus text exposition (`version=0.0.4`), exporting `raddy_build_info{version,commit}`, `raddy_uptime_seconds`, `raddy_uptime_since_reload_seconds`, `raddy_draining_connections`, `raddy_process_open_fds` (Linux), `raddy_active_connections{kind="http|https|stream|websocket"}`, `raddy_http_requests_total{class="2xx|3xx|4xx|5xx"}`, `raddy_http_bytes_in_total`, `raddy_http_bytes_out_total`, lock-free per-site series (`raddy_site_active_requests{site,tls}`, `raddy_site_requests_total{site,tls,class}`, `raddy_site_bytes_{in,out}_total{site,tls}`, `raddy_site_upstream_errors_total{site,tls}`, `raddy_site_rate_limited_total{site,tls}`, `raddy_site_waf_blocked_total{site,tls}`, `raddy_site_request_duration_microseconds_sum{site,tls}`, `raddy_site_request_duration_milliseconds_bucket{site,tls,le}`, bounded with `"_unmatched"` fallback and preserved across `SIGUSR1`), `raddy_rate_limited_total`, `raddy_per_ip_rejected_total`, `raddy_waf_blocked_total`, `raddy_waf_detected_total`, `raddy_upstream_errors_total`, `raddy_pool_hits_total`, `raddy_pool_dials_total`, `raddy_pool_waiters`, `raddy_pool_active_conns`, `raddy_pool_active_streams`, `raddy_pool_acquire_errors_total`, `raddy_pool_acquire_timeouts_total`, `raddy_static_cache_hits_total`, `raddy_static_cache_misses_total`, `raddy_stream_connections_total`, `raddy_stream_bytes_in_total`, `raddy_stream_bytes_out_total`, per-Layer-4 route series (`raddy_stream_route_{active_connections,connections_total,bytes_in_total,bytes_out_total,dial_errors_total}{listener,sni,mode}`), `raddy_l4_backend_*`, `raddy_reloads_total{status="ok|error"}`, and `raddy_cert_expiry_seconds{host="..."}` (updated on startup, renewal, and `SIGUSR1` reload commit; cleared when HTTPS sites are removed).
  - `GET /metrics?format=json` — structured JSON snapshot of the same metrics (including `"version"`, `"commit"`, `"http_bytes_in_total"`, `"http_bytes_out_total"`, `"sites"`, `"streams"`, and `"l4_backends"`).
  - `GET /healthz` — returns `200 OK` (`ok\n`) for container / process liveness probes.
  - `GET /readyz` — returns `200 OK` (`ready\n`) while active and `503 Service Unavailable` (`draining\n`) during `SIGTERM` / `SIGUSR2` graceful drain.
- **Per-IP connection cap (`max_connections_per_ip`):** Global `max_connections_per_ip <N>` (JSON: `"max_connections_per_ip"`, default `0` = disabled with zero hot-path overhead) limits concurrent open connections per canonical client IP across HTTP, HTTPS, live upgraded WebSocket tunnels, and Layer 4 TCP/TLS streams. On `proxy_protocol_accept` listeners, enforcement runs against the decoded PROXY source IP so trusted load balancers are never capped as a single IP; on HTTP/HTTPS listeners, peer IPs matching `trusted_proxies` (such as Cloudflare edges) are automatically exempt from `max_connections_per_ip` while end-users remain capped individually via HTTP `rate_limit`. Rejected connections increment `raddy_per_ip_rejected_total`.
- **Multi-zone sliding-window HTTP `rate_limit`:** Supports both 1-line shorthand `rate_limit [<matcher>] <events> <window>` and full multi-zone blocks (with Caddyfile `{ order rate_limit ... }` accepted as a portability no-op):
  ```caddyfile
  rate_limit {
      zone per_subnet {
          key {client_ip}
          ipv4_prefix 24
          ipv6_prefix 64
          events 100
          window 1m
      }
      zone api_keys {
          match {
              path /api/*
          }
          key {http.request.header.X-API-Key}
          events 30
          window 10s
      }
      jitter 0.1
      log_key
  }
  ```
  Each zone runs an `O(1)` two-bucket sliding-window counter across 64 shards capped at 1,024 entries/shard (`65,536` keys/zone max), with zero heap allocations for IP (`{client_ip}`, `{remote_host}`, `{http.request.remote.ip}`) and `static` keys and fixed 16-byte SHA-256 digests for arbitrary text/template keys (immune to header RAM amplification). Exceeded limits return `429 Too Many Requests` with `Retry-After` (with optional `jitter` in `0..=1`, preserved across `handle_errors 429`) and increment `raddy_rate_limited_total`. JSON accepts both legacy `{"type": "rate_limit", "requests": 100, "window_secs": 60}` and multi-zone `{"type": "rate_limit", "zones": [...], "jitter": 0.1, "log_key": false}`.
- **Opt-in structured JSON access log (`access_log`):** Global `access_log off | stdout | stderr` (JSON: `"access_log": "off"|"stdout"|"stderr"`, default `off`), plus per-site and per-route `access_log on | off` overrides (e.g., disable logging on a secret path inside `handle /secret/* { access_log off; ... }`). When `off`, Raddy skips timestamps and log formatting completely (zero hot-path overhead). When enabled, completed HTTP/HTTPS requests emit compact escaped JSON lines (`ts`, `client_ip`, `method`, `host`, `path`, `status`, `duration_ms`, `proto`) via a bounded non-blocking background writer so a slow log pipe never stalls request handling.

### Native WAF (`waf` and `coraza_waf`)

Raddy includes a native linear-time Rust WAF engine compiled into per-target DFA `RegexSet`s (guaranteed `O(n)` matching, ReDoS-proof) with **zero hot-path overhead when unused**—sites without `waf`/`coraza_waf` stay on the static and `http1_proxy_fast` fast paths.

- **Built-in OWASP preset (`preset owasp` / `load_owasp_crs`):** 22 curated low-false-positive rules across `protocol`, `lfi`, `rce`, `sqli`, `xss`, and `scanner` with cross-phase anomaly scoring (`anomaly_threshold`, default `5`).
- **Modes, exclusions & body inspection:** `mode on | detect | off` (`detect` logs and increments `raddy_waf_detected_total` without blocking), `status <400..599>` (default `403`, routed through `handle_errors 403/413`), `inspect_body on | off` (JSON/form/text/XML/multipart up to `max_body_bytes`, default `128 KiB`, replaying clean bodies byte-for-byte to upstream and automatically bypassing WebSocket upgrades, `application/grpc`, and binary streams), `body_limit_action process_partial | reject | skip` (default `process_partial`, which inspects the first `max_body_bytes` prefix and safely streams the remainder when clean), `exclude_path` (dot-segment traversal safe), `exclude_rule`, `exclude_category`, `exclude_ip`, custom `rule <id> { target ...; regex ...; action deny|log|pass; score ...; status ...; msg ... }`, and external `rules_file` (automatically protected from `file_server` and reloaded on `SIGUSR1`). Blocked requests increment `raddy_waf_blocked_total`.
- **Drop-in `coraza_waf` Caddyfile shim:** Accepts `{ order coraza_waf first }` and `coraza_waf { load_owasp_crs; directives `...`; include <path> }` supporting common SecLang directives (`SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyLimit`, `SecRequestBodyLimitAction`, `SecRuleRemoveById`, `Include`, and `SecRule`).

```caddyfile
{
    order coraza_waf first
}

app.example.com {
    waf {
        mode on
        preset owasp
        anomaly_threshold 5
        inspect_body on
        max_body_bytes 131072
        body_limit_action process_partial
        exclude_path /xhttp/* /ws/*
        exclude_ip 127.0.0.1/32
    }
    reverse_proxy unix//run/app/http.sock
}
```

## Operating Raddy

On HTTPS termination listeners, connections closed before TLS completes, invalid TLS record types, and handshake timeouts are logged individually at `debug` level. At `info` level, a nonempty `TLS handshake summary` reports counts per listener every minute (and on configuration drain). Other handshake failures and post-handshake decryption errors are logged as rate-limited warnings. No client IP or SNI is included in the summary.

- **Multiple HTTPS ports:** Raddy supports multiple HTTPS ports with independent bind addresses, SNI certificates, and HTTP routes. For example, `*.example.com` and `https://*.example.com:9443` with `bind 127.0.0.1` in the latter block use independent handlers. An exact `tls://pass.example.com:443` passthrough route affects only port 443. JSON HTTPS sites can set `listen` to an `IP:port`, defaulting to `https_addr`. Duplicate host patterns are rejected on the same endpoint, not across ports. One bind address per HTTPS port and one plain HTTP listener are supported. Automatic HTTP redirects only target sites on the configured default HTTPS endpoint; a secondary-only host is not redirected to a private port.
- **Static serving:** In Caddyfile syntax, `root` sets a directory but does not serve it on its own—add `file_server`. In the JSON site format, `root` enables static serving directly.
- **Global `request_timeout`:** Default `response_header_timeout` (`60s`) limiting the wait for origin response headers while upload progress is idle. An active upload can take longer than this setting, and an idle timeout before origin headers produces `504`. Once response headers arrive, streaming bodies have **no idle timeout** by default unless a route explicitly configures `stream_idle_timeout`.
- **Zero-downtime `SIGUSR1` reload:** On Unix, send `SIGUSR1` to reload configuration and imported files (`docker compose kill -s SIGUSR1 raddy`). If validation, certificate provisioning, or port binding fails, the old configuration stays active. In-flight TLS handshakes, active HTTP requests, and established TCP, TLS passthrough, and WebSocket tunnels are preserved across reload.
- **Graceful shutdown, `systemd` (`Type=notify`), and `SIGUSR2` binary upgrade:** On `SIGTERM` or `SIGINT`, Raddy notifies systemd (`STOPPING=1`), flips `GET /readyz` to `503 Service Unavailable` (`draining\n`), stops accepting new connections, and gives active traffic up to 30 seconds (`run --grace-period-secs`) to finish; a second signal exits immediately. `deploy/raddy.service` runs under unprivileged `User=raddy` (`CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `RuntimeDirectory=raddy`, `Type=notify` with `READY=1`/`RELOADING=1`/`MAINPID=`). Sending `SIGUSR2` spawns the replacement binary (`upgrade_binary` or `argv[0]`) with inherited listener file descriptors, sends HTTP/2 `GOAWAY`, and drains old connections seamlessly.
- **Connection limits:** The global `max_connections` option limits total accepted client TCP connections across ports (`0` disables the limit), and `max_connections_per_ip` caps concurrent connections per client IP (`0` disables it). Neither limits HTTP/2 streams or accounts for upstream file descriptors. Set host file-descriptor limits and load-test with your expected workload.
- **Static file cache:** Static files support conditional requests (`ETag`, `Last-Modified`) and single byte ranges (`206`, `416`, `If-Range`). On Unix, cached entries can hold file bodies up to 128 KiB (default 1,024 entries, 64 MiB global body cap, 30-second TTL) with a process-wide file-descriptor budget; larger files stream via zero-copy `sendfile` on HTTP/1.1 or semaphore-bounded `pread` chunks on HTTP/2. Set `static_cache_ttl 0s` in the global block to reopen paths on every request.
- **HTTP header limits & transport resilience blocks:** Inbound HTTP/1.1 enforces `max_header_size` (default `64 KiB`) and at most `256` request headers (`64` on the `http1_proxy_fast` fast path, delegating `65..=256` to Hyper); outbound HTTP/1.1 upstream responses accept up to `1024` headers. Advanced anti-censorship and edge blocks—global/site `xhttp_resumption` (resumable XHTTP ring buffers & ordered `packet-up`/`stream-up`), `client_reports` (HMAC-signed ASN telemetry), `packet_shaping` (initial TLS record sizing/pacing), `mesh` (signed front-to-exit `h2c` transit), `drr` (Deficit Round Robin scheduler), `probe_detector` (SNI-pair & path-enumeration masking), L4 `bridge_probe` (`rustls_ferrum_aligned` / `external_ferrum`), `core_health` + `s3_decoy` (stateless S3 `403` decoy), and multi-certificate `tls` blocks—are also supported in both Caddyfile and JSON formats.
- **Security:** Keep production configuration, tokens, certificates, and ACME storage outside your static file root. Without a trusted `proxy_protocol_accept` listener or matching `trusted_proxies` entry, Raddy overwrites `X-Forwarded-For` with the immediate socket peer (and strips configured `client_ip_headers` when `trusted_proxies` is set) rather than trusting client-supplied chains. All referenced CIDR files (`trusted_proxies_file`, `remote_ip_file`, `client_ip_file`) and external WAF rule files (`rules_file`, SecLang `Include`) are automatically blocked from static file serving.

Linux builds use jemalloc with `background_thread:true,narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:0` to release unused pages after bursts of connections. Set `_RJEM_MALLOC_CONF` in the process or container environment to override these settings at startup (for example, `_RJEM_MALLOC_CONF=confirm_conf:true` logs the effective startup options).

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

Raddy supports common Caddyfile directives including `respond`, `reverse_proxy`, `root`, `file_server`, `handle`, `handle_path`, `route`, `rewrite`, `try_files`, `header`, `handle_errors`, `rate_limit`, `waf`, `coraza_waf`, `tls internal`, and `import`, as well as `tls://`, `tcp://`, `udp://`, `quic://`, and `layer4` blocks, and native Cloudflare and HostUp DNS-01 providers, but full Caddy parity is not guaranteed. Unsupported directives are rejected at configuration time. There is no Caddy admin API, plugin loading, HTTP/3 termination (Layer 4 `quic://` SNI passthrough is supported), `file_server browse`, or ACME TLS-ALPN-01. WebSocket upgrades use HTTP/1.1; extended `CONNECT` over HTTP/2 (RFC 8441) is not supported. See the [detailed compatibility notes (Russian)](CONFIGURATION.ru.md#границы-совместимости).
