# Raddy

Raddy is a high-performance Rust reverse proxy, static file server, and Layer 4 TCP/TLS router. Use it to serve sites over automatic HTTPS, proxy HTTP/1.1, WebSocket, and `h2c` (gRPC/XHTTP) backends, or share port `443` between HTTPS termination, SNI TLS passthrough, and raw TCP.

[Русский](README.ru.md) · [Configuration](docs/CONFIGURATION.md) · [Benchmarks](docs/BENCHMARKS.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/raddyserver/raddy/releases)

## Highlights

- **Faster than nginx on HTTP, HTTPS, static, Unix-socket, and bulk L4 workloads** (1 CPU, Linux amd64):
  - **HTTP static (1 KiB):** `326,060 RPS` (`2.42×` nginx) · **HTTPS static:** `157,513 RPS` (`+70.6%` vs nginx)
  - **HTTP reverse proxy:** `119,693 RPS` (`+18.9%` vs nginx, `+12.0%` vs HAProxy)
  - **HTTPS reverse proxy:** `94,272 RPS` (`+39.5%` vs nginx, `+38.0%` vs HAProxy) · **HTTPS reconnect:** `2,842 RPS` (`+61.3%` vs nginx)
  - **HTTPS HTTP/2 over Unix socket:** `75,734 RPS` (`+58.9%`, `4.8×` lower p99 vs nginx) · **Xray XHTTP (`h2c+unix//`):** `320.6 MiB/s` (`4.71×` nginx `grpc_pass`)
  - **Bulk Layer 4 TCP (Linux `splice(2)`):** `6,545.8 MiB/s` (`2.59×` faster & `5.0×` less CPU than nginx `ngx_stream_module`)
  - **WebSocket memory:** `136.0 MiB` at 10,000 open WSS tunnels and `234.0 → 33.2 MiB` at 20,000 tunnels (`~10 KiB/tunnel`, `-58.3%` vs `v0.5.2`)
- **Automatic HTTPS out of the box:** Zero-config **ACME HTTP-01** (no DNS token needed) plus native **Cloudflare DNS-01** and **HostUp API v2 DNS-01** (`acme_dns hostup` / `tls { dns hostup }`, wildcard certificates, two-phase TXT publication, authoritative NS checks, and mixed-provider sites in one instance).
- **Shared-port Layer 4 & source-IP routing:** Terminate HTTPS, route SNI TLS passthrough (e.g., Xray REALITY), and forward raw TCP on the same port—with `O(log N)` source-IP CIDR routing (`remote_ip` / `client_ip` & reloadable CIDR files), Cloudflare `trusted_proxies` right-to-left anti-spoofing (untrusted `client_ip_headers` stripping, dynamic `header_up`/`header_down` `{client_ip}` placeholders, and `{ servers { ... } }` Caddy v2 alias), PROXY protocol v1/v2 (strict or mixed `from_trusted`), multi-backend `proxy { to ... }` with failover, and TTL-cached DNS.
- **Unix sockets, long-lived tunnels & mobile-friendly HTTP/2:** Unix domain socket upstreams across HTTP/1.1, WebSocket, `h2c` (Xray XHTTP `h2c+unix//`, `transport http { versions h2c 2 }`, and `flush_interval -1`), and Layer 4; Caddy-compatible long-lived tunnel defaults (`stream_idle_timeout off` on HTTP responses, optional Layer 4 `idle_timeout off` backed by TCP `SO_KEEPALIVE`); mobile-friendly HTTP/2 (`h2_keepalive_interval off` / `0s`, `16384` default frame size); zero-heap-when-idle WebSocket relay (`WsRelay`); and `SIGUSR1` hot reload preserving in-flight handshakes and established tunnels.
- **Built-in observability, WAF, rate limiting & failover:** Zero-dependency Prometheus (`0.0.4`) + JSON `/metrics` & `/healthz` (`metrics_addr`, including `raddy_cert_expiry_seconds` and `raddy_waf_*_total`), native linear-time Rust **WAF** (`waf` & `coraza_waf` SecLang shim with curated 22-rule OWASP preset, zero overhead when unused, safe body replay, WebSocket/gRPC bypass), `O(1)` multi-zone sliding-window HTTP `rate_limit` (`ipv4_prefix`/`ipv6_prefix`, custom keys, `jitter`, `429` + `Retry-After`), per-IP connection caps (`max_connections_per_ip`, automatically exempting `trusted_proxies` edge IPs on HTTP/HTTPS), opt-in non-blocking JSON `access_log` (`off` by default), passive failover cooldown (`fail_duration` / `max_fails`), and active Layer 4 TCP/Unix health checks (`health_interval` / `health_timeout`).

## Try it locally

Create a `Raddyfile` in an empty directory:

```caddyfile
:8080 {
    respond "Hello from Raddy"
}
```

Run it with Docker (`ghcr.io/raddyserver/raddy:v0.5.3`, or `:latest` for the newest stable release):

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount type=bind,src="$PWD/Raddyfile",dst=/etc/raddy/Raddyfile,readonly \
  ghcr.io/raddyserver/raddy:v0.5.3
```

Open `http://127.0.0.1:8080/`. No domain or Cloudflare token is needed for this example. For production Linux deployments with persistent certificates and log rotation, see [Docker Compose (Linux host networking)](docs/CONFIGURATION.md#docker-compose-linux-host-networking).

## Where to go next

- [Automatic HTTPS without a Cloudflare token (ACME HTTP-01)](docs/CONFIGURATION.md#automatic-https-http-01)
- [Automatic HTTPS & wildcards with Cloudflare DNS-01](docs/CONFIGURATION.md#cloudflare-dns-01) · [HostUp DNS-01](docs/CONFIGURATION.md#hostup-dns-01)
- [HTTP routing, WebSocket, `h2c`, TLS passthrough, and PROXY protocol](docs/CONFIGURATION.md#routing-tls-passthrough-and-proxy-protocol)
- [Unix domain sockets, source-IP CIDR routing, Cloudflare `trusted_proxies`, and HTTP/2 tuning](docs/CONFIGURATION.md#unix-domain-socket-upstreams)
- [Prometheus/JSON metrics, `max_connections_per_ip`, multi-zone `rate_limit`, and `access_log`](docs/CONFIGURATION.md#observability-rate-limiting-and-per-ip-protection) · [Native WAF (`waf` / `coraza_waf`)](docs/CONFIGURATION.md#native-waf-waf-and-coraza_waf)
- [Compare stable releases: `v0.5.1` → `v0.5.2` → `v0.5.3` throughput and 20,000-tunnel WSS memory](docs/BENCHMARKS.releases.md)
- Compare Raddy, nginx, HAProxy, Caddy, Traefik, and Pingap: [HTTP/HTTPS reverse proxy](docs/BENCHMARKS.proxy.md) · [TCP/TLS passthrough](docs/BENCHMARKS.layer4.md) · [Native static files](docs/BENCHMARKS.md)

Raddy reads a subset of Caddyfile syntax and JSON; it is [not a drop-in replacement for Caddy](docs/CONFIGURATION.md#compatibility).

[Apache-2.0](LICENSE) · [Changelog](CHANGELOG.md) · [Security reporting](SECURITY.md)
