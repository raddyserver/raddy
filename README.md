# Raddy

Raddy is a high-performance Rust reverse proxy, static file server, and Layer 4 TCP/TLS router. Use it to serve sites over automatic HTTPS, proxy HTTP/1.1, WebSocket, and `h2c` (gRPC/XHTTP) backends, or share port `443` between HTTPS termination, SNI TLS passthrough, and raw TCP.

[Русский](README.ru.md) · [Configuration](docs/CONFIGURATION.md) · [Benchmarks](docs/BENCHMARKS.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/rawtls/raddy/releases)

## Highlights

- **Faster than nginx on HTTP, HTTPS, and static workloads** (`v0.5.3`, 1 CPU, Linux amd64):
  - **HTTP static (1 KiB):** `326,060 RPS` (`2.42×` nginx) · **HTTPS static:** `157,513 RPS` (`+70.6%` vs nginx)
  - **HTTP reverse proxy:** `119,693 RPS` (`+18.9%` vs nginx, `+12.0%` vs HAProxy)
  - **HTTPS reverse proxy:** `94,272 RPS` (`+39.5%` vs nginx, `+38.0%` vs HAProxy) · **HTTPS reconnect:** `2,842 RPS` (`+61.3%` vs nginx)
  - **WebSocket memory:** `136.0 MiB` at 10,000 open WSS tunnels and `234.0 → 33.2 MiB` at 20,000 tunnels (`~10 KiB/tunnel`, `-58.3%` vs `v0.5.2`)
- **Automatic HTTPS out of the box:** Zero-config **ACME HTTP-01** (no Cloudflare token needed) plus **Cloudflare DNS-01** (including wildcard certificates, two-phase TXT publication, and authoritative NS propagation checks).
- **Shared-port Layer 4 & HTTPS:** Terminate HTTPS, route SNI TLS passthrough (e.g., Xray REALITY), and forward raw TCP on the same port, with PROXY protocol v1/v2 (strict or mixed `from_trusted`), multi-backend `proxy { to ... }` with round-robin and failover, and TTL-cached DNS (`0` extra lookups after warm-up).
- **Modern proxy transports & zero-downtime ops:** Single-task HTTP/1.1 reverse proxy fast path, multi-connection `h2c://` pooling for gRPC/XHTTP, zero-heap-when-idle WebSocket relay (`WsRelay`), and `SIGUSR1` hot reload that preserves in-flight handshakes and established tunnels.

## Try it locally

Create a `Raddyfile` in an empty directory:

```caddyfile
:8080 {
    respond "Hello from Raddy"
}
```

Run it with Docker (`ghcr.io/rawtls/raddy:v0.5.3`, or `:latest` for the newest stable release):

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount type=bind,src="$PWD/Raddyfile",dst=/etc/raddy/Raddyfile,readonly \
  ghcr.io/rawtls/raddy:v0.5.3
```

Open `http://127.0.0.1:8080/`. No domain or Cloudflare token is needed for this example. For production Linux deployments with persistent certificates and log rotation, see [Docker Compose (Linux host networking)](docs/CONFIGURATION.md#docker-compose-linux-host-networking).

## Where to go next

- [Automatic HTTPS without a Cloudflare token (ACME HTTP-01)](docs/CONFIGURATION.md#automatic-https-http-01)
- [Automatic HTTPS & wildcards with Cloudflare DNS-01](docs/CONFIGURATION.md#cloudflare-dns-01)
- [HTTP routing, WebSocket, `h2c`, TLS passthrough, and PROXY protocol](docs/CONFIGURATION.md#routing-tls-passthrough-and-proxy-protocol)
- [Compare stable releases: `v0.5.1` → `v0.5.2` → `v0.5.3` throughput and 20,000-tunnel WSS memory](docs/BENCHMARKS.releases.md)
- Compare Raddy, nginx, HAProxy, Caddy, Traefik, and Pingap: [HTTP/HTTPS reverse proxy](docs/BENCHMARKS.proxy.md) · [TCP/TLS passthrough](docs/BENCHMARKS.layer4.md) · [Native static files](docs/BENCHMARKS.md)

Raddy reads a subset of Caddyfile syntax and JSON; it is [not a drop-in replacement for Caddy](docs/CONFIGURATION.md#compatibility).

[Apache-2.0](LICENSE) · [Changelog](CHANGELOG.md) · [Security reporting](SECURITY.md)
