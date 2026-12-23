# Raddy

Raddy is a high-performance Rust reverse proxy, static file server, and Layer 4 TCP/TLS/UDP/QUIC router. Serve sites over automatic HTTPS, proxy HTTP/1.1, WebSocket, and `h2c` (gRPC, Xray & Ferrum XHTTP) backends over TCP or Unix domain sockets, route UDP/QUIC SNI streams and `:start-end` port ranges, or share port `443` between HTTPS termination, Layer 4 TLS termination (`tls_terminate`), SNI TLS passthrough (Xray REALITY), QUIC SNI passthrough, and raw TCP/UDP.

[Русский](README.ru.md) · [Configuration](docs/CONFIGURATION.md) · [Benchmarks](docs/BENCHMARKS.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/raddyserver/raddy/releases) · [Control Plane (`raddy-panel`)](https://github.com/raddyserver/panel) · [Node Agent (`raddy-agent`)](https://github.com/raddyserver/agent)

## Highlights

- **Faster than nginx and HAProxy across static, HTTP/HTTPS proxy, Unix-socket, and Layer 4 workloads** (1 physical CPU core, Linux amd64 `c2d-standard-4`, fair default TLS session tickets):
  - **HTTP static (1 KiB):** `119,302 RPS` (`2.45×` nginx) · **HTTPS static:** `83,892 RPS` (`2.07×` nginx) · **HTTP/2 static (64 KiB, 2-VM):** `18,695 RPS` / `1,167.4 MiB/s` (`1.72×` nginx)
  - **HTTP reverse proxy:** `+21.2%` vs nginx & `+6.7%` vs HAProxy (`32,028 RPS` 1-VM; `51,517 RPS` 2-VM, `#1` of 6 proxies)
  - **HTTPS reverse proxy:** `+44.1%` vs nginx & `+8.1%` vs HAProxy (`26,266 RPS` 1-VM; `44,408 RPS` 2-VM) · **64 KiB HTTPS GET / POST (2-VM):** `827.2 MiB/s` (`1.68×` HAProxy) / `719.3 MiB/s` (`+33.9%` vs HAProxy) · **HTTPS reconnect (2-VM):** `4,008 RPS` (`2.07×` fair-ticket nginx)
  - **Xray & Ferrum XHTTP (`h2c+unix//`, 2-VM):** `420.0–491.6 MiB/s` on Xray `26.11.9` (`+38%–44%` vs `keepalive`-pooled `nginx grpc_pass`, `0` vs `1,862` churn errors) and `876.4 MiB/s` on Ferrum `0.29.0` · **Layer 4 TLS termination:** `54,811 RPS` / `1,010.2–1,121.6 MiB/s` (`+24.1%` vs HAProxy)
  - **Bulk Layer 4 TCP (Linux `splice(2)`):** `1,163.5 MiB/s` (10 Gbps NIC line rate at `0.20s` CPU — `4.25×` less CPU than HAProxy; `6,545.8 MiB/s` loopback)
  - **WebSocket memory:** `133.0 MiB` at `10,000` open WSS tunnels and `234.1 → 31.0 MiB` at `20,000` tunnels (`~10 KiB/tunnel`, `12 → 40,012 → 12` FDs)
- **Automatic HTTPS & Layer 4 ACME, `tls internal` local CA & multi-cert TLS:** Zero-config **ACME HTTP-01** (no DNS token needed) and native **Cloudflare DNS-01** / **HostUp API v2 DNS-01** (`acme_dns hostup` / `tls { dns hostup }`) across **both** HTTPS sites and Layer 4 `tls_terminate` streams (`tls acme` / `tls <email>` / `tls { dns ... }` with live zero-drop hot renewal), Caddy-style **`tls internal`** 2-tier ECDSA P-256 local CA (domains, wildcards, IP literals, catchall on-demand SNI, and L4 `tls_terminate`), and multiple `tls <cert> <key>` certificates per site or Layer 4 listener with exact/wildcard SAN selection.
- **Shared-port Layer 4 (TCP/TLS/UDP/QUIC), port ranges, nginx wire parity & source-IP routing:** Co-locate HTTPS, Layer 4 TLS termination (`tls_terminate` with `tls_alpn`), SNI TLS passthrough (Xray REALITY), raw TCP on `:443/tcp`, and RFC 9000 QUIC v1/v2 SNI passthrough (`quic://`, including multi-packet post-quantum ML-KEM ClientHello reassembly) + raw `udp://` on `:443/udp`; bind `:start-end` port ranges (`<= 1,024` ports with 1:1 upstream port offset or `{port}`); enable full byte-level **nginx wire parity** (`profile nginx-1.28-openssl-3`); route by `O(log N)` CIDR sets (`remote_ip` / `client_ip`), right-to-left `trusted_proxies`, and PROXY protocol v1/v2 (`from_trusted`).
- **Resilient tunnels, anti-censorship & zero-downtime ops:** Unix domain socket upstreams across HTTP/1.1, WebSocket, `h2c`, and Layer 4; resumable XHTTP sessions (`xhttp_resumption`), active RU bridge probes (`bridge_probe`), signed front-to-exit `h2c` `mesh`, stateless `s3_decoy`, `probe_detector`, `packet_shaping`, and `TCP_INFO` `blocking_telemetry`; pre-send streaming `h2c`/HTTP failover; `SIGUSR1` hot reload; and `Type=notify` `systemd` + `SIGUSR2` zero-downtime binary upgrades.
- **Built-in observability, WAF & rate limiting:** Default Unix-socket Prometheus (`0.0.4`) + JSON `/metrics`, `/healthz`, and `/readyz` (`$RUNTIME_DIRECTORY/metrics.sock` `0660`, lock-free per-site HTTP/HTTPS & per-L4-stream telemetry with latency histograms, `raddy_http_bytes_{in,out}_total`, `raddy_build_info`, `raddy_cert_expiry_seconds`, `raddy_waf_*_total`), native linear-time Rust **WAF** (`waf` & `coraza_waf` SecLang shim with 22-rule OWASP preset and `process_partial` streaming body inspection), `O(1)` multi-zone `rate_limit`, and `max_connections_per_ip`.

## Try it locally

Create a `Raddyfile` in an empty directory:

```caddyfile
:8080 {
    respond "Hello from Raddy"
}
```

Run it with Docker (`raddyserver/raddy:v0.6.0-rc.17` on Docker Hub or `ghcr.io/raddyserver/raddy:v0.6.0-rc.17` on GHCR, or `:latest` for the newest stable release):

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount type=bind,src="$PWD/Raddyfile",dst=/etc/raddy/Raddyfile,readonly \
  ghcr.io/raddyserver/raddy:v0.6.0-rc.17
```

Open `http://127.0.0.1:8080/`. No domain or DNS token is needed for this example. For production Linux deployments with persistent certificates or `systemd` (`deploy/raddy.service`), see [Docker Compose (Linux host networking)](docs/CONFIGURATION.md#docker-compose-linux-host-networking).

## Fleet Management Ecosystem

Manage multi-node Raddy fleets with zero-root mTLS orchestration:

- **[`raddyserver/panel`](https://github.com/raddyserver/panel)** — Centralized web control plane & REST API (PostgreSQL 17, write-only ChaCha20-Poly1305 encrypted secrets, automated mTLS PKI, Raddyfile/JSON `{{var}}` profile templates, managed TLS/WAF/CIDR files, live configuration drift diffs, and 1-click fleet sync).
- **[`raddyserver/agent`](https://github.com/raddyserver/agent)** — Lightweight unprivileged mTLS node agent (`User=raddy`, Docker Compose & `systemd`) providing pre-flight `raddy validate`, atomic `RENAME_EXCHANGE` file swaps, `SIGUSR1` reload verification over `metrics.sock`, and automatic rollback.

## Where to go next

- [Automatic HTTPS without a DNS token (ACME HTTP-01)](docs/CONFIGURATION.md#automatic-https-http-01) · [Local CA (`tls internal`)](docs/CONFIGURATION.md#internal-ca-tls-internal)
- [Automatic HTTPS & wildcards with Cloudflare DNS-01](docs/CONFIGURATION.md#cloudflare-dns-01) · [HostUp DNS-01](docs/CONFIGURATION.md#hostup-dns-01)
- [HTTP routing, WebSocket, `h2c`, Layer 4 `tls_terminate` / passthrough, and PROXY protocol](docs/CONFIGURATION.md#routing-tls-passthrough-and-proxy-protocol)
- [Unix domain sockets, source-IP CIDR routing, Cloudflare `trusted_proxies`, and HTTP/2 tuning](docs/CONFIGURATION.md#unix-domain-socket-upstreams)
- [Prometheus/JSON metrics (`/metrics`, `/readyz`), `max_connections_per_ip`, multi-zone `rate_limit`, and `access_log`](docs/CONFIGURATION.md#observability-rate-limiting-and-per-ip-protection) · [Native WAF (`waf` / `coraza_waf`)](docs/CONFIGURATION.md#native-waf-waf-and-coraza_waf)
- [Release progression: HTTP throughput and 20,000-tunnel WSS memory](docs/BENCHMARKS.releases.md)
- Compare Raddy, nginx, HAProxy, Caddy, Traefik, and Pingap: [HTTP/HTTPS reverse proxy & Xray/Ferrum](docs/BENCHMARKS.proxy.md) · [TCP, TLS passthrough & L4 TLS termination](docs/BENCHMARKS.layer4.md) · [Native static files](docs/BENCHMARKS.md)

Raddy reads a subset of Caddyfile syntax and JSON; it is [not a drop-in replacement for Caddy](docs/CONFIGURATION.md#compatibility).

[Apache-2.0](LICENSE) · [Changelog](CHANGELOG.md) · [Security reporting](SECURITY.md)
