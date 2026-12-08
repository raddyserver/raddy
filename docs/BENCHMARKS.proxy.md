# HTTP and HTTPS reverse proxy benchmarks

[Home](../README.md) · [v0.5.1 vs v0.5.2: HTTP and WSS memory](BENCHMARKS.releases.md) · [Native static file benchmarks](BENCHMARKS.md) · [TCP and TLS passthrough](BENCHMARKS.layer4.md) · [Raw results](benchmarks/http-relay-results.jsonl)

All HTTP proxies in this suite use the same origin. Native file serving is measured separately because Traefik and HAProxy are not general-purpose static file servers.

![HTTP and HTTPS reverse proxy throughput for six proxies](benchmarks/http-relay-throughput.svg)

![HTTP and HTTPS reverse proxy p99 response latency for six proxies](benchmarks/http-relay-latency-p99.svg)

Each panel starts at zero and has its own scale. Compare bar lengths within a panel, not across workloads.

Pingap 0.17.0 (Linux amd64, OpenSSL) was measured separately on 2026-12-08 with kernel 6.12.118, one proxy CPU, 32 connections and the same three eight-second runs per workload. Earlier columns retain their original versions and measurements. [Pingap raw data](benchmarks/pingap-proxy.jsonl)

| Workload | Raddy | Caddy | nginx | Traefik | HAProxy | Pingap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP GET, keep-alive | 74,604 · 0.64 ms | 20,222 · 5.16 ms | 100,659 · 0.45 ms | 24,776 · 6.51 ms | 106,881 · 0.44 ms | 47,129 · 1.06 ms |
| HTTPS GET, keep-alive | 43,222 · 1.08 ms | 17,829 · 5.73 ms | 67,564 · 0.74 ms | 22,009 · 6.86 ms | 68,300 · 0.68 ms | 35,184 · 1.42 ms |
| HTTPS GET, new connection per request | 2,775 · 4.57 ms | 2,308 · 14.35 ms | 1,762 · 8.17 ms | 2,380 · 14.49 ms | 2,288 · 8.77 ms | 2,471 · 9.59 ms |
| HTTPS POST, keep-alive | 32,789 · 2.65 ms | 15,301 · 6.01 ms | 37,874 · 2.98 ms | 20,391 · 6.21 ms | 37,799 · 2.33 ms | 30,149 · 1.97 ms |

Cells show median requests per second and median run p99 latency. `wrk` reported no errors in all 72 runs. HAProxy led throughput for keep-alive GET. nginx and HAProxy were within 0.2% of each other for POST. Raddy led throughput on HTTPS reconnect and had the lowest p99 in that case.

The [previous five-proxy run with v0.5.1](https://github.com/rawtls/raddy/blob/v0.5.2/docs/BENCHMARKS.proxy.md) remains available. For a comparison of the two releases under identical conditions on the same day, see [HTTP performance and WSS memory](BENCHMARKS.releases.md).

## Method

- Measured on 2026-12-08 with Raddy `v0.5.2` (Linux amd64 release), Pingap `0.17.0` (official Linux amd64 OpenSSL binary, SHA-256 `619c1e0fa164084ccd380fcb3461afed1dca6e7b58f7b7cf2fbdec0f21287d6a`), Caddy `2.10.2`, nginx `1.26.3-3+deb13u12`, Traefik `3.7.19`, and HAProxy `3.0.11-1+deb13u5`. Raddy and Traefik archives were verified against release SHA-256 checksums; nginx and HAProxy were extracted from Debian packages without installation.
- Debian 13 x86_64, Linux `6.12.118+deb13-cloud-amd64`, QEMU with four vCPUs. The proxy, `wrk` (`4.1.0-4+b1`), and backend were pinned to separate vCPUs. nginx and HAProxy used one worker thread; Caddy and Traefik used `GOMAXPROCS=1`, and Raddy used `TOKIO_WORKER_THREADS=1`.
- HTTP/1.1 on loopback, 32 connections, three eight-second runs per case after a two-second warm-up. The GET backend was a separate nginx instance serving a 1 KiB file; the POST backend was a Python HTTP/1.1 server echoing a 1 KiB body. Access logs and compression were off. None of the proxies served the file directly in this suite.
- HTTPS terminated at the proxy with the same ECDSA P-256 certificate. nginx, Caddy, Traefik, and HAProxy were set to TLS 1.3; Raddy used its defaults. nginx session tickets and session cache were disabled; the other proxies used their defaults. The reconnect test sends `Connection: close` on each request. Its throughput includes connection setup; `wrk` p99 does not measure the full TCP/TLS handshake.

These are results for the full request path in a single-CPU loopback test. The backend and load generator can limit performance. This does not measure real VLESS/XHTTP sessions, HTTP/2, or large transfers.

## Reproduce it

Use Python 3, OpenSSL, `taskset`, `wrk`, and the six proxies on Linux with at least three available CPUs. Build Raddy with `cargo build --locked --release` or use the published binary.

```sh
mkdir -p target/benchmark-charts
python3 tests/benchmark.py target/release/raddy --http-relay \
  --pingap /path/to/pingap --caddy /usr/bin/caddy --nginx /usr/sbin/nginx \
  --traefik /usr/bin/traefik --haproxy /usr/sbin/haproxy \
  > target/http-relay-results.jsonl
python3 tests/benchmark_charts.py target/http-relay-results.jsonl target/benchmark-charts
```
