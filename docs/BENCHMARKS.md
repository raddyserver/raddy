# Raddy, Caddy, nginx and Pingap benchmarks

[Home](../README.md) · [v0.5.1 vs v0.5.2 vs v0.5.3: HTTP and WSS memory](BENCHMARKS.releases.md) · [HTTP reverse proxy comparison](BENCHMARKS.proxy.md) · [TCP and TLS passthrough](BENCHMARKS.layer4.md) · [Raw results](benchmarks/results.jsonl) · [Benchmark script](../tests/benchmark.py)

![Median throughput in requests per second for Raddy, Caddy, nginx and Pingap across four workloads](benchmarks/throughput.svg)

![Median p99 response latency in milliseconds for Raddy, Caddy, nginx and Pingap across four workloads](benchmarks/latency-p99.svg)

Each panel starts at zero and has its own scale. Compare bar lengths within a panel, not across workloads. The labels show absolute values.

Raddy `v0.5.3` was measured on 2026-12-13 on the same host (`6.12.118+deb13-cloud-amd64`, one proxy CPU, 32 connections, three eight-second runs per workload). Pingap `0.17.0` (Linux amd64, OpenSSL) was measured separately on 2026-12-08 with the same settings ([Pingap raw data](benchmarks/pingap-native.jsonl)). Caddy and nginx retain their original baseline measurements.

| Workload | Raddy `v0.5.3` | Caddy | nginx | Pingap |
| --- | ---: | ---: | ---: | ---: |
| HTTP static file | 326,060 · 0.12 ms | 36,207 · 3.98 ms | 134,742 · 0.30 ms | 32,730 · 2.06 ms |
| HTTPS static, keep-alive | 157,513 · 0.24 ms | 30,835 · 4.62 ms | 92,306 · 0.47 ms | 25,821 · 2.62 ms |
| HTTPS static, new connections | 2,855 · 5.21 ms | 2,495 · 12.40 ms | 1,779 · 5.81 ms | 2,431 · 10.51 ms |
| HTTPS reverse proxy, POST | 32,155 · 2.64 ms | 15,281 · 6.22 ms | 37,754 · 3.12 ms | 29,210 · 1.89 ms |

Each cell shows requests per second and p99 response latency (both are medians across runs). `wrk` reported no errors across all measured runs or the three extra PROXY v1 runs. Raddy `v0.5.3` leads HTTP static (**2.42×** nginx), HTTPS static keep-alive (**1.71×** nginx, up from 70,341 RPS in v0.3.0), and HTTPS reconnect (**1.60×** nginx).

## How it was measured

- Raddy `v0.5.3` (Linux amd64 release build, Rust 1.94.0), Pingap `0.17.0` (official Linux amd64 OpenSSL binary, SHA-256 `619c1e0fa164084ccd380fcb3461afed1dca6e7b58f7b7cf2fbdec0f21287d6a`), Caddy `2.10.2`, nginx `1.26.3`, and `wrk` from Debian (`4.1.0-4+b1`).
- Debian 13 x86_64 (`6.12.118+deb13-cloud-amd64` for Raddy `v0.5.3` and Pingap; `6.12.101+deb13-cloud-amd64` for the earlier Caddy/nginx baseline), QEMU with four vCPUs. Server, load generator, and echo backend were pinned to separate vCPUs; one worker for nginx, `GOMAXPROCS=1` for Caddy, and `TOKIO_WORKER_THREADS=1` for Raddy.
- HTTP/1.1 over loopback, 32 connections, three eight-second runs after two seconds of warm-up per run. The static file and POST body were each 1 KiB. Access logging and response compression were not enabled. nginx used `sendfile` for static files.
- All servers used the same ECDSA P-256 certificate. Caddy and nginx listeners were restricted to TLS 1.3; Raddy used its default TLS settings (which select ChaCha20-Poly1305 automatically on CPUs without AES-NI + PCLMULQDQ). nginx session tickets and its TLS session cache were disabled; Caddy and Raddy used their defaults. The reconnect workload sends `Connection: close` on every request. Its throughput includes connection setup, but `wrk` p99 does not measure full TCP/TLS setup time. This workload is not an isolated TLS handshake benchmark.
- The POST test used the same HTTP/1.1 Python echo backend, with buffering disabled for nginx and immediate flushing for Caddy. Because Python parses every upstream request header on one CPU, the echo backend limits throughput when proxies add `X-Forwarded-*` headers (Raddy's proxy CPU per request is lower than nginx's; see the Go-origin HTTPS POST benchmark in [release comparisons](BENCHMARKS.releases.md) where Raddy reaches 92,604 RPS). The raw data also includes an extra Raddy-only PROXY v1 run series, which is not included in the charts.

This HTTP/HTTPS suite is a single-CPU, warm-cache microbenchmark. It does not measure bulk file transfers, HTTP/2, QUIC, VLESS/XHTTP, or thousands of long-lived sessions. The separate [Layer 4 suite](BENCHMARKS.layer4.md) covers TCP relay and SNI-routed TLS passthrough.

## Reproduce it

On Linux with at least three available CPUs, install Python 3, OpenSSL, `taskset`, `wrk`, Caddy, nginx and Pingap. Use a released Raddy binary or build one with `cargo build --locked --release`.

```sh
mkdir -p target/benchmark-charts
python3 tests/benchmark.py target/release/raddy \
  --pingap /path/to/pingap --caddy /usr/bin/caddy --nginx /usr/sbin/nginx > target/benchmark-results.jsonl
python3 tests/benchmark_charts.py target/benchmark-results.jsonl target/benchmark-charts
```

Use `--case tls-keepalive` for a shorter, single-workload run, or `--baseline /path/to/older/raddy` to include another Raddy build. The chart generator requires all four comparison workloads and refuses to chart a run with errors.
