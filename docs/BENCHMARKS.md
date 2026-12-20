# Raddy, Caddy, nginx and Pingap benchmarks

[Home](../README.md) · [Release progression & 20k WSS memory](BENCHMARKS.releases.md) · [HTTP reverse proxy comparison](BENCHMARKS.proxy.md) · [TCP, TLS passthrough & L4 TLS termination](BENCHMARKS.layer4.md) · [Raw results](benchmarks/results.jsonl) · [Benchmark script](../tests/benchmark.py)

![Median throughput in requests per second for Raddy, Caddy, nginx and Pingap across four workloads](benchmarks/throughput.svg)

![Median p99 response latency in milliseconds for Raddy, Caddy, nginx and Pingap across four workloads](benchmarks/latency-p99.svg)

Each panel starts at zero and has its own scale. Compare bar lengths within a panel, not across workloads. The labels show absolute values.

All four servers were measured together on 2026-12-20 on the same dedicated GCE `c2d-standard-4` host (`AMD EPYC 7B13` Milan, Debian 13.8 `6.12.121+deb13-cloud-amd64`, one dedicated physical core per proxy with its SMT sibling idle, 32 connections, three eight-second runs per workload, fair default TLS session tickets enabled on all servers).

| Workload | Raddy `v0.6.0-rc.13` | Caddy `2.11.9` | nginx `1.26.3` | Pingap `0.17.0` |
| --- | ---: | ---: | ---: | ---: |
| HTTP static file | 119,302 · 0.28 ms | 14,736 · 6.29 ms | 48,791 · 0.69 ms | 14,186 · 4.30 ms |
| HTTPS static, keep-alive | 83,892 · 0.40 ms | 13,426 · 6.98 ms | 40,521 · 0.83 ms | 11,998 · 5.11 ms |
| HTTPS static, new connections | 2,150 · 6.07 ms | 2,077 · 10.88 ms | 1,959 · 4.40 ms | 1,968 · 7.12 ms |
| HTTPS reverse proxy, POST | 9,445 · 10.53 ms | 5,798 · 11.11 ms | 9,953 · 11.43 ms | 8,378 · 4.32 ms |

Each cell shows median requests per second and median p99 response latency across runs. `wrk` reported **zero errors** across every run (including the extra Raddy PROXY v1 verification series). Raddy `v0.6.0-rc.13` leads HTTP static (**2.45×** nginx, **8.10×** Caddy, **8.41×** Pingap), HTTPS static keep-alive (**2.07×** nginx, **6.25×** Caddy, **6.99×** Pingap), and HTTPS reconnect (**+9.7%** over fair-ticket nginx on 1-VM; **2.00×** fair-ticket nginx at `3,996` vs `2,002 RPS` over a real 2-VM 10 Gbps NIC).

### Collocated 2-VM network static & HTTP/2 highlights (`2× c2d-standard-4`, `c=64`, 10 Gbps NIC)

When the load generator runs on a separate collocated `c2d-standard-4` VM (`0.048 ms` min RTT, `9.60 Gbps` `iperf3` baseline, 1 proxy worker pinned to Physical Core 0):

- **HTTP/2 static (`64 KiB`):** Raddy saturates the 10 Gbps NIC at **18,695 RPS (`1,167.4 MiB/s`, `36.2 MiB` RSS, `7` threads)** — **1.72×** nginx (`10,852 RPS` / `680.2 MiB/s`), **4.25×** Caddy (`4,402 RPS`), and **9.16×** Pingap (`2,041 RPS`), and **+119.2%** faster than Raddy `v0.5.0` (`8,527 RPS`).
- **HTTP/2 static (`1 KiB`):** **77,056 RPS** (**1.47×** nginx `52,422 RPS`, **7.12×** Pingap `10,829 RPS`).
- **HTTPS HTTP/1.1 static (`1 KiB` keep-alive / reconnect):** **66,513 RPS** (**1.83×** nginx `36,361 RPS`) and **3,996 RPS** reconnect (**2.00×** fair-ticket nginx `2,002 RPS`).

## How it was measured

- Raddy `v0.6.0-rc.13` (Linux amd64 release build), Pingap `0.17.0` (official Linux amd64 OpenSSL binary), Caddy `2.11.9`, nginx `1.26.3`, and `wrk` (`4.1.0-4+b1`).
- Debian 13.8 x86_64 (`6.12.121+deb13-cloud-amd64`), GCE `c2d-standard-4` (`AMD EPYC 7B13`, 2 physical cores / 4 vCPUs, 16 GiB RAM). `tests/benchmark.py` orders CPUs by distinct physical `core_id` first (`/sys/devices/system/cpu/cpu*/topology/core_id`) so the server under test, load generator, and echo backend run on isolated physical cores where available (`worker_processes 1` for nginx, `GOMAXPROCS=1` for Caddy, `TOKIO_WORKER_THREADS=1` for Raddy).
- HTTP/1.1 over loopback, 32 connections, three eight-second runs after two seconds of warm-up per run. The static file and POST body were each 1 KiB. Access logging and response compression were off. nginx used `sendfile on` for static files.
- All servers used the same ECDSA P-256 certificate and their default TLS session ticket / cache settings (`tests/benchmark.py` only disables nginx tickets when nginx acts as the shared TLS origin in `--layer4` passthrough mode). Caddy and nginx listeners were set to TLS 1.3; Raddy used its default TLS settings. The reconnect workload sends `Connection: close` on every request; throughput includes connection setup, while `wrk` p99 measures HTTP request-to-response time rather than the full TCP/TLS handshake.
- The 1-VM POST test uses a single-CPU Python HTTP/1.1 echo backend (with buffering disabled for nginx and immediate flushing for Caddy), which saturates first while parsing forwarded `X-Forwarded-*` headers; see the 2-VM Go-origin `64 KiB` HTTPS POST comparison in [HTTP reverse proxy benchmarks](BENCHMARKS.proxy.md) where Raddy leads all six proxies at **11,486 RPS (`719.3 MiB/s`)**.

## Reproduce it

On Linux with at least three available CPUs, install Python 3, OpenSSL, `taskset`, `wrk`, Caddy, nginx and Pingap. Use a released Raddy binary or build one with `cargo build --locked --release`.

```sh
mkdir -p target/benchmark-charts
python3 tests/benchmark.py target/release/raddy \
  --pingap /path/to/pingap --caddy /usr/local/bin/caddy --nginx /usr/sbin/nginx \
  > target/benchmark-results.jsonl
python3 tests/benchmark_charts.py target/benchmark-results.jsonl target/benchmark-charts
```

Use `--case tls-keepalive` for a shorter single-workload run, or `--baseline /path/to/older/raddy` to include another Raddy build. The chart generator requires all four comparison workloads and refuses to chart a run with errors.
