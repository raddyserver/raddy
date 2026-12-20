# HTTP and HTTPS reverse proxy benchmarks

[Home](../README.md) · [Release progression & 20k WSS memory](BENCHMARKS.releases.md) · [Native static file benchmarks](BENCHMARKS.md) · [TCP, TLS passthrough & L4 TLS termination](BENCHMARKS.layer4.md) · [Raw results](benchmarks/http-relay-results.jsonl)

All six HTTP proxies in this suite forward to the same origin. Native file serving is measured separately because Traefik and HAProxy are not general-purpose static file servers.

![HTTP and HTTPS reverse proxy throughput for six proxies](benchmarks/http-relay-throughput.svg)

![HTTP and HTTPS reverse proxy p99 response latency for six proxies](benchmarks/http-relay-latency-p99.svg)

Each panel starts at zero and has its own scale. Compare bar lengths within a panel, not across workloads.

All six proxies were measured together on 2026-12-20 on the same dedicated GCE `c2d-standard-4` host (`AMD EPYC 7B13` Milan, Debian 13.8 `6.12.121+deb13-cloud-amd64`, physical-core-first CPU pinning, 32 connections, three eight-second runs per workload, fair default TLS session tickets enabled on all proxies).

| Workload | Raddy `v0.6.0-rc.13` | Caddy `2.11.9` | nginx `1.26.3` | Traefik `3.8.3` | HAProxy `3.0.11` | Pingap `0.17.0` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP GET, keep-alive | 32,028 · 1.09 ms | 8,580 · 8.73 ms | 26,426 · 1.26 ms | 10,412 · 7.88 ms | 30,021 · 1.27 ms | 14,992 · 2.59 ms |
| HTTPS GET, keep-alive | 26,266 · 1.40 ms | 7,909 · 9.53 ms | 18,230 · 1.86 ms | 9,738 · 8.18 ms | 24,288 · 1.46 ms | 13,040 · 2.91 ms |
| HTTPS GET, new connection per request | 2,139 · 7.13 ms | 2,061 · 12.63 ms | 1,965 · 4.33 ms | 2,011 · 16.08 ms | 1,674 · 10.05 ms | 1,979 · 7.04 ms |
| HTTPS POST, keep-alive | 9,477 · 11.45 ms | 5,767 · 10.55 ms | 9,909 · 12.16 ms | 6,781 · 13.46 ms | 9,407 · 11.53 ms | 8,433 · 4.26 ms |

Cells show median requests per second and median run p99 latency. `wrk` reported **zero errors** across all runs. With its single-task HTTP/1.1 reverse-proxy fast path (`http1_proxy_fast`), warm upstream connection pooling (`http1_pool`), and `64 KiB` full-record TLS 1.3 body framing, Raddy `v0.6.0-rc.13` leads all six proxies on HTTP keep-alive GET (**+21.2%** over nginx, **+6.7%** over HAProxy, **+56.1%** over Raddy `v0.5.0`), HTTPS keep-alive GET (**+44.1%** over nginx, **+8.1%** over HAProxy, **+43.3%** over Raddy `v0.5.0`), and HTTPS reconnect (**+8.9%** over fair-ticket nginx with **−39%** proxy CPU, **+27.8%** over HAProxy), with the lowest p99 latency on both keep-alive GET workloads. On the 1-VM Python-echo POST test, Raddy beats HAProxy, Pingap, Traefik, and Caddy and delivers lower p99 latency than nginx (`11.45 ms` vs `12.16 ms`) while the single-CPU Python echo backend saturates parsing headers.

## Collocated 2-VM network & Xray/Ferrum benchmarks (`2× c2d-standard-4`, 10 Gbps NIC)

To remove single-VM loopback sharing and Python origin bottlenecks, all six proxies were also benchmarked across two collocated GCE `c2d-standard-4` VMs (`0.048 ms` min RTT, `9.60 Gbps` `iperf3` TCP baseline, `c=64`, 1 dedicated physical core `cpu0` for the proxy with SMT sibling `cpu2` idle, Go `stable_load` / `h2` origins):

| 2-VM Workload (`c=64`, 1 proxy CPU) | Raddy `v0.6.0-rc.13` | nginx `1.26.3` | HAProxy `3.0.11` | Caddy `2.11.9` | Traefik `3.8.3` | Pingap `0.17.0` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 GET `1 KiB`, keep-alive | **51,517 RPS · 1.40 ms** | 46,364 · 1.51 ms | 47,877 · 1.61 ms | 10,402 · 13.10 ms | 13,695 · 13.62 ms | 25,507 · 3.51 ms |
| HTTPS H1 GET `1 KiB`, keep-alive | **44,408 RPS · 1.61 ms** | 34,300 · 2.12 ms | 36,328 · 2.11 ms | 8,033 · 16.85 ms | 12,735 · 14.25 ms | 18,755 · 4.81 ms |
| HTTPS H1 GET `1 KiB`, reconnect | **4,008 RPS · 14.16 ms** | 1,932 · 2.67 ms | 1,807 · 19.95 ms | 2,005 · 38.83 ms | 2,163 · 34.42 ms | 1,930 · 27.42 ms |
| HTTPS H1 GET `64 KiB`, keep-alive | **13,191 RPS (`827.2 MiB/s`)** | 400 (`25.1 MiB/s`) | 7,868 (`493.5 MiB/s`) | 4,697 (`294.9 MiB/s`) | — | 7,346 (`460.8 MiB/s`) |
| HTTPS H1 POST `64 KiB`, keep-alive | **11,486 RPS (`719.3 MiB/s`)** | 726 (`8` errs) | 8,578 (`537.2 MiB/s`) | 4,206 (`263.5 MiB/s`) | 5,138 (`321.9 MiB/s`) | 1,843 (`115.4 MiB/s`) |
| HTTPS H1 GET `1 MiB`, keep-alive | **1,165 RPS (`1,169.9 MiB/s`)** | 68 (`72.4 MiB/s`) | 676 (`679.6 MiB/s`) | 845 (`845.5 MiB/s`) | — | 767 (`769.8 MiB/s`) |
| HTTPS H2 GET `1 MiB` (`h2load`) | **941 RPS (`967.1 MiB/s`)** | Stalled | 658 (`701.4 MiB/s`) | 500 (`509.2 MiB/s`) | — | 657 (`698.4 MiB/s`) |
| HTTPS H2 → `h2c` `1 MiB` (`streams=1`) | **498 RPS (`532.4 MiB/s`, `0` errs)** | — | 256 (`317.4 MiB/s`) | *`502` under load* | — | — |

On live 2-VM VLESS tunnels against **Xray `26.11.9`** and **Ferrum `0.29.0`**:
- **VLESS XHTTP over `h2c+unix//`:** **420.0 MiB/s** (`1×256 MiB`) / **491.6 MiB/s** (`8×1 MiB`, `22,111` 1-KiB RPC/s at `1.02 ms` p99, **`0` churn errors**) on Xray `26.11.9` — **+38% to +44%** faster than `keepalive`-pooled `nginx grpc_pass` over Unix socket (`304.5` / `342.0 MiB/s`, `1,862` churn errors) — and **876.4 MiB/s** (`27,163` RPC/s at `0.74 ms` p99, `0` errors) on Ferrum `0.29.0`.
- **VLESS over Layer 4 TLS termination (`tls_terminate`):** **1,121.6 MiB/s** (`31,832` RPC/s) on Xray and **1,036.5 MiB/s** (`32,912` RPC/s, `0.60 ms` p99) on Ferrum; **REALITY passthrough** reaches **1,174.2 MiB/s** (`99.5%` of 10 Gbps NIC) and **WebSocket** reaches **1,099.7 MiB/s** with `0` errors.
- **10,000 concurrent active connections (1 proxy CPU):** `29,435 RPS` (`448.5 MiB` RSS, `0` errors) on HTTPS H1 proxy and `42,402 RPS` (`346.6 MiB` RSS, `0` errors) on HTTPS static.

## Method

- Raddy `v0.6.0-rc.13` (Linux amd64 release build), Pingap `0.17.0` (official Linux amd64 OpenSSL binary), Caddy `2.11.9`, nginx `1.26.3`, Traefik `3.8.3`, and HAProxy `3.0.11-1+deb13u5`.
- Debian 13.8 x86_64 (`6.12.121+deb13-cloud-amd64`), GCE `c2d-standard-4` (`AMD EPYC 7B13`). In the 1-VM suite, the proxy, `wrk` (`4.1.0-4+b1`), and backend were pinned to separate physical cores first. nginx and HAProxy used one worker thread; Caddy and Traefik used `GOMAXPROCS=1`; Raddy used `TOKIO_WORKER_THREADS=1`.
- HTTP/1.1 on loopback (1-VM), 32 connections, three eight-second runs per case after a two-second warm-up. The GET backend was a separate nginx instance serving a 1 KiB file (with `keepalive 128` upstream pooling configured on nginx); the POST backend was a Python HTTP/1.1 server echoing a 1 KiB body. Access logs and compression were off.
- HTTPS terminated at the proxy with the same ECDSA P-256 certificate. All six proxies used their default TLS session ticket and session cache settings (`tests/benchmark.py` only disables nginx tickets on the shared `--layer4` origin).

## Reproduce it

Use Python 3, OpenSSL, `taskset`, `wrk`, and the six proxies on Linux with at least three available CPUs. Build Raddy with `cargo build --locked --release` or use the published binary.

```sh
mkdir -p target/benchmark-charts
python3 tests/benchmark.py target/release/raddy --http-relay \
  --pingap /path/to/pingap --caddy /usr/local/bin/caddy --nginx /usr/sbin/nginx \
  --traefik /usr/local/bin/traefik --haproxy /usr/sbin/haproxy \
  > target/http-relay-results.jsonl
python3 tests/benchmark_charts.py target/http-relay-results.jsonl target/benchmark-charts
```
