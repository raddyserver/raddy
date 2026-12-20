# TCP, TLS passthrough and Layer 4 TLS termination benchmarks

[Home](../README.md) · [HTTP/HTTPS reverse proxy](BENCHMARKS.proxy.md) · [Native static files](BENCHMARKS.md) · [Raw Layer 4 results](benchmarks/layer4-results.jsonl)

In the 1-VM passthrough suite below, the proxies forward raw bytes without acting as HTTP servers. The TLS passthrough listener selects an upstream by SNI and forwards the untouched TLS session to a shared nginx TLS origin.

![TCP relay and TLS passthrough throughput comparison (requests per second)](benchmarks/layer4-throughput.svg)

![TCP relay and TLS passthrough tail latency comparison (p99)](benchmarks/layer4-latency-p99.svg)

Each panel has its own scale and starts at zero. The throughput numbers in the chart are application requests per second over 32 connections.

All six proxies were measured together on 2026-12-20 on the same dedicated GCE `c2d-standard-4` host (`AMD EPYC 7B13` Milan, Debian 13.8 `6.12.121+deb13-cloud-amd64`, physical-core-first CPU pinning, one proxy worker, 32 connections, three eight-second runs per workload).

| Workload | Raddy `v0.6.0-rc.13` | Caddy + caddy-l4 | nginx stream | Traefik `3.8.3` | HAProxy `3.0.11` | Pingap `0.17.0` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TCP relay, keep-alive | 35,558 · 0.96 ms | 33,650 · 1.77 ms | 36,430 · 0.92 ms | 33,570 · 1.79 ms | 36,084 · 0.92 ms | 35,290 · 0.98 ms |
| TCP relay, new connection per request | 9,142 · 4.41 ms | 6,069 · 10.19 ms | 8,543 · 3.89 ms | 5,550 · 10.85 ms | 9,422 · 3.48 ms | 8,398 · 4.83 ms |
| TLS passthrough, keep-alive | 25,981 · 1.28 ms | 26,992 · 1.31 ms | 26,254 · 1.27 ms | 27,000 · 1.34 ms | 26,420 · 1.26 ms | 25,955 · 1.28 ms |
| TLS passthrough, new connection per request | 1,414 · 5.96 ms | 1,417 · 7.76 ms | 1,408 · 6.03 ms | 1,415 · 12.81 ms | 1,414 · 5.84 ms | 1,417 · 5.89 ms |

Values are median requests per second and median p99 response latency. `wrk` reported **zero errors** across every run. On 1-VM loopback (where proxy, `wrk`, and the shared nginx origin share 2 physical cores), Raddy runs within `1.0–2.4%` of nginx on keep-alive passthrough and leads nginx by **+7.0%** (`+50.6%` over Caddy-l4, `+64.7%` over Traefik, `+8.9%` over Pingap) on TCP reconnects.

### Collocated 2-VM Layer 4 TCP, `splice(2)` & TLS termination (`2× c2d-standard-4`, 10 Gbps NIC)

When the load generator runs on a separate collocated `c2d-standard-4` VM (`0.048 ms` min RTT, `9.60 Gbps` `iperf3` baseline, 1 dedicated physical core `cpu0` for the proxy):

- **TCP relay (`1 KiB` keep-alive / reconnect):** Raddy leads all proxies at **62,176 RPS** keep-alive (`60,012` nginx, `60,167` HAProxy, `62,049` Pingap) and **10,291 RPS** reconnect (`9,535` nginx, `10,098` HAProxy, `9,991` Pingap), scaling cleanly to **10,000 active connections** at **43,310 RPS (`0` errors)**.
- **Bulk TCP relay (`1 GiB`, adaptive Linux `splice(2)`):** Raddy saturates the 10 Gbps NIC at **1,163.5 MiB/s** using just **`0.20s` proxy CPU and `82.1 MiB` RSS** — **4.25× less CPU** than HAProxy (`1,040.9 MiB/s`, `0.85s` CPU) and **2.60× less CPU / 3.26× less RSS** than Pingap (`1,093.4 MiB/s`, `0.52s` CPU, `267.9 MiB` RSS). On single-host loopback without a 10 Gbps NIC ceiling, adaptive `splice(2)` reaches **6,545.8 MiB/s** (`2.59×` faster and `5.0×` less CPU than nginx `ngx_stream_module`).
- **Layer 4 TLS termination (`tls_terminate`):** Raddy reaches **54,811 RPS** keep-alive (**+24.1%** over HAProxy `44,168 RPS`), **3,356 RPS** reconnect (**1.96×** HAProxy `1,715 RPS`), **1,010.2 MiB/s** on `1 GiB` bulk transfers (**+25.9%** over HAProxy `802.2 MiB/s` with **34% less CPU**), and **29,092 RPS (`0` errors)** across **10,000 concurrent TLS connections**.

## Method

- Raddy `v0.6.0-rc.13` (Linux amd64 release build), Pingap `0.17.0` (official Linux amd64 OpenSSL binary), nginx `1.26.3` with `ngx_stream_module`, Traefik `3.8.3`, HAProxy `3.0.11-1+deb13u5`, and Caddy `2.11.9` built with `caddy-l4`.
- Debian 13.8 x86_64 (`6.12.121+deb13-cloud-amd64`), GCE `c2d-standard-4` (`AMD EPYC 7B13`). The proxy, `wrk`, and nginx origin were pinned using physical-core-first ordering. nginx and HAProxy used one worker thread; Raddy used `TOKIO_WORKER_THREADS=1`; Caddy and Traefik used `GOMAXPROCS=1`.
- `wrk` sent HTTP/1.1 requests for a 1 KiB file through each proxy, with 32 concurrent connections and three eight-second runs after a two-second warm-up. Separate ports were used for raw TCP and TLS passthrough.
- For TLS passthrough, the client sent SNI `localhost` and the shared nginx origin used TLS 1.3 with an ECDSA P-256 certificate (with tickets disabled on that shared origin so every passthrough reconnect performs a full TLS 1.3 handshake). Each proxy was verified to forward matching SNI and reject unmatched SNI before measurement.

## Reproduce it

Use the tools listed in the [HTTP/HTTPS proxy benchmark](BENCHMARKS.proxy.md#reproduce-it) and an nginx stream module matching the nginx binary. Build Caddy with [xcaddy](https://github.com/caddyserver/xcaddy):

```sh
xcaddy build v2.11.9 --with github.com/mholt/caddy-l4 --output ./caddy-l4
mkdir -p target/benchmark-charts
python3 tests/benchmark.py target/release/raddy --layer4 \
  --pingap /path/to/pingap --caddy ./caddy-l4 --nginx /usr/sbin/nginx \
  --traefik /usr/local/bin/traefik --haproxy /usr/sbin/haproxy \
  --nginx-stream-module /usr/lib/nginx/modules/ngx_stream_module.so \
  > target/layer4-results.jsonl
python3 tests/benchmark_charts.py target/layer4-results.jsonl target/benchmark-charts --layer4
```

## DNS during reconnects

At 100 new TLS tunnels per second on loopback (three runs of 1,000 connections per case), Raddy `v0.6.0-rc.13` caches resolved upstream addresses with TTL: after a single `A` + `AAAA` lookup during warm-up, all three 1,000-connection hostname runs generated **0 `A` and 0 `AAAA` queries** (matching Pingap's zero post-warm-up queries). Median run p99 from connection start to verified echo was **`1.57 ms`** by IP (`p50 = 1.49 ms`) and **`1.56 ms`** by hostname (`p50 = 1.48 ms`), matching Pingap (`1.53 ms`). [Raddy `v0.6.0-rc.13` results](benchmarks/raddy-dns.jsonl) · [Pingap results](benchmarks/pingap-dns.jsonl)

```sh
sh tests/dns_reconnect.sh /path/to/raddy
sh tests/dns_reconnect.sh /path/to/pingap --implementation pingap
```
