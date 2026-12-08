# Raddy v0.5.1 vs v0.5.2 on Debian AMD64

[Home](../README.md) · [HTTP reverse proxy comparison](BENCHMARKS.proxy.md) · [Raw results](benchmarks/stable-051-052-debian.jsonl)

On this host v0.5.2 used **41.1 MiB** of resident memory 20 seconds after closing 20,000 WSS tunnels, compared with **533.1 MiB** for v0.5.1. With all tunnels open, v0.5.2 used **561.5 MiB**, versus **533.4 MiB**. This is a release comparison, not a single-change allocator experiment.

## HTTP and HTTPS reverse proxy

| Workload | v0.5.1 requests/s | v0.5.2 requests/s | Change | v0.5.1 p99 (ms) | v0.5.2 p99 (ms) | Pingap requests/s | Pingap p99 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP GET, keep-alive | 111,649 | 110,949 | −0.6% | 6.07 | 6.25 | 79,687 | 3.09 |
| HTTPS GET, keep-alive | 90,274 | 94,016 | +4.1% | 3.98 | 3.44 | 60,832 | 2.76 |
| HTTPS GET, reconnect | 2,699 | 2,725 | +0.9% | 5.32 | 5.29 | 2,415 | 9.25 |
| HTTPS POST, keep-alive | 67,096 | 68,719 | +2.4% | 3.28 | 3.13 | 51,611 | 2.52 |

Values are medians of three runs per binary and workload. The 24 Raddy runs and 12 separate Pingap runs completed without `wrk` connection, read, write, status or timeout errors. Small differences are descriptive, not proof of a speedup. Reconnect throughput includes TLS setup; `wrk` latency does not cover the entire handshake. The raw results also include p50, p95, completed requests and proxy CPU time per request.

## WSS memory after disconnect

Each cell is proxy RSS in MiB with the tunnels open → 20 seconds after all clients disconnected. It excludes the generator, backend and kernel socket memory.

| Simultaneous tunnels | v0.5.1 | v0.5.2 | Pingap 0.17.0 |
|---:|---:|---:|---:|
| 1,000 | 38.0 → 38.1 | 59.2 → 31.6 | 129.5 → 130.3 |
| 5,000 | 142.0 → 141.6 | 162.9 → 32.5 | 620.8 → 620.8 |
| 10,000 | 272.7 → 271.7 | 300.9 → 40.7 | EOF during setup |
| 20,000 | 533.4 → 533.1 | 561.5 → 41.1 | Not reached |

Pingap used the standard Linux amd64 OpenSSL binary, two proxy CPUs and the same Go client and origin. The first series completed 1,000 tunnels and encountered EOF while opening 5,000. A fresh WSS-only repeat completed 5,000 and encountered EOF while opening 10,000. The table uses that repeat. After 5,000 tunnels its FD count returned from 10,039 to 39. The cause of the EOF remains unconfirmed. [First series](benchmarks/pingap-stable.jsonl) · [WSS repeat](benchmarks/pingap-wss-repeat.jsonl)

The four waves ran in ascending order in one process per version, with one observation at each size. Each tunnel completed a verified TLS connection and WebSocket upgrade and echoed one masked frame. At 20,000 connections the proxy held 40,011 file descriptors and returned to 11 on both versions. This tests idle tunnel retention, not sustained VPN traffic, bulk bandwidth or peak memory during handshakes.

## Method and reproduction

- Measured on 2026-12-08. The Go origin and WSS client were built with Go 1.25.4; HTTP load used Debian `wrk` 4.1.0-4+b1.
- Official Linux AMD64 Raddy binaries from the `v0.5.1` and `v0.5.2` GitHub releases, verified against each release's `SHA256SUMS`, and Pingap `0.17.0` (official OpenSSL binary; SHA-256 `619c1e0fa164084ccd380fcb3461afed1dca6e7b58f7b7cf2fbdec0f21287d6a`). No allocator overrides.
- Debian 13.8, Linux `6.12.118+deb13-cloud-amd64`, glibc 2.41, four virtual CPUs. Raddy used two pinned CPUs and two Tokio workers. In the HTTP suite `wrk` and the Go origin each had a separate CPU. All traffic stayed on loopback.
- HTTP/1.1, 32 connections, one `wrk` thread, two seconds of warm-up then six seconds measured per run. Order was A/B, B/A, A/B. The origin returned a 1 KiB body; POST also uploaded 1 KiB. Do not compare absolute numbers across this and the single-CPU reverse proxy suite.
- WSS used a separate Go generator and origin on the other two CPUs, with a 700 MiB `MemAvailable` safety cutoff. Neither release hit the cutoff. No system-wide limits were changed.

To reproduce on a Linux host with at least four available CPUs, install `wrk`, Python 3, Go 1.22+, OpenSSL 3 and `taskset`. Put the verified binaries in `tests/release_bench/bin/` under the names `v0.5.1` and `v0.5.2`, then run:

```sh
cd tests/release_bench
mkdir -p bin
go build -trimpath -o bin/stable_load stable_load.go
ulimit -n 100000
python3 -B -u bench_stable.py --pingap /path/to/pingap > results.jsonl
```
