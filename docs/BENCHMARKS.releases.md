# Raddy release progression: HTTP throughput and 20,000-tunnel WSS memory

[Home](../README.md) · [HTTP reverse proxy comparison](BENCHMARKS.proxy.md) · [Raw results (v0.5.1/v0.5.2)](benchmarks/stable-051-052-debian.jsonl) · [Raw results (v0.5.3)](benchmarks/stable-053-debian.jsonl)

## `v0.6.0-rc.13` vs `v0.5.0` validation (`c2d-standard-4`, Debian 13.8)

Running `tests/release_bench/bench_stable.py` on GCE `c2d-standard-4` (`AMD EPYC 7B13`, Debian 13.8 `6.12.121+deb13-cloud-amd64`, 2 proxy CPUs, Go `stable_load` origin/generator) confirms `v0.6.0-rc.13` improves HTTP/HTTPS reverse-proxy throughput by **+4.4% to +14.2%** (`-26%` to `-33%` proxy CPU per request) over `v0.5.0` while holding 20,000 simultaneous WSS tunnels in **234.1 MiB** RSS and returning cleanly to **31.0 MiB** RSS and **12** file descriptors (`12 → 40,012 → 12`) 20 seconds after disconnect:

| Workload (`bench_stable.py`, 2 proxy CPUs) | `v0.5.0` | **`v0.6.0-rc.13`** | `v0.6.0-rc.13` vs `v0.5.0` | Pingap `0.17.0` |
|---|---:|---:|---:|---:|
| HTTP GET, keep-alive | 33,827 RPS (`53.4 µs` CPU) | **36,413 RPS (`35.6 µs` CPU)** | **+7.6% (−33.3% CPU/req)** | 26,278 RPS (`74.2 µs` CPU) |
| HTTPS GET, keep-alive | 30,607 RPS (`62.3 µs` CPU) | **34,364 RPS (`46.0 µs` CPU)** | **+12.3% (−26.1% CPU/req)** | 17,482 RPS (`112.0 µs` CPU) |
| HTTPS GET, reconnect | 1,588 RPS (`390.7 µs` CPU) | **1,657 RPS (`366.8 µs` CPU)** | **+4.4% (−6.1% CPU/req)** | 1,297 RPS (`755.4 µs` CPU) |
| HTTPS POST, keep-alive (`1 KiB`) | 27,896 RPS (`68.5 µs` CPU) | **31,845 RPS (`49.4 µs` CPU)** | **+14.2% (−27.9% CPU/req)** | 16,442 RPS (`119.2 µs` CPU) |
| **20,000 simultaneous WSS tunnels** (`open → 20s`) | 533.5 → 533.3 MiB | **234.1 → 31.0 MiB** (`12 → 40,012 → 12` FDs) | **−56.1% open / −94.2% idle RSS** | Failed past 5,000 tunnels |

---

## Historical `v0.5.1` → `v0.5.2` → `v0.5.3` baseline

With 20,000 simultaneous WSS tunnels open, Raddy `v0.5.3` used **234.0 MiB** of resident memory (~10.0 KiB/tunnel delta) and returned to **33.2 MiB** 20 seconds after disconnect — a **58.3% (-327.5 MiB) reduction in active memory** compared with `v0.5.2` (**561.5 → 41.1 MiB**) and `v0.5.1` (**533.4 → 533.1 MiB**). On the 2-CPU Go-origin reverse proxy suite, `v0.5.3` increased HTTPS POST throughput by **+34.8%** (`68,719 → 92,604` RPS) and HTTPS GET keep-alive by **+9.9%** (`94,016 → 103,333` RPS).

## HTTP and HTTPS reverse proxy (2 proxy CPUs, Go origin)

| Workload | `v0.5.1` RPS · p99 | `v0.5.2` RPS · p99 | **`v0.5.3` RPS · p99** | `v0.5.3` vs `v0.5.2` | Pingap `0.17.0` RPS · p99 |
|---|---:|---:|---:|---:|---:|
| HTTP GET, keep-alive | 111,649 · 6.07 ms | 110,949 · 6.25 ms | **106,501 · 6.59 ms** (`10.4 µs` CPU) | −4.0% (−28% proxy CPU/req) | 79,687 · 3.09 ms |
| HTTPS GET, keep-alive | 90,274 · 3.98 ms | 94,016 · 3.44 ms | **103,333 · 6.28 ms** (`12.0 µs` CPU) | **+9.9%** | 60,832 · 2.76 ms |
| HTTPS GET, reconnect | 2,699 · 5.32 ms | 2,725 · 5.29 ms | **2,752 · 5.34 ms** | **+1.0%** | 2,415 · 9.25 ms |
| HTTPS POST, keep-alive | 67,096 · 3.28 ms | 68,719 · 3.13 ms | **92,604 · 5.57 ms** (`13.4 µs` CPU) | **+34.8%** | 51,611 · 2.52 ms |

Values are medians of three runs per binary and workload. All runs completed without `wrk` connection, read, write, status or timeout errors. On HTTP keep-alive with two proxy CPUs, the single-CPU Go origin and `wrk` saturate first while Raddy's proxy CPU time per request drops from `14.3 µs` (`v0.5.1`) to `10.4 µs` (`v0.5.3`). Reconnect throughput includes TLS setup; `wrk` latency does not cover the entire handshake.

## WSS memory after disconnect

Each cell is proxy RSS in MiB with the tunnels open → 20 seconds after all clients disconnected. It excludes the generator, backend and kernel socket memory.

| Simultaneous tunnels | `v0.5.1` | `v0.5.2` | **`v0.5.3`** | `v0.5.3` vs `v0.5.2` (open) | Pingap `0.17.0` |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 38.0 → 38.1 | 59.2 → 31.6 | **46.0 → 47.8** | **−22.3%** | 129.5 → 130.3 |
| 5,000 | 142.0 → 141.6 | 162.9 → 32.5 | **86.7 → 34.1** | **−46.8%** | 620.8 → 620.8 |
| 10,000 | 272.7 → 271.7 | 300.9 → 40.7 | **136.0 → 34.0** | **−54.8%** | EOF during setup |
| 20,000 | 533.4 → 533.1 | 561.5 → 41.1 | **234.0 → 33.2** | **−58.3%** | Not reached |

Pingap used the standard Linux amd64 OpenSSL binary, two proxy CPUs and the same Go client and origin. The first series completed 1,000 tunnels and encountered EOF while opening 5,000. A fresh WSS-only repeat completed 5,000 and encountered EOF while opening 10,000. The table uses that repeat. After 5,000 tunnels its FD count returned from 10,039 to 39. The cause of the EOF remains unconfirmed. [First series](benchmarks/pingap-stable.jsonl) · [WSS repeat](benchmarks/pingap-wss-repeat.jsonl)

The four waves ran in ascending order in one process per version, with one observation at each size. Each tunnel completed a verified TLS connection and WebSocket upgrade and echoed one masked frame. At 20,000 connections Raddy held 40,011 file descriptors and returned cleanly to 11 on all versions. The 58% open-RSS drop in `v0.5.3` comes from the single-future `WsRelay` (zero heap copy buffers when idle), lazy fast-path proxy buffers dropped before Hyper delegation, and compact boxed dispatch futures.

## Method and reproduction

- `v0.5.1`, `v0.5.2`, and Pingap `0.17.0` were measured on 2026-12-08; `v0.5.3` was measured on 2026-12-13 on the exact same Debian 13.8 host (`6.12.118+deb13-cloud-amd64`, glibc 2.41, 4 vCPUs, same `stable_load` Go origin/client and `wrk` `4.1.0-4+b1`).
- Official Linux AMD64 Raddy binaries from the `v0.5.1` and `v0.5.2` GitHub releases (verified against each release's `SHA256SUMS`), the `v0.5.3` Linux AMD64 release build (Rust 1.94.0), and Pingap `0.17.0` (official OpenSSL binary; SHA-256 `619c1e0fa164084ccd380fcb3461afed1dca6e7b58f7b7cf2fbdec0f21287d6a`). No allocator overrides.
- Raddy used two pinned CPUs and two Tokio workers. In the HTTP suite `wrk` and the Go origin each had a separate CPU. All traffic stayed on loopback.
- HTTP/1.1, 32 connections, one `wrk` thread, two seconds of warm-up then six seconds measured per run. The origin returned a 1 KiB body; POST also uploaded 1 KiB. Do not compare absolute numbers across this and the single-CPU reverse proxy suite.
- WSS used a separate Go generator and origin on the other two CPUs, with a 700 MiB `MemAvailable` safety cutoff. No Raddy release hit the cutoff. No system-wide limits were changed.

To reproduce on a Linux host with at least four available CPUs, install `wrk`, Python 3, Go 1.22+, OpenSSL 3 and `taskset`. Put the verified binaries in `tests/release_bench/bin/` and run:

```sh
cd tests/release_bench
mkdir -p bin
go build -trimpath -o bin/stable_load stable_load.go
ulimit -n 100000
python3 -B -u bench_stable.py --pingap /path/to/pingap > results.jsonl
```
