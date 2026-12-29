# Changelog

All notable changes to Raddy are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2026-12-29

Stable release introducing Unix domain socket site listeners for HTTP and HTTPS alongside comprehensive protocol, security, TLS/QUIC, runtime reload/upgrade, and PKI/ACME hardening.

### Added

- **Unix domain socket site listeners for HTTP and HTTPS (`src/config.rs`, `src/caddyfile/builder.rs`, `src/proxy_protocol.rs`, `src/metrics.rs`, `src/server.rs`, `src/runtime.rs`, `Dockerfile`, `deploy/raddy.service`, `tests/unix_listeners.py`)**:
  - Added `bind unix//abs/path.sock[|mode]` (`unix:///...`, `unix:/...`, `unix/rel/path.sock`) and shorthand `unix//path.sock[|mode] { ... }`, `http://unix//...`, `https://unix//...` site addresses, plus JSON `"unix_listen"`, `"unix_mode"` (default `0660`), and `"proxy_protocol": true` on `SiteConfig` with idempotent JSON round-trip serialization.
  - Added site-level inbound `proxy_protocol [on|off|v1|v2]` over Unix sockets (including PROXY v2 `AF_UNIX` `0x31`/`0x32`, `DGRAM` `0x12`/`0x22`, and `AF_UNSPEC`), propagating real client IPs into `X-Forwarded-For`, `@matcher remote_ip`/`client_ip`, `rate_limit`, WAF, `max_connections_per_ip`, and access logs while exempting local non-PROXY `AF_UNIX` traffic from synthetic `127.0.0.1` per-IP buckets.
  - Isolated Unix-bound site routes and per-site `unix:<path>` / `<host>@unix:<path>` `SiteMetrics` from TCP `:80` / `:443`, skipped opening TCP `:80` / `:443` when only Unix sites are configured (unless ACME HTTP-01 requires `:80`), forwarded `http_challenges` and `handshake_log` summaries onto Unix HTTP/HTTPS endpoints, pre-created `/run/raddy` (`0755`, UID `10001`) in `Dockerfile`, and set `RuntimeDirectoryMode=0755` in `deploy/raddy.service`.
  - Added non-blocking `SOCK_NONBLOCK` active-socket probing, private `0700` staging-directory bind + atomic `rename(2)`, two-phase `SIGUSR1` `unix_listen <-> metrics_addr` handover with full rollback on bind failure, deferred commit-phase `chmod` and cross-pool FD adoption across `SIGUSR2` upgrades, and clean unlinking on shutdown.
- **Per-route `tls_internal` on merged Layer 4 `tls_terminate` listeners (`src/config.rs`, `src/caddyfile/builder.rs`, `src/local_pki.rs`, `src/acme.rs`, `src/runtime.rs`)**:
  - Added per-route `"tls_internal": true` on `StreamRouteConfig` with automatic push-down when merging mixed static-PEM, ACME, and `tls internal` `layer4` / `tls://` blocks on a shared port, preventing `InternalStreamCertResolver` from shadowing wildcard static PEM certificates while keeping catch-all `on_demand` leaf issuance and static SAN coverage checks consistent across `raddy validate` and `raddy run`.

### Fixed

- **Layer 4 UDP & QUIC Initial SNI hardening (`src/udp_proxy.rs`, `src/quic.rs`, `src/stream.rs`, `src/proxy_protocol.rs`)**:
  - Wrapped wildcard `IP_PKTINFO` / `IPV6_RECVPKTINFO` `sendmsg` in `sock.try_io(Interest::WRITABLE, ...)` with `CancellationToken` select and dual-stack IPv4-mapped IPv6 fallback (eliminating busy-spin under `SO_SNDBUF` saturation and fixing `musl` `cmsg_len`/`msg_controllen` widths), and buffered early `0-RTT` / follow-up datagrams in `pending_dns` during cold async DNS resolution.
  - Enforced RFC 9000 §2.2 byte-for-byte overlap consistency across reassembled `CRYPTO` frames (`self.buf` and `ooo_chunks`) and inspected all coalesced QUIC packets past intermediate `0-RTT` (including RFC 9287 `grease_quic_bit` `0x40 == 0`) and `Handshake` Long Headers, closing SNI smuggling vectors.
  - Sent `PROXY` headers on active Layer 4 health checks when `proxy_protocol` is enabled, preserved backend domain SNI on `TlsTerminate` TLS health probes while deriving valid wildcard sub-labels (`UpstreamTarget::Host` or `healthcheck.<base>` / `a.<base>`) on `TlsPassthrough`, fixed mixed IPv4/IPv6 and `LOCAL` (`0x20`) encoding in `proxy_protocol::encode`, and rejected `bridge_probe` on Unix socket upstreams during offline `raddy validate`.
- **TLS ClientHello reassembly, `ProbeDetector`, `packet_shaping` & `mesh` (`src/blocking_telemetry.rs`, `src/probe_detector.rs`, `src/shaping.rs`, `src/mesh.rs`, `src/server.rs`)**:
  - Reassembled fragmented multi-record `0x16` `ClientHello` handshakes (with RFC 6066 `<= 253`-byte SNI bounds), accepted RFC 8701 GREASE ALPNs (`0x0a0a..=0xfafa`), `h3`, `http/0.9`, and configured custom L4 `tls_alpn` protocols, ignored 0-byte TCP preconnect EOFs and mid-flight transport truncations of valid `>= 43`-byte `ClientHello` prefixes, classified `rustls::Error::PeerMisbehaved`, and recorded unmatched shared-port `Endpoint::Tls` probes.
  - Excluded synthetic `S3Decoy` responses from extending `ProbeDetector` masks (preventing self-sustaining CGNAT `/24`/`/48` lockouts), sharded `ProbeDetector` across 16 locks with sampled-LRU eviction, resolved & verified `mesh` HMAC client IPs at the start of `Server::handle`, kept `ShapingConnGuard` alive across HTTP/1.1 `101` WebSocket upgrades via `ShapedConnStream`, and enforced pre-yield `MeteredBody` token-bucket pacing in `mesh`.
- **HTTP/1.1, HTTP/2 (`h2c_pool`), static serving, XHTTP, WAF & PKI/ACME (`src/server.rs`, `src/http1_proxy_fast.rs`, `src/h2c_pool.rs`, `src/static_server.rs`, `src/static_files.rs`, `src/xhttp_session.rs`, `src/acme.rs`, `src/local_pki.rs`, `src/cloudflare.rs`, `src/waf.rs`, `Cargo.lock`)**:
  - Decoupled `client_header_timeout` from idle `keepalive_timeout` via `KeepaliveTimeoutStream` and `Http1WireScanner` (covering protocol sniffing, pipelined partial headers, post-response body drain, and streamless H2 preface/`PING` trickles), added `Content-Length: 0` on empty HTTP/1.1 `POST`/`PUT`/`PATCH` proxy requests, honored `Http1Profile::Nginx` / `server_header` / `max_request_line_size` / bare-LF rejection / `SIGUSR2` drain in `static_server`, and tracked failed Pass-1 upstream masks with unified pre-send retry budgets in `Server::proxy` and `http1_proxy_fast`.
  - Chunked `h2c_pool` `PermitBody` uploads with final-byte flow-control holdback (`StreamBody`, chunked, `Full`, and HTTP trailers), preserved `ExclusiveConn` reuse after trailers, and retried/recovered buffered `POST` bodies across remote graceful `GOAWAY` / `REFUSED_STREAM`.
  - Rejected non-2xx XHTTP downlink responses with failover, preserved mid-batch failed `packet-up` packets in `xhttp_session`, expanded full request placeholders and literal `[...]` / `//` normalization in `rewrite` and `try_files`, synced CEL validation with runtime builtins, preserved SecLang `rules_files` scalars and Phase-2 `pass` rules in `waf`, deduplicated `/metrics` L4 backend & `core_health` series, fixed `RaddyMultiAsnFailureCorrelation` PromQL aggregation, and updated `Cargo.lock` (`serde 1.0.230`, `pin-project-lite 0.2.19`).
  - Wired `resolve_effective_data_dir` (with read-only legacy fallback) into `CertificateStore`, serialized `LocalPki` rotation with commit-only renewal tokens surviving rejected `SIGUSR1` reloads, and serialized concurrent ACME DNS-01 `(provider, zone, name, content)` refcounted creation/cleanup across Cloudflare (`81058`) and `retry_cleanup`.

## [0.6.1-rc.1] - 2026-12-28

### Added

- **Unix domain socket site listeners for HTTP and HTTPS (`src/config.rs`, `src/caddyfile/builder.rs`, `src/proxy_protocol.rs`, `src/metrics.rs`, `src/acme.rs`, `src/server.rs`, `src/runtime.rs`, `tests/unix_listeners.py`)**:
  - Added `bind unix//abs/path.sock[|mode]` (alongside `unix:///...`, `unix:/...`, and `unix/rel/path.sock`) inside HTTP and HTTPS site blocks as well as shorthand `unix//path.sock[|mode] { ... }`, `http://unix//...`, and `https://unix//...` site addresses, plus JSON `"unix_listen"`, `"unix_mode"` (`"0660"`, `"0666"`, etc., default `0660`), and `"proxy_protocol": true` on `SiteConfig`.
  - Added site-level inbound `proxy_protocol` (`proxy_protocol [on|off|v1|v2]`) on Unix-bound sites with stream-safe non-peeking PROXY v1/v2 parsing (`proxy_protocol::read_from_stream`), propagating the real client address into `X-Forwarded-For`, `@matcher remote_ip` / `client_ip`, `rate_limit`, WAF, `max_connections_per_ip`, and access logs (e.g. behind Xray `fallbacks` with `"xver": 2` or Layer 4 `proxy unix//... { proxy_protocol v2 }`).
  - Strictly isolated Unix-bound site routes from TCP `:80` / `:443` listeners, avoided `conflicting bind addresses for the HTTP listener` when mixing Unix and TCP HTTP sites, and skipped opening TCP `:80` / `:443` altogether when only Unix-bound sites are configured (unless an ACME HTTP-01 challenge requires TCP `:80`).
  - Supported HTTP/1.1 (including `http1_proxy_fast` and `profile nginx-1.28-openssl-3`), cleartext HTTP/2 (`h2c` prior knowledge), WebSocket upgrades, `file_server`, WAF, `rate_limit`, and TLS (`tls internal`, static PEM certificates, and ACME) over Unix site sockets.
  - Added TOCTOU-free private `0700` staging-directory socket creation and active-listener probe protection (`bind_unix_listener_with_mode`), zero-drop `SIGUSR1` live reload (preserving open `UnixListener` inodes, updating `chmod` permissions in place, and unlinking removed sockets), `SIGUSR2` binary upgrade FD handoff (`unix:<percent_encoded_path>=<fd>`), and clean socket unlinking on shutdown.

## [0.6.0] - 2026-12-23

Stable release consolidating `v0.6.0-rc.1` through `v0.6.0-rc.17` — expanding Raddy into a full-featured HTTP/HTTPS reverse proxy, Layer 4 TCP/TLS/UDP/QUIC router, automatic ACME & local PKI manager, native WAF/rate limiter, and zero-downtime edge proxy.

### Highlights

- **Layer 4 TCP, TLS (`tls_terminate` & SNI passthrough), UDP (`udp://`), QUIC (`quic://`) & port ranges**:
  - Co-locate HTTPS, Layer 4 TLS termination (`tls_terminate` with multi-cert SAN/wildcard selection, `tls_alpn`, native ACME HTTP-01/DNS-01 with live hot renewal, and `tls internal`), SNI TLS passthrough (Xray REALITY), raw TCP, RFC 9000/9369 QUIC v1/v2 SNI passthrough (including bounded sparse out-of-order post-quantum ML-KEM `CRYPTO` reassembly and early `0-RTT` buffering), and raw `udp://` proxying (Linux `IP_PKTINFO`/`IPV6_RECVPKTINFO` VIP source-IP preservation, `GLOBAL_MAX_UDP_SESSIONS = 32,768`, `SIGUSR1` session preservation).
  - Bind `:start-end` listener and upstream port ranges (`<= 1,024` ports per range) with 1:1 port offset mapping and `{port}` substitution across `tcp://`, `tls://`, `udp://`, `quic://`, `layer4`, and JSON `streams`.
  - Adaptive zero-copy Linux `splice(2)` relay, real-time `tls://`/`tcp://` up/down byte counter flushing, active `tcp`/`tls`/`xhttp` health probes, EWMA `lowest_latency` / `least_conn` / `ip_hash` / `round_robin` load balancing, and Unix domain socket upstreams across HTTP/1.1, WebSocket, `h2c`, and Layer 4.
- **Automatic HTTPS, Layer 4 ACME, `tls internal` 2-tier Local PKI & Multi-Cert TLS**:
  - Zero-config ACME HTTP-01 plus Cloudflare DNS-01 and native HostUp API v2 DNS-01 (`acme_dns hostup` / `tls { dns hostup }`) across both HTTPS sites and Layer 4 `tls_terminate` streams, with automatic wildcard DNS-01 SAN deduplication (`*.example.com` + single-label subdomains).
  - Caddy-style `tls internal` 2-tier ECDSA P-256 local CA (10-year Root + auto-renewed 60-day Intermediate, domains, wildcards, IPv4/IPv6 literals, catchall on-demand SNI, and L4 `tls_terminate`) and multiple `tls <cert> <key>` certificates per site or L4 listener.
- **Full nginx wire parity (`profile nginx-1.28-openssl-3`) & probe/censorship resilience**:
  - Byte-level HTTP/1.1 header/order/error-page parity, HTTP/2 wire preface parity (`SETTINGS → WINDOW_UPDATE → SETTINGS ACK`), OpenSSL 3 / nginx TLS 1.2/1.3 cipher ordering (`tls_ciphers`, `tls_prefer_server_ciphers`), `tls_min_version`, `tls_session_tickets`, `tls_alpn_mode`, catchall `https://*`, and upstream `tls_server_name` / `tls_trusted_ca_certs` / `tls_insecure_skip_verify`.
  - Resumable XHTTP sessions (`xhttp_resumption`), `TCP_INFO` `blocking_telemetry` with offline MaxMind ASN lookup, active probe detector (`probe_detector`), RU bridge active probes (`bridge_probe`), signed front-to-exit `h2c` `mesh`, stateless `s3_decoy`, `packet_shaping`, and Deficit Round Robin (`drr`) fair sharing.
- **Native WAF, multi-zone `rate_limit`, CIDR routing & observability**:
  - Linear-time Rust WAF engine (`waf` & `coraza_waf` SecLang shim with 22-rule OWASP preset, `process_partial` streaming body inspection, zero overhead when unused), `O(1)` 64-shard multi-zone sliding-window `rate_limit`, `max_connections_per_ip`, `O(log N)` `IpSet` CIDR routing (`remote_ip` / `client_ip` / `*_file`), right-to-left anti-spoofing `trusted_proxies`, and opt-in JSON `access_log`.
  - Default Unix-socket Prometheus (`0.0.4`) + JSON `/metrics`, `/healthz`, and `/readyz` (`$RUNTIME_DIRECTORY/metrics.sock` `0660`) with lock-free per-site HTTP/HTTPS & per-L4-stream telemetry, latency histograms, `raddy_http_bytes_{in,out}_total`, `raddy_build_info`, `raddy_cert_expiry_seconds`, `since_reload_seconds`, and `reloads.in_progress` / `reloads.last_error`.
- **Zero-downtime operations & performance**:
  - `SIGUSR2` zero-downtime binary upgrades with FD handoff (including `RADDY_INHERITED_FDS_FD` pipe manifest for wide port ranges), `Type=notify` `systemd` integration (`deploy/raddy.service`, `LimitNOFILE=524288`), pre-send streaming `h2c`/HTTP failover, isolated `h2c` streams by default (`max_streams_per_conn = 1`) with automatic scale-out, `64 KiB` full-record TLS 1.3 proxy framing, semaphore-bounded `256 KiB` `pread` large static serving, and multi-arch GHCR + Docker Hub image publishing.

See the `0.6.0-rc.1` – `0.6.0-rc.17` entries below for complete commit-level details.

## [0.6.0-rc.17] - 2026-12-23

### Added

- **Layer 4 UDP datagram proxy (`udp://`) & RFC 9000/9369 QUIC SNI passthrough (`quic://`) (`src/quic.rs`, `src/udp_proxy.rs`, `src/config.rs`, `src/caddyfile/builder.rs`, `src/runtime.rs`, `src/metrics.rs`, `tests/v06_udp_quic.py`)**:
  - Added `udp://:port` / `udp://host:port` datagram proxying and `quic://sni:port` RFC 9000 QUIC v1 & RFC 9369 QUIC v2 Client Initial header-unprotection + AEAD decryption & TLS 1.3 ClientHello SNI routing (`idle_timeout`, `max_sessions`, CIDR `remote_ip` / `remote_ip_file` matchers, passive upstream health checks, and shared UDP port coexistence with `https://` HTTP/3 or `udp://` fallback).
  - Hardened `QuicCryptoReassembler` against memory-amplification and cross-connection splicing floods: enforced RFC 9000 §14.1 `1200`-byte minimum Client Initial datagram size, pinned `(version, dcid)` on the first decrypted Initial packet, replaced eager buffer resizing with bounded sparse out-of-order CRYPTO chunk tracking (`<= 16 KiB`, `<= 32` chunks) supporting multi-packet post-quantum ML-KEM ClientHello handshakes, and buffered early reordered `0-RTT` datagrams (`<= 4` packets/client, `512`-client LRU cap) without misrouting stray QUIC Long Header packets to `udp://` fallbacks.
  - Hardened `serve_udp_listener` for Linux production multi-IP edge hosts: preserved secondary/VIP local source IPs on wildcard `0.0.0.0` / `[::]` UDP sockets via `IP_PKTINFO` / `IPV6_RECVPKTINFO` `recvmsg`/`sendmsg` (`set_only_v6(false)` on dual-stack `[::]`), eliminated head-of-line blocking with synchronous `socket2` non-blocking sends and bounded background cold-DNS resolution, enforced process-wide `GLOBAL_MAX_UDP_SESSIONS = 32,768` alongside `max_connections` and `max_connections_per_ip`, added `10s` embryonic unreplied session timeouts with oldest-unreplied eviction, isolated local socket exhaustion (`EMFILE`/`ENOBUFS`) from upstream circuit breakers, and preserved live UDP sessions across `SIGUSR1` reloads.
- **Listener & upstream port ranges (`:start-end`, `{port}`) across TCP, TLS, UDP, and QUIC (`src/config.rs`, `src/caddyfile/builder.rs`, `src/runtime.rs`, `src/stream.rs`, `tests/v06_port_ranges_and_wildcard_acme.py`)**:
  - Supported `:start-end` listener and upstream port ranges (`<= 1,024` ports per range) across `tcp://`, `tls://`, `udp://`, `quic://`, `layer4`, and JSON `streams`, with automatic 1:1 port offset mapping and `{port}` upstream target substitution.
  - Added `RADDY_INHERITED_FDS_FD` anonymous pipe manifest fallback when inherited FD specs exceed `32 KiB` during `SIGUSR2` zero-downtime binary upgrades (preventing Linux `MAX_ARG_STRLEN` `E2BIG` on wide port ranges), adaptive `SO_REUSEPORT` worker capping on multi-port stream configs, and `LimitNOFILE=524288` in `deploy/raddy.service`.
- **Automatic wildcard ACME DNS-01 SAN deduplication & reload telemetry (`src/acme.rs`, `src/metrics.rs`, `src/caddyfile/builder.rs`)**:
  - Automatically prunes single-label subdomains (`a.example.com`) already covered by a sibling wildcard (`*.example.com`) in ACME DNS-01 orders while preserving apex (`example.com`) and multi-level subdomains (`a.b.example.com`).
  - Added `reloads.in_progress` and `reloads.last_error` to JSON `/metrics?format=json` (`raddy_reload_in_progress` in Prometheus), resolved relative `root` / `file_server` paths against the config file's parent directory, and propagated `default_bind` to `layer4` listeners.

### Fixed

- **Real-time Layer 4 `tls://` & `tcp://` upload/download byte flushing (`src/stream.rs`)**:
  - `BiCopy` (`tls_terminate` & Unix upstreams) and `BiCopyTcp` (`tls_passthrough` & `tcp://`, including zero-copy Linux `splice(2)`) now flush `total_stream_bytes_in`, `total_stream_bytes_out`, and per-route `bytes_in` / `bytes_out` immediately whenever a socket drains (`Poll::Pending`) and every `64 KiB` across continuous yield loops, instead of batching counters until the quarter-`idle_timeout` (`75s`) maintenance timer or connection close.

## [0.6.0-rc.16] - 2026-12-21

### Added

- **Native ACME (HTTP-01 & DNS-01) and hot auto-renewal for Layer 4 `tls_terminate` streams (`src/config.rs`, `src/caddyfile/builder.rs`, `src/acme.rs`, `src/runtime.rs`, `src/server.rs`, `src/local_pki.rs`, `tests/acme_l4_pebble.py`)**:
  - Extended `tls://host:port { ... }` and `layer4 { :port { ... } }` TLS termination directives to support full automatic ACME parity with HTTPS site blocks: `tls acme`, `tls acme { ... }`, `tls <email@domain>`, `tls force_automate`, and `tls { acme; issuer acme; dns cloudflare [token]; dns hostup [token]; email <addr>; ca <url>; protocols tls1.2 tls1.3 }`, plus JSON `"tls_acme": true` (alias `"acme": true`) and `"dns_provider": "cloudflare" | "hostup"` on both `StreamConfig` and `StreamRouteConfig` (100% backward-compatible: bare `tls://host:port` without `tls` remains `tls_passthrough`).
  - Preserved per-route ACME opt-in and per-route `dns_provider` overrides when merging multiple `tls://` or `layer4` blocks onto a shared port alongside static `tls <cert> <key>`, `tls internal`, `tls_passthrough` (Xray REALITY), and `https://` sites, deduplicating ACME orders automatically across co-hosted HTTPS sites and L4 routes.
  - Added strict offline validation (`raddy validate` makes zero network calls or `data_dir` writes): requires explicit DNS SNI on ACME routes (rejecting catchall `*` and IPv4/IPv6 literals), requires a configured DNS-01 provider for wildcard `*.example.com` L4 routes, automatically binds `http_addr` for `/.well-known/acme-challenge/<token>` when L4 HTTP-01 is active even with `sites: []`, and avoids opening port `80` (`http_addr`) when `sites: []` and only DNS-01 is used.
  - Wired composite `StreamCertResolver` into `CertificateStore` so background ACME renewals hot-swap L4 certificates atomically without restarting listeners or dropping open L4 TCP/TLS tunnels, exported L4 ACME certificate expiries in `raddy_cert_expiry_seconds{host="<sni>"}`, and preserved active ACME renewal loops across failed `SIGUSR1` reloads (`H-02`).

## [0.6.0-rc.15] - 2026-12-21

### Added

- **Lock-free per-site, per-Layer-4-stream & HTTP bandwidth telemetry (`src/metrics.rs`, `src/server.rs`, `src/http1_proxy_fast.rs`, `src/static_files.rs`, `src/static_server.rs`, `src/stream.rs`, `src/runtime.rs`, `tests/phase8_telemetry.rs`)**:
  - Added global HTTP/HTTPS wire bandwidth counters `raddy_http_bytes_in_total` and `raddy_http_bytes_out_total` (JSON: `"http_bytes_in_total"`, `"http_bytes_out_total"`).
  - Pre-bound lock-free `Arc<SiteMetrics>` (`AtomicU64` / `AtomicI64`, `Ordering::Relaxed` — zero hot-path `Mutex`, `RwLock`, or `HashMap` lookups) onto every configured site block (`site`, `tls`, `active_requests`, status-class `requests` `2xx`/`3xx`/`4xx`/`5xx`, `bytes_in`, `bytes_out`, `upstream_errors`, `rate_limited`, `waf_blocked`, `duration_micros_sum`, `duration_count`, and 7-bucket `latency_buckets_ms` `<=1ms..>2000ms`), instrumented across Hyper HTTP/1.1 & HTTP/2, streaming request/response bodies (`UploadBody`, `MeteredResponseBody`), WebSocket relays (`WsRelay`), resumable XHTTP, fast-path HTTP/1.1 reverse proxy (`http1_proxy_fast`), and fast-path static file serving (`static_server`).
  - Enforced strictly bounded cardinality by attributing unmatched `Host` headers to a single pre-allocated `"_unmatched"` bucket (emitted only when unmatched traffic is non-zero) so arbitrary scanner `Host` headers can never cause memory growth.
  - Added per-Layer-4 route/SNI rule telemetry (`StreamRouteMetrics`: `listener`, `sni`, `mode` in `"tcp" | "tls_passthrough" | "tls_terminate"`, `active_conns`, `total_conns`, `bytes_in`, `bytes_out`, `dial_errors`) alongside `"l4_backends"` in `GET /metrics?format=json` and `raddy_site_*` / `raddy_stream_route_*` Prometheus series.
  - Preserved per-site `(site, tls)` and per-stream `(listener, sni, mode)` counters monotonically across `SIGUSR1` configuration reloads while pruning removed sites and stream routes.

## [0.6.0-rc.14] - 2026-12-20

### Added

- **Caddy-style `tls internal` and persistent 2-tier Local PKI (`src/local_pki.rs`, `src/config.rs`, `src/caddyfile/builder.rs`, `src/acme.rs`, `src/runtime.rs`, `src/server.rs`, `src/static_files.rs`, `deploy/raddy.service`)**:
  - Added full Caddy-style `tls internal` support across HTTP/HTTPS site blocks (named domains, wildcards `*.example.local`, IPv4/IPv6 literals `https://127.0.0.1:8443` / `https://[::1]:8443`, mixed `http://localhost, https://localhost` multi-address blocks, catchall/hostless `https://*` and `:8443`, `tls internal { on_demand }`, and `tls { issuer internal; on_demand }`), Layer 4 TLS termination (`tls://host:port { tls internal; ... }`, `tcp://:port { tls internal; ... }`, `layer4 { :port { tls internal; ... } }`), and JSON configuration (`"tls_internal": true` / `"internal": true` and `"tls_on_demand": true` / `"on_demand": true` on both `sites` and `tls_terminate` `streams`).
  - Implemented a 2-tier ECDSA P-256 local Certificate Authority matching Caddy's hierarchy: a 10-year Root CA (`Raddy Local Authority - ECC Root`) and a 60-day auto-renewed Intermediate CA (`Raddy Local Authority - ECC Intermediate`), persisted under `<data_dir>/pki/local/{root.crt,root.key,intermediate.crt,intermediate.key}` (`0644` certificates, `0600` private keys) with `<data_dir>` resolved from `RADDY_DATA_DIR`, explicit `data_dir`, `$STATE_DIRECTORY` / `/var/lib/raddy`, `/data`, or `~/.local/share/raddy`.
  - Minted ECDSA P-256 end-entity leaf certificates (`BasicConstraints: CA:FALSE`, `KeyUsage::DigitalSignature`, `ExtendedKeyUsage::ServerAuth`, full `leaf + intermediate` chain) with proper `SanType::IpAddress` for IPv4/IPv6 literals and `SanType::DnsName` for DNS/wildcard hosts.
  - Added automatic on-demand per-SNI leaf minting with a bounded `1,024`-entry LRU cache and strict RFC DNS SNI validation on catchall/hostless `tls internal` listeners (`*` / `:port`) and `tls internal { on_demand }`, serving a multi-SAN `localhost` / `127.0.0.1` / `::1` fallback leaf when clients connect without SNI or by raw IP.
  - Guaranteed offline zero-side-effect `raddy validate`, automatic in-memory ephemeral CA fallback when storage is read-only, `INFO` logging of the `root.crt` path on activation, `SIGUSR1` reload preservation of the Root/Intermediate CA and cached leaves, background leaf & intermediate renewal, `raddy_cert_expiry_seconds` Prometheus export, and static-file webroot protection of `<data_dir>/pki/local` keys.

## [0.6.0-rc.13] - 2026-12-20

### Added

- **Build provenance, `/readyz` readiness probe, and systemd metrics socket defaults (`build.rs`, `src/metrics.rs`, `src/config.rs`, `src/runtime.rs`, `src/main.rs`, `deploy/raddy.service`, `Dockerfile`)**:
  - Embedded git commit SHA (`RADDY_GIT_COMMIT`) into `raddy --version` (`raddy 0.6.0-rc.13 (<sha>)`), JSON `/metrics` (`"version"` and `"commit"`), and Prometheus `raddy_build_info{version,commit} 1`.
  - Added `GET /readyz` on the metrics listener returning `200 OK` (`ready\n`) while active and `503 Service Unavailable` (`draining\n`) during `SIGTERM` / `SIGUSR2` drain; kept the metrics listener active throughout the graceful shutdown drain window and emitted `sd_notify("STOPPING=1")` on shutdown.
  - Added `RuntimeDirectory=raddy` (`0750`) to `deploy/raddy.service`, mode `0660` on Unix metrics sockets (allowing `Group=raddy` agents to scrape without root), and automatic fallback from read-only config directories (such as `/etc/raddy` under `ProtectSystem=strict`) to `$RUNTIME_DIRECTORY/metrics.sock` or `/run/raddy/metrics.sock`.

### Fixed

- **Resumable XHTTP (`xhttp_resumption`) compatibility with live Xray-core & Ferrum (`src/xhttp_session.rs`, `src/server.rs`)**:
  - Held upstream `stream-up` `POST` streams and `H2StreamPermit`s alive across immediate `200 OK` response headers until the uplink body stream completes instead of prematurely closing `uplink_sender`.
  - Deferred `stream-up` upstream `POST` spawning until a sequence-less `POST` arrives, forwarded `packet-up` (`POST /{prefix}/{id}/{seq}`) packets in sequence order to `/{prefix}/{id}/{seq}` (without `Content-Length` on `h2c`), pinned each session to a consistent upstream backend, and normalized header-only `X-Raddy-Session` paths to `/{prefix}/{id}[/{seq}]`.
- **RU bridge active end-to-end probe (`external_ferrum`) compatibility with Ferrum `0.29.0` & Xray `26.11.9` (`src/bridge_probe.rs`, `tests/xray_soak.py`)**:
  - Switched `external_ferrum` generated outbound config to `freedom` (`"network": "raw"`, `"security": "tls"`, `"fingerprint": "chrome"`, `"finalRules": [{"action": "allow"}]`) with cleartext HTTP/2 (automatic HTTP/1.1 fallback on ALPN/preface mismatch) over password-authenticated local SOCKS5 (`0700`/`0600`), eliminating double TLS+XHTTP wrapping.
  - Replaced removed `"allowInsecure": true` with cached leaf-DER `pinnedPeerCertSha256` (with automatic pin refresh on certificate rotation) and captured bounded `stdout` + `stderr` for accurate `Tcp`/`Tls`/`Xhttp`/`Stall` failure stage classification.
  - Updated `tests/xray_soak.py` with a 2-certificate PKI (`CA:TRUE` root + `CA:FALSE` SAN leaf for `rustls-webpki`), automatic `h2c://` upstream selection for Xray `stream-up`/`stream-one`, `--xray-bin`, isolated `metrics_addr`, `raddy_process_open_fds` `/metrics` fallback under `setcap`, and preflight retry riding through REALITY `PostConfig`.
- **HTTP/2 0-stream idle timeout, Rapid Reset cap & bounded drain (`src/server.rs`)**:
  - Enforced `client_header_timeout` (pre-first-stream) and `keepalive_timeout` (0 active streams) on HTTP/2 connections without sending unsolicited `PING` frames when `h2_keepalive_interval` is `off`, locked `.max_pending_accept_reset_streams(Some(20))`, and bounded post-`GOAWAY` `PING ACK` wait to `250 ms` once in-flight HTTP/2 streams reach zero.
- **Multi-upstream pre-send failover & client-disconnect classification (`src/http1_pool.rs`, `src/h2c_pool.rs`, `src/server.rs`)**:
  - Added `request_recoverable` across `http1_pool`, `h2c_pool`, and `ProxyClients` so pre-send connect/pool failures recover the untouched streaming `Body` (`gRPC`, `XHTTP`, chunked `POST`) and immediately fail over to the next healthy upstream instead of returning `502`.
  - Classified mid-upload client body disconnects (`UploadBody`) as `400 Bad Request` without incrementing `raddy_upstream_errors_total` or tripping passive upstream `fail_duration` cooldowns.
- **HTTP parser, hop-by-hop header & Caddyfile parity fixes (`src/server.rs`, `src/http1_pool.rs`, `src/http1_proxy_fast.rs`, `src/mesh.rs`, `src/caddyfile/builder.rs`, `src/main.rs`, `src/config.rs`)**:
  - Raised upstream HTTP/1.1 client `max_headers` from `100` to `1024` (matching `http1_proxy_fast`), capped inbound HTTP/1.1 server `max_headers` at `256`, stripped `Proxy-Connection` across both HTTP/1.1 proxy paths, hardened `mesh::strip_hop_by_hop_headers` against non-ASCII `Connection:` bytes and `Content-Length`/`Host` smuggling while stripping `Trailer`, allowed `tls` inside mixed `http://..., https://...` multi-address site blocks, and ran `apply_default_metrics_addr` before `config.validate()` across `run`, `validate`, and `SIGUSR1` reload.
- **Log noise & REALITY probe classification (`src/server.rs`, `src/tls_log.rs`)**:
  - Downgraded client header/idle read timeouts in `log_connection_result` and `IllegalMiddleboxChangeCipherSpec` probes (emitted by Xray REALITY startup `PostConfig` checks) to `debug` without polluting `/debug/failed-hellos`.
- **Large-body HTTPS proxy, 1 MiB H2 static thread count & 1 KiB HTTP static hot-path (`src/http1_proxy_fast.rs`, `src/server.rs`, `src/static_server.rs`, `src/static_files.rs`)**:
  - Expanded `http1_proxy_fast` response body relay buffers up to `64 KiB` so TLS 1.3 seals full `16 KiB` records instead of `8 KiB` records (raising collocated 2-VM `c2d-standard-4` HTTPS HTTP/1.1 throughput to `827.2 MiB/s` on `64 KiB` GET, `719.3 MiB/s` on `64 KiB` POST, and `1,169.9 MiB/s` on `1 MiB` GET with `16.1×` lower 1-VM p99 latency), added a `5 ms` multi-record read window for `<= 64 KiB` TLS `POST` bodies, replaced uncached `tokio::fs::File` streaming with semaphore-bounded (`32` permits) `256 KiB` `pread` (`FileExt::read_at`) chunks (cutting `1 MiB` H2 static peak threads by `73.5%` from `351` to `93–95` and RSS by `83.2%` to `66.8 MiB`), and eliminated redundant keep-alive `EAGAIN` reads and cross-core static-cache `RwLock` bounces on `static_server` (`119,302 RPS`, `2.45×` nginx).
- **Dependency security & test harnesses (`Cargo.lock`, `tests/dns_reconnect.sh`, `tests/benchmark.py`, `tests/benchmark_charts.py`, `tests/release_bench/bench_stable.py`)**:
  - Updated `serde_json` to `1.0.157` and `url` to `2.5.9` (`cargo audit` clean), fixed `tests/dns_reconnect.sh` under `sudo` and Ubuntu AppArmor userns restrictions, restored default nginx TLS session tickets in `tests/benchmark.py` proxy mode, ordered benchmark CPU pinning by distinct physical cores, and fixed version parsing in `tests/benchmark_charts.py`.

## [0.6.0-rc.12] - 2026-12-19

### Changed

- **Default Unix domain socket `metrics_addr` & CLI/env overrides (`src/config.rs`, `src/runtime.rs`, `src/metrics.rs`, `src/main.rs`)**:
  - Defaulted `metrics_addr` to `<config_dir>/metrics.sock` when omitted (`metrics_addr off` disables metrics; `--metrics-addr` / `RADDY_METRICS_ADDR` override config), binding Unix metrics sockets atomically before `chmod` and unlinking them cleanly on shutdown or port swap.

## [0.6.0-rc.11] - 2026-12-19

### Added

- **Layer 4 TLS termination (`StreamMode::TlsTerminate`, `src/stream.rs`, `src/runtime.rs`, `src/acme.rs`, `src/config.rs`, `src/caddyfile/builder.rs`, `src/static_files.rs`)**:
  - Added full L4 TLS-termination streams (analogous to Nginx `stream { listen 443 ssl; proxy_pass ...; }`) supporting `tcp://:port { tls <cert> <key>; proxy ... }`, SNI-routed `tls://host:port { tls <cert> <key>; proxy ... }`, `layer4 { :port { tls <cert> <key>; ... } }`, and JSON `"type": "tls_terminate"`.
  - Supports multi-certificate SAN/wildcard SNI selection (with explicit catch-all `*` fallback cert precedence), per-route `tls_alpn` isolation (RFC 7301 length validation), PROXY protocol v1/v2 upstream headers, TCP & Unix socket upstreams, active health checks, `remote_ip` allowlists, shared-port SNI multiplexing alongside `https://` and `tls_passthrough`, `HandshakeLog` / `packet_shaping` / `probe_detector` / `blocking_telemetry` integration, `/metrics` certificate expiry export (`raddy_cert_expiry_seconds`), and static-file webroot protection of stream certificates/keys.
- **Time-since-reload metric (`src/metrics.rs`, `src/main.rs`)**:
  - Added `since_reload_seconds` (JSON) and `raddy_uptime_since_reload_seconds` (Prometheus gauge) tracking seconds since process start or the most recent successful `SIGUSR1` reload.

### Fixed

- **L4 TLS bidirectional relay flush & backpressure (`src/stream.rs`)**:
  - Added `need_flush` tracking and `poll_flush` propagation in `BiCopy` / `Direction`, eliminating keep-alive TLS backpressure deadlocks and raising bulk L4 TLS-termination throughput to `1 563–1 608 MiB/s` (+112%–153%) with zero errors across 60s mixed VLESS+TCP+TLS soak tests.
- **L4 TLS termination hardening (`src/runtime.rs`, `src/stream.rs`, `src/caddyfile/builder.rs`, `src/config.rs`)**:
  - Normalized omitted `sni` to `*` on JSON `tls_terminate` routes, preserved HTTPS ACME renewal tasks when a `SIGUSR1` reload fails on an invalid L4 certificate, prevented `TlsTerminate` active `xhttp` probes from inheriting client SNI, resolved relative `tls` paths against the defining source file, prioritized IP-filtered routes over unconditional routes across `TlsTerminate`/`TlsPassthrough`, propagated shutdown drain tokens into shared-port handshakes, enforced a single shared `handshake_timeout` budget across `read_sni` + TLS accept, took the max handshake buffer/timeout across co-located stream handlers, and kept `serve()` futures compact via `Box::pin`.

## [0.6.0-rc.10] - 2026-12-19

### Added

- **Multi-TLS certificates per site block (`src/config.rs`, `src/caddyfile/builder.rs`, `src/acme.rs`, `src/static_files.rs`, `src/runtime.rs`)**:
  - Sites can now declare multiple `tls <cert> <key>` directives (JSON: `certificates: [{ certificate_file, private_key_file }]`) inside a single site block—including `https://*` catchall sites—with automatic SNI certificate selection prioritizing exact SAN → single-label wildcard SAN → configured host → fallback, expiry metrics across all SAN entries, and protection of every configured certificate/key from static file serving.
- **Resumable XHTTP sessions (B6, `src/xhttp_session.rs`, `src/server.rs`)**:
  - Decoupled XHTTP upstream sessions from client TCP connections via session IDs (minimum length 16), byte offsets, bounded per-session/global ring buffers for GET resume, bounded packet-up buffering, idle timeout, and `TCP_INFO`-driven stall reconnect signaling.
- **Signed client blocking reports (B7, `src/client_reports.rs`, `deploy/prometheus-blocking-alerts.yml`)**:
  - Added an HMAC-signed client report endpoint behind the XHTTP path with replay deduplication, transient MMDB ASN lookup (zero client IPs stored in memory, logs, or metrics), bounded-cardinality Prometheus metrics, and `RaddyClientReportedEntryMultiAsnFailure` alerting.
- **Per-entry telemetry & dynamic listener bind/unbind (B8, `src/runtime.rs`, `src/stream.rs`, `src/blocking_telemetry.rs`)**:
  - Added `local_addr` and `sni` labels on blocking/entry metrics (`raddy_entry_*`) and zero-restart listener add/remove on `SIGUSR1` using `IP_FREEBIND` / `IPV6_FREEBIND`.
- **Experimental packet shaping (B9, `src/shaping.rs`)**:
  - Added rule-matched (subnet, SNI, connection fraction) TLS record sizing (`apply_tls_record_limit`), chunked/paced initial sends, and per-variant A/B telemetry while preserving RFC 9113 HTTP/2 flow-control safety.
- **Front-to-exit mesh forwarding (B10, `src/mesh.rs`, `src/server.rs`)**:
  - Added signed 29-byte `X-Padding` transit markers, pooled `h2c` forwarding with PROXY protocol v2 client IP propagation, transit bandwidth limits, and cross-entry `B6` session continuity.
- **Core health probing & restart resilience (B11, `src/server.rs`, `src/xhttp_session.rs`)**:
  - Added active `h2c` core socket health checks, transparent S3 `403` decoy fallback instead of `502` when the core is down (`RaddyCoreUnhealthy`), and preservation of client TLS/XHTTP sessions across core restarts.
- **Deficit Round Robin (DRR) outbound fair sharing (B12, `src/drr.rs`)**:
  - Added per-session/per-IP DRR scheduling with interactive-stream priority, fairness cap, and optional per-user/node rate caps.
- **Active probe detector (B13, `src/probe_detector.rs`)**:
  - Detects SNI/no-SNI pairs within `<= 10 ms`, path enumeration, and malformed ALPN bursts with per-IP auto-masking (escalating to `/24` / `/48` only at `>= 3` distinct IPs) and `RaddyActiveProbeDetected` alerts.
- **RU bridge active end-to-end probe (B14, `src/bridge_probe.rs`, `src/stream.rs`)**:
  - Periodic 160 KiB XHTTP probe from bridge nodes (with `ferrum` binary support, isolated `0700`/`0600` temp workspace, RFC 1929 SOCKS5 auth, and `kill_on_drop`) that emits `RaddyBridgeProbeEntryDown` and automatically drains failing entries.
- **Deep stateless S3 decoy mode (B15, `src/s3_decoy.rs`)**:
  - Built-in no-access S3 decoy producing S3-consistent XML errors, `x-amz-*` headers, `ListBuckets`, `SignatureDoesNotMatch`, region `400`, `HEAD`, CORS `OPTIONS`, `/?location`, `console`, and catchall responses.

### Changed

- **Fixed HTTP/2 upload window bottleneck (`src/server.rs`, `src/nginx_parity.rs`, `src/config.rs`)**:
  - Raised default `h2_stream_window_limit` to `4 MiB` (adaptive outside nginx profile); in `profile nginx-1.28-openssl-3`, advertises `SETTINGS_INITIAL_WINDOW_SIZE = 65536` on the wire while expanding stream windows via `WINDOW_UPDATE` up to the configured buffer so high-RTT uploads run at full throughput.
- **Performance optimizations (`src/static_files.rs`, `src/runtime.rs`, `src/http1_pool.rs`, `src/h2c_pool.rs`, `src/server.rs`)**:
  - Raised `MAX_CACHED_BODY` from `16 KiB` to `128 KiB` (with a `64 MiB` global cache cap), enabled `TCP_NODELAY` on accepted client sockets, raised HTTP/1 idle pool limits from `128` to `512`, and added `h2c` pool scale-out on `Poll::Pending` with bounded windows (`32 MiB` conn / `8 MiB` Exclusive) and idle sweeping—cutting 64 KiB H2 static CPU by ~65%, RSS by ~66%, and thread count by ~95% while improving plain HTTP/1.1 static throughput by +31.6% and H2→H1 proxy RPS by +14.6%.

### Fixed

- **Hardened `SIGUSR2` binary upgrade & systemd integration (`src/runtime.rs`, `deploy/raddy.service`, `src/metrics.rs`)**:
  - Spawns replacements via `upgrade_binary` / `argv[0]` instead of `/proc/self/exe` `(deleted)`, adds pure-Rust `sd_notify` (`Type=notify`, `READY=1`, `RELOADING=1`, `MAINPID=`), sends HTTP/2 `GOAWAY` at drain start, reports `raddy_draining_connections` across processes via `RADDY_DRAIN_STATUS_FD`, uses cancel-safe `UpgradeChildGuard` with `O_CLOEXEC`, and removes `unsafe env::remove_var`.
- **Upgraded TSPU blocking telemetry to `TCP_INFO` (`src/blocking_telemetry.rs`, `deploy/prometheus-blocking-alerts.yml`)**:
  - Measures confirmed client bytes via `tcpi_bytes_acked` and send-queue depth via `TIOCOUTQ` across HTTP/2, HTTP/1, fast-path, and uploads, adds stall detection (`raddy_tcp_stalls_total`, `RaddyTspuTcpStallSpike`), and hardens the MMDB decoder with checked arithmetic and decode-step/container budgets.
- **Closed remaining nginx wire-parity & stability gaps (`src/nginx_parity.rs`, `src/server.rs`, `src/http1_proxy_fast.rs`, `src/stream.rs`, `tests/nginx_parity.py`)**:
  - Closed all 10 post-rc.9 nginx parity gaps (60s pre-ClientHello / silent-close timeouts, 75s keep-alive, immediate 400 on plaintext junk on `:443`, upstream `Server` override, 8 KiB URI 414/400 before proxy, preserved case/order on `respond`/`header`, 32-hex `{request_id}`, HTTP/1.0 `HTTP/1.1` + `Connection: close`, and expanded `tests/nginx_parity.py` H2 probes passing with 0 diffs on nginx 1.24+).
  - Fixed slice panic on headerless `204`/`304` responses in `nginx_parity.rs`, expanded ClientHello SNI buffer beyond 1.7 KB for post-quantum keys, switched HTTP/1 proxy nginx-profile body relay to zero-copy, fixed idle WebSocket/SSE termination by disabling keep-alive timers during in-flight/upgraded streams, fixed duplicate `Host` header on HTTPS H2 upstreams with `tls_server_name`, fixed `s3_decoy false/off`, validated `server_header`, and improved L4 `xhttp` expected-status probes and `lowest_latency` load distribution.
- **WAF & security hardening (`src/waf.rs`, `src/server.rs`, `src/rate_limit.rs`, `src/cloudflare.rs`, `src/hostup.rs`)**:
  - Fixed SecLang `pass` vs `allow` semantics, implemented default `ProcessPartial` body inspection with safe replay, moved inspectable content-type checks to a fail-closed binary deny-list, moved B6/B10/B7 behind route/host validation, randomized rate-limit shard keys with CSPRNG, and blocked `.`/`..` segments in DNS API URL builders.

## [0.6.0-rc.9] - 2026-12-17

### Added

- **Full nginx wire-parity profile (`profile nginx-1.28-openssl-3`, `src/nginx_parity.rs`, `src/config.rs`, `src/server.rs`, `src/http1_proxy_fast.rs`)**:
  - Added composite global `profile nginx-1.28-openssl-3` (plus individual knobs `http1_profile nginx`, `server_header <value|off>`, `client_header_timeout <dur|off>`, `keepalive_timeout <dur|off>`, `tls_ciphers <suites...>`, and `tls_prefer_server_ciphers on|off`).
  - **HTTP/1.1 nginx parity (A3)**: Canonical Title-Case header names, exact nginx header order (`Server`, `Date`, `Content-Type`, `Content-Length`, `Last-Modified`, `Connection`, `ETag`, `Transfer-Encoding`, then custom/`add_header` headers), `Server: nginx` on `respond`, catchall, and proxied responses, byte-identical nginx HTML error pages (`400`, `404`, `408`, `413`, `414`, `494`, and `497` for plain HTTP on an HTTPS port), and immediate TCP close after `400` (including missing-`Host` `400` and malformed requests).
  - **HTTP/2 nginx wire preface parity (A4)**: `NginxH2PrefaceStream` strips hyper's extra `SETTINGS_MAX_HEADER_LIST_SIZE` (ID 6), defaults `h2_profile nginx` to `3=128, 4=65536, 5=16777215` with `WINDOW_UPDATE 2147418112` (`initial_connection_window_size = 2147483647`), and emits frames in exact nginx order `SETTINGS → WINDOW_UPDATE → SETTINGS ACK` before switching to zero-copy passthrough.
  - **TLS 1.2 & TLS 1.3 server cipher preference ordering (A5)**: Added `tls_cipher_preference nginx` (OpenSSL 3 / nginx ordering: TLS 1.3 `AES_256_GCM → CHACHA20 → AES_128_GCM`; TLS 1.2 `ECDHE-ECDSA-AES128-GCM → ECDHE-RSA-AES128-GCM → AES256 → CHACHA20`), explicit `tls_ciphers` (OpenSSL colon-separated or space-separated list), and `tls_prefer_server_ciphers on|off`.
  - **Automated nginx-vs-Raddy side-by-side wire diff harness (`tests/nginx_parity.py`, `.github/workflows/ci.yml`)**: Runs real `nginx` alongside `raddy` in CI and compares HTTP/1.1 responses, error pages, ALPN behavior, catchall/SNI handling, and HTTP/2 preface frames byte-for-byte.
- **Server-side blocking & censorship telemetry (`blocking_telemetry`, `src/blocking_telemetry.rs`, `deploy/prometheus-blocking-alerts.yml`)**:
  - Added privacy-preserving `/24` (IPv4) / `/48` (IPv6) and local MaxMind DB v2 ASN lookup (`asn_db <path.mmdb>`, pure-Rust zero-network reader) with bounded-cardinality top-N ASN + `other` Prometheus metrics: `raddy_tls_handshakes_started_total`, `raddy_tls_handshakes_completed_total`, `raddy_tls_handshakes_failed_total{reason=rst|eof|timeout|alert|other}`, `raddy_tunnel_drops_small_total{bucket=under_14k|14k_64k|over_64k}`, and `raddy_tunnel_ttfb_seconds` histogram.
  - Added optional failed-`ClientHello` ring buffer (`failed_hello_ring <N>`) exposed at `/debug/failed-hellos` and subnet summary at `/debug/blocking` (never storing full client IPs), plus ready-to-use Prometheus alert rules in `deploy/prometheus-blocking-alerts.yml`.
- **Zero-downtime binary upgrade via `SIGUSR2` (`src/runtime.rs`, `src/main.rs`, `src/metrics.rs`)**:
  - Retains active listener and metrics sockets so `SIGUSR2` duplicates FDs (clearing `FD_CLOEXEC`), passes `RADDY_INHERITED_FDS` + readiness pipe `RADDY_UPGRADE_READY_FD` to the replacement binary, automatically rolls back if the child fails within `upgrade_timeout` (default `30s`), and drains existing long-lived tunnels in the old process up to `upgrade_drain_timeout` (default `3600s`) without breaking active connections, exporting `raddy_draining_connections`.
- **Layer 4 HAProxy bridge replacement (`src/stream.rs`, `src/metrics.rs`, `src/caddyfile/builder.rs`)**:
  - Added Layer 4 `lb_policy round_robin | least_conn | lowest_latency | ip_hash`, EWMA connect/probe latency tracking, active `tcp | tls | xhttp` health probes (`health_check_type`, `health_tls_sni`, `health_http_path`, `health_rise`, `health_fall`, enabled even for single-upstream routes), and per-backend Prometheus metrics (`raddy_l4_backend_healthy`, `raddy_l4_backend_active_connections`, `raddy_l4_backend_connections_total`, `raddy_l4_backend_dial_errors_total`, `raddy_l4_backend_latency_ms`).
- **Automated CHANGELOG extraction in GitHub Releases (`.github/workflows/release.yml`, A7)**: Release descriptions are now populated directly from the matching `CHANGELOG.md` section.

### Fixed

- **Fixed inverted `tls_alpn_mode nginx` behavior & restored `strict` default (A1, `src/server.rs`, `src/config.rs`)**: `tls_alpn_mode nginx` now sends fatal `no_application_protocol` on unknown ALPN (matching nginx 1.21.4+), accepts `http/1.0` and `http/0.9`, and uses `TlsAcceptor` directly without `LazyConfigAcceptor`. The previous unknown-ALPN fallback is preserved as `tls_alpn_mode permissive`, and default returns to `strict` (rc.7 behavior).
- **Fixed `rc.8` 1,500-tunnel memory regression and tightened per-tunnel future sizes (A2/B5, `src/server.rs`, `src/h2c_pool.rs`, `src/stream.rs`)**:
  - Removed `LazyConfigAcceptor` from the default TLS accept path, boxed the TLS handshake and cold HTTP/HTTPS/stream branches, unified `Server::handle`'s dual `handle_inner` await points (shrinking `Server::handle` from 18.6 KiB to 1.2 KiB in debug builds), and tightened `Exclusive` `h2c` client defaults (`max_concurrent_reset_streams(1)`, `max_pending_accept_reset_streams(1)`, `max_send_buf_size(256 KiB)`).
  - Added future-size regression guard tests in `src/server.rs` and `src/runtime.rs`.
- **Fixed A6 code-review items (`src/server.rs`, `src/h2c_pool.rs`, `src/caddyfile/builder.rs`, `src/config.rs`)**:
  - **Pooled TLS connections to HTTPS upstreams with `tls_server_name` (A6.1)**: Replaced per-request TCP+TLS dialing with a bounded per-SNI `hyper_rustls::FixedServerNameResolver` client pool (128 entries).
  - **Configurable stale-keepalive `h2c` GET retry (A6.2)**: Added `h2c_retry_stale_get on|off` globally and per `reverse_proxy` / `transport http` (keeping RFC 9113 `REFUSED_STREAM` retries active).
  - **Fixed `log_level <filter>` parsing (A6.3)**: `log_level` now validates full `tracing_subscriber::EnvFilter` expressions (e.g., `raddy=debug,hyper=warn`) in both Caddyfile and JSON config validation.
  - **Preserved HTTP/1 fast path when a route sets `access_log` (A6.4)**: `resolve_fast_proxy_routes` tracks per-route `access_log` state instead of disabling the HTTP/1 fast path site-wide; `static_site` and `resolve_fast_proxy` now also honor site-level `access_log` overrides accurately.
  - **Expanded wire-level integration tests (`tests/v06_rc9_parity.py`)**: Covers ALPN modes, HTTP/1.1 nginx headers/errors, HTTP/2 SETTINGS & frame order, TLS 1.2/1.3 cipher selection, `tls_session_tickets off` on the wire, catchall + L4 passthrough on the same port, per-SNI TLS pooling, `h2c_retry_stale_get` on/off, `blocking_telemetry`, `SIGUSR2` upgrade, and L4 active-probe failover.

## [0.6.0-rc.8] - 2026-12-15

### Added

- **Catchall TLS fallback (`https://*` / `https://*:PORT`, `src/acme.rs`, `src/server.rs`, `src/caddyfile/builder.rs`)**: Unknown SNI and SNI-less TLS connections on a listener with a `*` HTTPS catchall site now complete the TLS handshake using the catchall site's PEM certificate and serve its configured HTTP response (and `handle_errors 400` for missing/malformed `Host`), matching `nginx`'s `default_server` behavior instead of aborting the handshake. Coexists cleanly with exact/wildcard Layer 4 TLS passthrough routes on the same `:443` listener.
- **Upstream HTTPS TLS verification & SNI override (`src/config.rs`, `src/caddyfile/builder.rs`, `src/server.rs`)**: Added `tls_insecure_skip_verify`, `tls_trusted_ca_certs <path>` (resolved relative to config dir and tracked in `source_files` for `SIGUSR1` reload), and `tls_server_name <name|{http.request.host}|{host}>` inside both `reverse_proxy { ... }` and `reverse_proxy { transport http { ... } }`, enabling self-signed local HTTPS decoy backends (`https://127.0.0.1:8443`) with dynamic client-`Host` SNI matching `nginx` `proxy_ssl_verify off; proxy_ssl_name $host`.
- **TLS & HTTP/2 probe-parity controls (`src/config.rs`, `src/caddyfile/builder.rs`, `src/server.rs`, `src/h2c_pool.rs`)**:
  - Added global `tls_min_version 1.2 | 1.3`, `tls_session_tickets on | off` (disabling both TLS 1.3 `NewSessionTicket` and TLS 1.2 session resumption when `off`), and `tls_alpn_mode nginx | strict` (default **`nginx`**: unknown/unsupported client ALPN lists succeed without a fatal `no_application_protocol` alert and fall back to HTTP/1.1, matching `nginx`).
  - Added global `h2_profile default | nginx` (`nginx` preset: `max_concurrent_streams 128`, `64 KiB` stream window, `1 MiB` connection window), plus explicit `h2_max_concurrent_streams`, `h2_initial_stream_window_size`, `h2_initial_connection_window_size`, `h2c_initial_stream_window_size`, and `h2c_initial_connection_window_size`.
- **Upstream pool queue metrics & slow-wait warnings (`src/metrics.rs`, `src/h2c_pool.rs`)**: Exported `raddy_pool_waiters`, `raddy_pool_active_conns`, `raddy_pool_active_streams`, `raddy_pool_acquire_errors_total`, and `raddy_pool_acquire_timeouts_total` in both Prometheus (`0.0.4`) and JSON `/metrics`, plus a `warn!` log when a multiplexed pool caller waits longer than 5 seconds for a slot.
- **Custom `respond` headers, `{request_id}`, configurable `tcp_keepalive`, `log_level`, and per-route `access_log` (`src/config.rs`, `src/routes.rs`, `src/caddyfile/builder.rs`, `src/server.rs`, `src/stream.rs`, `src/http1_proxy_fast.rs`, `src/main.rs`)**:
  - Added `header <Name> <Value>` inside `respond ... { ... }` and lock-free 16-hex `{request_id}` / `{http.request.uuid}` (plus `{host}`, `{method}`, `{remote_ip}`) expansion shared across response headers and body (enabling S3-style `403` XML `AccessDenied` with matching `x-amz-request-id` and `<RequestId>`).
  - Added global `tcp_keepalive off | <idle> [<interval> [<retries>]]` applied across client HTTP/HTTPS/stream sockets and outbound HTTP/1, HTTP/2, `h2c`, and L4 TCP sockets.
  - Added global `log_level <trace|debug|info|warn|error|filter>` (applied at startup and on `SIGUSR1` when `RUST_LOG` is unset) and site-/route-level `access_log on | off` (allowing silent secret routes while logging normal traffic).
- **Hardened systemd unit (`deploy/raddy.service`) & updated `SECURITY.md`**: Added a production systemd service file with `LimitNOFILE=65535`, `CAP_NET_BIND_SERVICE`, `ExecReload=/bin/kill -USR1 $MAINPID`, and full systemd sandboxing.

### Fixed

- **Restored `REFUSED_STREAM` retry on freshly dialed `Exclusive` `h2c` connections & stale keepalive retry after upstream restart (`src/h2c_pool.rs`)**: Fixed the `rc.7` regression where `clone_empty_request_parts` was skipped on freshly dialed `Exclusive` connections; empty-body requests receiving `RST_STREAM(REFUSED_STREAM)` now transparently retry on all attempts, and idempotent empty-body requests (`GET`/`HEAD`/`OPTIONS`) encountering a broken pipe / reset on a stale reused keepalive `h2c` socket automatically retry on a fresh dial (100/100 recovery after upstream restart).
- **Prevented client-spoofed `X-Forwarded-For` leakage behind dedicated trusted proxy headers (`src/server.rs`, `src/http1_proxy_fast.rs`)**: When a trusted proxy provides an authoritative non-XFF `client_ip_header` (such as `CF-Connecting-IP`), Raddy now rebuilds `X-Forwarded-For` cleanly as `<client_ip>, <peer_ip>` instead of prepending any untrusted client-supplied `X-Forwarded-For` entries (preserving trusted multi-hop chains when only `X-Forwarded-For` is configured).
- **Expanded unit & integration test coverage (`src/h2c_pool.rs`, `src/server.rs`, `src/http1_proxy_fast.rs`, `src/caddyfile/tests.rs`)**: Added unit tests for `REFUSED_STREAM` on fresh exclusive connections, pool queue/active/error metrics, `UploadProgress` + `stop_tracking`, IP-only vs snapshot `header_up`, catchall unknown/empty SNI + custom 400 error handling, upstream HTTPS skip-verify/custom-CA/dynamic-SNI, TLS 1.3-only / session-tickets-off / nginx ALPN mode, `respond` headers + `{request_id}`, and per-route `access_log off`.

## [0.6.0-rc.7] - 2026-12-15

### Changed

- **HTTP/2 & `h2c` streaming CPU, latency, and tunnel memory optimization (`src/server.rs`, `src/h2c_pool.rs`, `src/main.rs`)**:
  - **Eliminated per-frame `watch` lock & clock overhead on upload (`src/server.rs`)**: Replaced `tokio::sync::watch::channel<Instant>` + `Arc<AtomicBool>` in `UploadBody`/`UpstreamBody` with a single lock-free `Arc<UploadProgress>` and disabled per-frame timestamping as soon as response headers arrive when `stream_idle_timeout` is `off` (default), eliminating ~90k `RwLock` + `clock_gettime` operations/sec on high-throughput `stream-up` uploads.
  - **Eliminated `H2FrameSnooper` & unused per-connection allocations in `Exclusive` `h2c` mode (`src/h2c_pool.rs`)**: Switched `max_streams_per_conn = 1` from `Active` + `ConnState` + `H2FrameSnooper` (5 heap `Arc`s + per-read frame parsing) to lightweight `ExclusiveConn` (1 `Arc<AtomicBool>`, direct `TokioIo` without snooping), synchronous `ExclusiveIdle::take_ready`, `header_table_size(0)` (saving ~4–8 KiB per tunnel), and skipped `clone_empty_request_parts` on fresh dials.
  - **Eliminated redundant `HeaderMap`/`Uri` cloning on `header_up {client_ip}` (`src/server.rs`)**: Skipped cloning `attempt.headers` and `attempt.uri` whenever dynamic `header_up` rules only reference IP placeholders (`{client_ip}`, `{remote_ip}`, `{remote_host}`).
  - **Cut 1,500-tunnel HTTP/2 memory footprint dramatically (`src/server.rs`, `src/main.rs`)**: Boxed the HTTP/2 service future in `serve_http2_ready` so hyper's long-lived `H2Stream` tasks drop the `Server::handle` state machine immediately upon transitioning to body streaming, boxed `http1_pool::Lease` inside `UpstreamBody`, and tuned Linux jemalloc (`narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:0`), cutting startup and 1,500-tunnel RSS substantially across multi-core servers.

## [0.6.0-rc.6] - 2026-12-15

### Added

- **Per-route `h2c` stream concurrency control (`max_streams_per_conn`)**: Added `max_streams_per_conn <1|auto|0|N>` inside `reverse_proxy` and `reverse_proxy { transport http { ... } }` (JSON: `proxy.h2c_max_streams_per_conn` or alias `max_streams_per_conn`) to control HTTP/2 cleartext upstream stream multiplexing per route (`1` = isolated nginx-style keepalive reuse, `auto`/`0` = peer `SETTINGS_MAX_CONCURRENT_STREAMS` multiplexing, `>= 2` = capped multiplexing `min(N, peer SETTINGS)`).

### Changed

- **Eliminated `h2c` HTTP/2 flow-control head-of-line blocking by default (`src/h2c_pool.rs`, `src/server.rs`)**:
  - Defaulted `h2c://` and `h2c+unix//` upstreams to `max_streams_per_conn = 1` (dedicated upstream `h2c` connection per active stream with warm keepalive reuse up to 256 idle connections, 90s idle TTL, unbounded active concurrency, parallel cold dials without `FIRST_SETTINGS_WAIT`, and clean discard on aborted/errored streams), preventing stalled XHTTP/gRPC streams from freezing sibling tunnels via connection-level HTTP/2 flow-control windows in either download or upload direction.
  - Raised multiplexed `h2c` pool ceiling (`MAX_H2C_CONNS`) from `256` to `1,024`, bumped outbound `h2c` `INITIAL_CONN_WINDOW` from `2 MiB` to `512 MiB` (zero upfront RAM cost), outbound `https://` HTTP/2 initial connection window to `64 MiB`, and inbound client HTTP/2 initial connection window to `16 MiB`.

## [0.6.0-rc.5] - 2026-12-15

### Security

- **HTTP proxy header & routing hardening (`src/server.rs`)**:
  - Rebuilt `X-Forwarded-For` cleanly when any incoming value contains `obs-text` (`0x80..=0xFF`) and switched `Connection`-nominated hop-by-hop header stripping (`strip_hop_by_hop_headers` / `header_has_token`) to byte-level comma splitting so non-ASCII bytes cannot smuggle hop-by-hop headers.
  - Hardened `handle_path` prefix stripping (`strip_route_prefix`) against dot-segments, double slashes, and encoded traversal without double-decoding.
  - Added 15-second pre-handshake timeouts on initial protocol detection (`serve_connection_with_drain`) and the initial 24-byte HTTP/2 client preface (`serve_http2_with_drain`) while keeping `h2_keepalive_interval` defaulting to `off` after handshake.
- **WAF bypass & false-positive hardening (`src/waf.rs`, `src/server.rs`)**:
  - Removed unconditional `Upgrade` header bypass on `POST`/`PUT`/`PATCH` body inspection (keeping `GET` WebSocket upgrades unbuffered), gated Phase 2 body reading on `!decision.blocked && !decision.passed`, and ensured `WafBodyRead::Exceeded` retains prefixes cleanly on error recovery.
  - Fixed negated `Pass`/`Deny` evaluation across raw/decoded and multi-value headers/cookies; prevented external `rules_files` from overriding explicit caller `mode`/`inspect_body`/`max_body_bytes`/`body_limit_action` settings and prevented user JSON from spoofing internal fields.
  - Eliminated false positives across OWASP rules (`920_200`, `920_300`, `930_100`, `932_110`, `941_110`, `942_110`), added 4-pass percent decoding, handled empty/omitted/comma-split `Content-Type` headers, excluded `text/event-stream`, restricted `+`-to-space decoding strictly to queries and `application/x-www-form-urlencoded`, and tightened SecLang `t:none` / `REQUEST_URI` / continuation / include cycle checks.
- **ACME, Cloudflare & HostUp API hardening (`src/acme.rs`, `src/cloudflare.rs`, `src/hostup.rs`)**:
  - Bounded DNS provider HTTP response bodies to 16 MiB (`content_length()` + streaming `chunk().await`), disabled HTTP redirects (`Policy::none()`), enforced `MAX_PAGES = 1000` on Cloudflare pagination loops, percent-encoded `zone_id` / `record_id` path segments (rejecting empty IDs), validated `api_base` URLs (rejecting query strings, fragments, and userinfo), capped Cloudflare positive zone cache at 1,024 entries, and restricted `HostupClient::zone_lock()` eviction strictly to idle locks.
  - Created Unix ACME lock files with `0600` permissions, set `ndots = 0` with trailing-`.` FQDNs on ACME DNS-01 propagation queries, and treated cert parse errors in `any_automatic_cert_needs_renewal()` as requiring renewal.

### Fixed

- **`h2c`, `http1_pool`, and `http1_proxy_fast` hardening (`src/h2c_pool.rs`, `src/http1_pool.rs`, `src/http1_proxy_fast.rs`, `src/server.rs`)**:
  - Acquired the dialer's `H2StreamPermit` inside `dial_new` before publishing, added RAII `WaiterGuard` wakeup tracking, raced `dial.lock()` against `slot_freed.notified()` to eliminate dial head-of-line starvation, unified unsent/`REFUSED_STREAM` retries through the main `try_send_request` loop, pruned idle excess connections after 90s outside the mutex, and refined `SETTINGS(0)` dial suppression.
  - Always validated `is_socket_clean_idle` before reusing sticky `http1_proxy_fast` sockets, called `stream.shutdown()` on clean closes (sending TLS `close_notify`), strictly validated and canonicalized chunked transfer framing and trailers, rejected bare `\n` and malformed `1xx`/`204`/HTTP/1.0 framing, capped interim `1xx` responses (16) and response headers (128 KiB), dropped pooled connections outside mutexes, and replaced `.expect()` on missing authority in `http1_pool`.
  - Discarded `http1_pool::Lease` on upstream `Connection: close` or incomplete `UploadBody`, added HTTP/1.1 TLS fallback when `header_up Host` overrides `https://` authority, reset retry deadlines per attempt, routed `503`/`400` proxy errors through `handle_errors`, fixed `OPTIONS *` proxying, and threaded `CancellationToken` through `CertificateStore::provision` with fast-path lock-skipping concurrent `retry_cleanup`.
- **Layer 4, runtime, static serving, rate limiting, metrics & config hardening (`src/runtime.rs`, `src/stream.rs`, `src/tls_log.rs`, `src/static_files.rs`, `src/static_server.rs`, `src/rate_limit.rs`, `src/metrics.rs`, `src/ip_set.rs`, `src/expression.rs`, `src/routes.rs`, `src/config.rs`, `src/caddyfile/*`)**:
  - Fixed potential integer underflow in `StreamProxy::connect_upstream` on concurrent health recovery, extended `trusted_proxies` `max_connections_per_ip` exemption to Layer 4 `Stream` and non-HTTPS `Tls` endpoints, preserved `/etc/resolv.conf` `ResolverOpts` in `DnsCache`, bound non-conflicting `metrics_addr` before stopping live listeners on reload, made `DnsCache::invalidate` pointer-conditional, fixed `finish_bicopy_poll` overflow and `HandshakeLog` monotonic window CAS, excluded port `0` from reload conflict checks, split accept warning throttles, and spawned health checks in standalone `run_proxies`.
  - Fixed macOS `sendfile(2)` `EINTR` EOF completion, revalidated cached large files on conditional `GET`, evicted expired cache entries on open errors, refreshed `ProtectedPaths::data_dir_identity`, clamped `transfer_timeout`, deduplicated CIDR file presets in `IpSet`, and hardened `/metrics` Prometheus label escaping (`\r` stripping), `405 Allow`, `HEAD`, and expiry deduplication.
  - Added rate-limited shard sweeps and pressure-aware O(1) batch eviction in `ZoneLimiter` plus panic-free `Duration::try_from_secs_f64` jitter/clamping.
  - Precompiled CEL `path(...)`/`matches(...)` regexes with 1 MiB limits and added AST/paren depth caps; hardened `RateLimitConfig`, `FileServer` root/index, relative PEM paths, `tls` with `auto_https off`, `{ order ... }` route ordering, raw backtick `{$VAR}` handling, and hostname/URL validation.
- **Packaging, CI & sample config (`Dockerfile`, `.github/workflows/release.yml`, `Cargo.toml`, `Raddyfile`, `docs/CONFIGURATION*.md`)**:
  - Installed, ran `setcap`, and purged `libcap2-bin` in a single Docker layer; added `tests/tunnel_churn.py` to `release.yml`; updated `Cargo.toml` package description; and made the sample `Raddyfile` pass `raddy --config Raddyfile validate` out of the box.

## [0.6.0-rc.4] - 2026-12-15

### Fixed

- **`h2c` connection pool scale-out past `SETTINGS_MAX_CONCURRENT_STREAMS` (`src/h2c_pool.rs`, `src/server.rs`)**: Fixed `h2c://` and `h2c+unix//` connection pools stalling once concurrent streams reached the upstream's advertised `SETTINGS_MAX_CONCURRENT_STREAMS` (e.g., `250` on Xray/ferrum XHTTP). Added zero-copy passive HTTP/2 `SETTINGS` and `GOAWAY` frame snooping (`H2FrameSnooper`) and full-lifetime per-stream permits (`H2StreamPermit` held across both request upload and response streaming `UpstreamBody`), scaling out automatically up to `256` connections on demand with zero-allocation fast-path slot acquisition and `SETTINGS_MAX_CONCURRENT_STREAMS = 0` spin-dial protection.

## [0.6.0-rc.3] - 2026-12-14

### Added

- **Native HostUp API v2 DNS-01 provider (`src/hostup.rs`)**: Added first-class HostUp DNS-01 ACME support (`https://cloud.hostup.se/api/v2`, Bearer token with `read:dns` / `write:dns`, `HOSTUP_API_KEY` env fallback, cursor-paginated zone discovery, bounded positive/negative zone caches, per-zone mutex serialization for concurrent apex + wildcard coexistence, TTL clamping to `60..=86400`, RFC 7807 Problem Details errors, `Retry-After` retries, and backwards-compatible provider-tagged cleanup journals). Supports global `{ acme_dns hostup [<token>] }`, `{ dns hostup [<token>] }`, `{ hostup { api_token ...; api_token_env ... } }`, and per-site `tls { dns hostup ... }` so Cloudflare DNS-01, HostUp DNS-01, and HTTP-01 sites can coexist in a single Raddy instance.
- **Native linear-time Rust WAF engine (`src/waf.rs`)**: Added ReDoS-proof per-target DFA `RegexSet` WAF inspection with **zero hot-path overhead when unused** (sites without `waf` stay on the static and `http1_proxy_fast` fast paths).
  - Curated 22-rule OWASP-inspired preset (`preset owasp` / `load_owasp_crs`) covering `protocol`, `lfi`, `rce`, `sqli`, `xss`, and `scanner` with cross-phase anomaly scoring (`anomaly_threshold`, default `5`), `mode on | detect | off`, custom `rule <id> { ... }` (`deny` / `log` / `pass`), traversal-safe `exclude_path`, `exclude_rule`, `exclude_category`, `exclude_ip`, and reloadable/static-protected `rules_file`.
  - Optional bounded body inspection (`inspect_body on | off`, `max_body_bytes` default `128 KiB`, `body_limit_action reject | skip`) for JSON/form/text/XML/multipart requests with zero-loss byte-for-byte replay to upstream and automatic bypass for WebSocket upgrades, `application/grpc`, and binary streams.
  - Drop-in `coraza_waf` Caddyfile shim (`{ order coraza_waf first }`, `coraza_waf { load_owasp_crs; directives `...`; include ... }`) supporting common SecLang directives (`SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyLimit`, `SecRequestBodyLimitAction`, `SecRuleRemoveById`, `Include`, `SecRule`).
  - Exported `raddy_waf_blocked_total` and `raddy_waf_detected_total` in Prometheus and JSON `/metrics`, and routed `403`/`413` WAF responses through `handle_errors`.

### Changed

- **Multi-zone `O(1)` sliding-window HTTP `rate_limit` (`src/rate_limit.rs`)**: Upgraded `RateLimiter` / `ZoneLimiter` to an `O(1)` two-bucket sliding window across 64 shards (1,024 entries/shard = 65,536 keys/zone cap), using zero heap allocations for IP/static keys and fixed 16-byte SHA-256 digests for arbitrary template/header keys (immune to header RAM amplification). Added full multi-zone Caddyfile block syntax (`zone <name> { key ...; events ...; window ...; ipv4_prefix ...; ipv6_prefix ...; match { ... } }`, `jitter`, `log_key`) alongside 1-line shorthand, `{ order rate_limit ... }` portability alias, and `Retry-After` preservation across `handle_errors 429`.

## [0.6.0-rc.2] - 2026-12-14

### Added

- **Dynamic `header_up` / `header_down` placeholder expansion**: Expanded Caddy-compatible placeholders (`{client_ip}`, `{http.vars.client_ip}`, `{remote_host}`, `{http.request.remote.host}`, `{host}`, `{http.request.host}`, `{scheme}`, `{http.request.scheme}`, `{method}`, `{http.request.method}`, `{path}`, `{http.request.uri.path}`, `{query}`, `{http.request.uri.query}`, `{uri}`, `{http.request.uri}`, `{upstream_hostport}`, `{http.reverse_proxy.upstream.hostport}`, and `{http.request.header.<Name>}`) in `header_up` and `header_down` across HTTP/1.1, `h2c`, and WebSocket upgrades, keeping `{client_ip}` and `{remote_host}` on the `http1_proxy_fast` path and rejecting unknown or unterminated `{...}` placeholders at config validation.
- **Caddy v2 portability aliases**:
  - Accepted global `{ servers { trusted_proxies ...; trusted_proxies_file ...; client_ip_headers ... } }` block syntax alongside top-level global options.
  - Accepted `flush_interval -1` (as well as `0` / `0s`) as a no-op inside `reverse_proxy` (Raddy always streams unbuffered; positive buffered intervals are rejected).
  - Accepted `transport http { versions h2c 2 }` and `versions 2 h2c` alongside `versions h2c`.
  - Accepted `0s` / `0` (JSON `0`) identically to `off` for `h2_keepalive_interval`, `response_header_timeout`, and Layer 4 `idle_timeout` / global `stream_idle_timeout`.

### Changed

- **Caddy-compatible long-lived tunnel timeouts**:
  - Changed HTTP `reverse_proxy` `stream_idle_timeout` default to **`off`** (disabled once upstream response headers arrive, so quiet XHTTP, gRPC, and SSE tunnels never disconnect at 60s), while `response_header_timeout` continues to default to global `request_timeout` (`60s`) and now also accepts `off` / `0s`. When an explicit `stream_idle_timeout` is configured, active upload traffic on the same exchange still extends it.
  - Enabled disabling Layer 4 `idle_timeout` (`off` / `0s`, JSON `idle_timeout_secs: 0`; default remains `300s`), backed by TCP `SO_KEEPALIVE` (`60s` idle / `15s` interval / `4` retries on Linux and macOS) on both client and upstream sockets as well as outbound HTTP upstream sockets.
- **Trusted proxy `max_connections_per_ip` exemption & forwarding**:
  - Automatically exempted `trusted_proxies` edge IPs (such as Cloudflare) from `max_connections_per_ip` on HTTP and HTTPS listeners so proxied traffic is not capped at the edge IP while end-users remain capped individually via HTTP `rate_limit`.
  - Synthesized `X-Forwarded-For: <client_ip>, <peer_ip>` when a trusted proxy sends a configured `client_ip_headers` value (e.g., `CF-Connecting-IP`) without `X-Forwarded-For`, and preserved a valid single incoming `X-Forwarded-Proto` (`http` or `https`) from trusted proxies.
- **Transport & shutdown resilience**:
  - Added single unsent-request retry on fresh connections in `h2c_pool` when a pooled HTTP/2 connection resets before the request is sent.
  - Wired graceful shutdown drain into `proxy_protocol::read` so idle pre-header peers on `proxy_protocol_accept` ports exit promptly during `SIGTERM`/`SIGINT` drain.

### Security

- **Untrusted `client_ip_headers` stripping & `trusted_proxies` validation**: When `trusted_proxies` is configured, requests from untrusted direct peers now have all configured `client_ip_headers` (e.g., `CF-Connecting-IP`) stripped before forwarding upstream while `X-Forwarded-For` is overwritten with the direct peer IP. Config validation now rejects `client_ip_headers` when neither `trusted_proxies` nor `trusted_proxies_file` is configured, and rejects wildcard `/0` CIDRs (including `::ffff:0:0/96` and split `/1` pairs covering all IPv4 or IPv6 space) in both inline and file-backed `trusted_proxies`.
- **Immediate IP-allowlist rejection & HTTP/2 stream cap**: Rejected non-matching peers on IP-filtered Layer 4 `tls://` listeners immediately before peeking TLS `ClientHello` bytes, and configured inbound HTTP/2 `max_concurrent_streams(512)` to bound per-connection stream fan-out.

## [0.6.0-rc.1] - 2026-12-14

### Added

- **Unix domain socket upstreams**: Added full Unix socket upstream support across HTTP/1.1 (`http1_proxy_fast` & `http1_pool`), WebSocket upgrades, `h2c` (Xray XHTTP/gRPC), active health checks, outgoing `proxy_protocol v1|v2`, and Layer 4 (`tls://`, `tcp://`, `layer4` with multi-upstream `to` failover). Supports `unix//abs.sock`, `unix:///abs.sock`, `unix:/abs.sock`, `unix/rel.sock`, `h2c+unix//...`, `h2c://unix//...`, and Caddy-style `transport http { versions h2c }`, preserving client `Host` / `:authority` headers by default.
- **Source-IP CIDR routing (`IpSet`)**: Added merged-interval `O(log N)` IPv4/IPv6 CIDR matching (`src/ip_set.rs`) with IPv4-mapped IPv6 canonicalization, `cloudflare` and `private_ranges` presets, and reloadable external CIDR files (up to 16 MiB, `#` comments, BOM/CRLF handling, relative path resolution for both Caddyfile and JSON).
  - **HTTP matchers**: `remote_ip`, `remote_ip_file`, `client_ip`, and `client_ip_file` (evaluated on both the full router and `http1_proxy_fast`).
  - **Layer 4 matchers**: `handle remote_ip ... { proxy ... }` and `handle remote_ip_file <path> { proxy ... }` inside `tls://` and `tcp://`, plus `@name { tls { sni ... }; remote_ip ... }` in `layer4`, with SNI → IP-filtered → unconditional priority and shared-port fallback to HTTPS (`HttpsDirect` fast path when no passthrough/TCP route can match the peer IP).
- **Trusted proxies & real client IP**: Added global `trusted_proxies [static] <entries...>`, `trusted_proxies_file <path>`, and `client_ip_headers <headers...>` (default `X-Forwarded-For`), supporting `{client_ip}` / `{http.vars.client_ip}` vs `{remote_host}` / `{http.request.remote.host}` placeholders and CEL expressions, `X-Forwarded-For` append for trusted peers vs overwrite for untrusted peers, and resolved real `client_ip` propagation in outgoing `proxy_protocol v1|v2` headers (including IPv6 clients behind IPv4 and dual-stack listeners).
- **Configurable HTTP/2 tuning**: Added global `h2_keepalive_interval off|<duration>` (default `off` for zero unsolicited PINGs on mobile clients and idle XHTTP/gRPC streams), `h2_keepalive_timeout` (default `10s`), and `h2_max_frame_size` (default `16384`, RFC 9113 `16384..=16777215`) across inbound HTTP/2 servers and outbound HTTP/2 / `h2c` clients.
- **Zero-dependency Prometheus & JSON metrics + `/healthz` (`metrics_addr`)**: Added `src/metrics.rs` with relaxed atomic counters/RAII active-connection gauges (`raddy_active_connections`, `raddy_http_requests_total`, `raddy_rate_limited_total`, `raddy_per_ip_rejected_total`, `raddy_upstream_errors_total`, `raddy_pool_hits_total`, `raddy_pool_dials_total`, `raddy_static_cache_hits_total`, `raddy_static_cache_misses_total`, `raddy_stream_connections_total`, `raddy_stream_bytes_in_total`, `raddy_stream_bytes_out_total`, `raddy_reloads_total`, `raddy_process_open_fds`, `raddy_uptime_seconds`, and `raddy_cert_expiry_seconds{host="..."}` updated on startup/renewal/`SIGUSR1` commit and cleared when HTTPS sites are removed). Serves `/metrics` (Prometheus `0.0.4`), `/metrics?format=json`, and `/healthz` with `spawn_blocking` scrape rendering, clean reload/port-swap lifecycle, 4 KiB request cap, 5s timeout, and 64-scrape concurrency cap.
- **Per-IP connection cap (`max_connections_per_ip`)**: Added 64-shard `PerIpLimit` (`src/rate_limit.rs`) capping concurrent connections per canonical client IP across HTTP, HTTPS, live upgraded WebSocket tunnels, and Layer 4 streams (PROXY-protocol aware, zero overhead when `0`).
- **HTTP route rate limiting (`rate_limit`)**: Added 64-shard bounded fixed-window `RateLimiter` (65,536-IP memory cap with expired/oldest eviction) exposed via `rate_limit [<matcher>] <requests> <window>` (JSON: `HttpAction::RateLimit`), keyed by resolved `client_ip` and returning `429 Too Many Requests` with `Retry-After`.
- **Opt-in structured JSON access log (`access_log off | stdout | stderr`)**: Zero overhead when `off` (default); emits RFC 8259 escaped JSON lines via a bounded non-blocking background writer thread when enabled.
- **Multi-backend failover cooldown & Layer 4 active health checks**: Added passive cooldown (`fail_duration <dur>|off`, default `10s` on multi-upstream routes; triggers on both transport errors and timeouts, with all-unhealthy round-robin fallback) across HTTP `reverse_proxy` (`server.rs` & `http1_proxy_fast.rs`) and Layer 4 `proxy` (`max_fails`, default `1`), plus concurrent active TCP/Unix connect health checks (`health_interval` / `health_timeout`, default `3s`) on Layer 4 routes.
- **Expanded test coverage**: Added permanent Linux integration suite `tests/v06_features.py` (wired into CI and release workflows) plus deterministic adversarial fuzz-corpus and concurrency stress tests across `IpSet` (property-tested), HTTP/1.1 request/response/chunked parsers, `ProtectedPaths` traversal, single-flight static cache stampede, PROXY protocol v1/v2, TLS ClientHello, ACME partial-failure/cleanup/expiry metrics, and Cloudflare multi-page/malformed-TXT handling.

### Changed

- **Adaptive Linux zero-copy `splice(2)` Layer 4 relay & non-blocking reload**: Added adaptive Linux `splice(2)` promotion (`BiCopyTcp` starts in zero-lock userspace for full small-packet speed and promotes to pooled zero-copy `splice(2)` after 2 consecutive full 16 KiB reads, draining pooled `pipe2` FDs back to exact startup FD baseline when tunnels close) and offloaded `Runtime::apply` / `Config::load` CIDR file validation and compilation to `tokio::task::spawn_blocking`.
  - **Linux benchmarks vs `nginx 1.26.3` (1 CPU, amd64)**: `tcp-keepalive` reaches `151,059 RPS` (`100.3%` nginx), bulk 256 MiB Layer 4 TCP reaches `5,994–6,545 MiB/s` (`2.30–2.59×` faster, `3.3–5.0×` less CPU than nginx `ngx_stream_module`), HTTPS HTTP/2 over Unix socket reaches `75,734 RPS` (vs default unpooled `proxy_pass http://unix:...`; comparable to nginx with an explicit `upstream { keepalive ...; }` pool while retaining lower tail latency) on `unix//` and `52,249 RPS` (`+9.6%`, `3.6×` lower p99) on `h2c+unix//`, and live Xray 26.11.9 VLESS XHTTP `stream-up` over `h2c+unix//` reaches `320.6 MiB/s` (compared against Xray gRPC over nginx `grpc_pass`).

### Security

- **Right-to-left `trusted_proxies` anti-spoofing**: Client IP headers are ignored unless the direct socket peer (or accepted `proxy_protocol_accept` source) matches `trusted_proxies`. Header values are walked right-to-left across multiple headers and comma-separated tokens (handling bare IPs, `IP:port`, and `[IPv6]:port`) and stop immediately on the first untrusted IP or malformed token so client-injected prefixes cannot spoof `client_ip`.
- **CIDR file hardening**: CIDR files are opened with `O_NONBLOCK`, verified as regular files (rejecting FIFOs/directories), capped at 16 MiB prior to UTF-8 validation, and automatically registered in `source_files` so static file serving (`ProtectedPaths`) never serves them.
- **Edge DoS bounds**: Bounded `RateLimiter` memory at 65,536 tracked IPs across 64 shards, bounded `/metrics` scrapes (4 KiB read, 5s timeout, 64 concurrent permits, single-line Prometheus label escaping), and kept `max_connections_per_ip` enforced across live upgraded WebSocket tunnels and Layer 4 streams.

## [0.5.3] - 2026-12-13

### Added

- **Automatic HTTPS via ACME HTTP-01**: Named HTTPS sites without local PEM files or Cloudflare credentials now obtain and renew certificates automatically using ACME HTTP-01 challenges, with cached certificates loaded immediately on restart.
- **Inbound TLS cipher preference (`tls_cipher_preference`)**: Global option (`auto`, `client`, `chacha20`, `aes128`) that automatically prefers ChaCha20-Poly1305 on x86-64 CPUs lacking AES-NI + PCLMULQDQ and honors client preference elsewhere.
- **Direct HTTP/1.1 reverse-proxy fast path and pooling**: Added a single-task HTTP/1.1 → HTTP/1.1 proxy relay (`http1_proxy_fast`) and per-upstream HTTP/1.1 connection pool (`http1_pool on|off`, enabled by default) with seamless mid-connection fallback to Hyper for upgrades, streaming/duplex uploads, and custom route pipelines.
- **Multi-connection `h2c://` upstream pool**: Replaced per-host `h2c` clients with an origin-keyed HTTP/2 cleartext pool that multiplexes multi-host traffic and automatically scales out to additional connections when `SETTINGS_MAX_CONCURRENT_STREAMS` is saturated (supporting high-concurrency gRPC and Xray XHTTP `stream-up-h2c`).
- **Layer 4 `proxy { to ... }` syntax**: Added support for the `to` subdirective inside `tls://`, `tcp://`, and `layer4` `proxy` blocks for configuring multiple upstreams consistently with `reverse_proxy`.
- **Layer 4 DNS TTL cache**: Added an in-memory TTL-respecting DNS cache for Layer 4 upstream connections with stale-IP invalidation on connection refusal or timeout and multi-IP failover.
- **Integration test coverage**: Added end-to-end tests for ACME HTTP-01 (`tests/acme_http01.py`), HTTP/1.1 pooling (`tests/http1_pool.py`), TLS cipher preference (`tests/tls_cipher_preference.py`), and long-lived tunnel churn (`tests/tunnel_churn.py`).

### Changed

- **Zero-heap idle WebSocket relay (`WsRelay`)**: Replaced per-direction `BytesMut` buffers and `tokio::io::split` locks with a single-future relay using a stack scratch buffer and lazy backpressure buffers released immediately on drain, cutting idle WSS buffer overhead to zero bytes per tunnel.
- **Lock-free Layer 4 `BiCopy` relay**: Rewrote TCP/TLS passthrough forwarding as a single-future bidirectional relay with immediate backpressure buffer release and `SO_KEEPALIVE` (60s idle / 15s interval) on client and upstream sockets.
- **Reload-clean shared-port TLS dispatch**: Shared HTTPS + TLS passthrough listeners (`Endpoint::Tls`) now drop previous-generation `Server`, `CertificateStore`, `StaticFiles`, and connection pools and box HTTPS tail calls before entering long-lived passthrough (e.g., Xray REALITY) tunnels.
- **Static file fast path**: Optimized plain HTTP static serving with single-syscall responses, single-flight cache fills, a process-wide cached FD budget, cooperative yielding under HTTP pipelining, and zero-copy `sendfile` progress deadline tracking on Linux and macOS.
- **Faster ACME DNS-01 provisioning**: Enabled concurrent certificate issuance, two-phase DNS-01 TXT creation, authoritative NS propagation checks (preventing recursive `NXDOMAIN` negative caching), and concurrent TXT cleanup.
- **Benchmarks and documentation**: Refreshed HTTP static, reverse proxy, Layer 4, DNS reconnect, and release-to-release benchmarks and charts (see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [docs/BENCHMARKS.releases.md](docs/BENCHMARKS.releases.md)).

### Fixed

- **WebSocket idle timeout regression**: Ensured `stream_idle_timeout` does not close idle upgraded WebSocket tunnels, preserving the documented behavior of no idle timeout after `101 Switching Protocols` and a 10-second half-close grace window after EOF.
- **HTTP/1.1 proxy framing and pooling**:
  - Enforced strict ASCII hex digit validation and checked `chunk_size + 2` overflow before forwarding chunk-size lines; capped cumulative chunk trailers at 64 KiB and stripped forbidden framing/hop-by-hop trailers.
  - Made `HEAD`, `GET`, and `OPTIONS` checks case-sensitive, omitted error bodies on `HEAD` `502`/`503`/`504` keep-alive responses, rejected duplicate `Transfer-Encoding`, deduplicated identical `Content-Length`, stripped `Content-Length` on `204 No Content`, and rejected control characters in upstream response headers/reason phrases.
  - Added dynamic fallback for upstream responses with >64 headers and >8 custom `Connection` hop-by-hop tokens.
  - Verified pooled TCP sockets before reuse (discarding unsolicited upstream `408` and `CLOSE_WAIT` sockets), prevented replays after `1xx` interim responses or malformed upstream HTTP responses, and flushed chunked response headers immediately over TLS before awaiting the first chunk.
  - Prevented cross-user head-of-line blocking in `http1_pool` when an upstream returns an early response while a streaming upload body is still open.
  - Released sticky upstream sockets on partial client headers, enforced `max_header_size` on complete fast-path headers, and returned `TimedOut` instead of delegating timed-out slow-header clients.
- **HTTP/2 (`h2c`) recovery**: Fixed graceful `GOAWAY` races while streams are in flight and avoided evicting healthy connections on transient `REFUSED_STREAM`.
- **Routing, expressions, and static files**:
  - Fixed `handle_path` prefix stripping for percent-encoded dot-segments (`/%2e/...`, `/x/%2e%2e/...`) and `%2f` separators, and preserved both stripped prefixes and `?query` strings on `301` directory redirects.
  - Aligned `ResponseHeaders` fast static path with the slow path when `Set` and `Add` target the same header, and re-evaluated matchers on consecutive `rewrite` rules inside ordered `route` blocks.
  - Fixed CEL placeholder scanning across `//` line comments and 4-quote triple-string endings, and fixed `normalize_regexp` handling of leading `]` in character classes and `(?x)` comments.
  - Fixed stale large-file cache refresh on in-place edits and unlinked FDs (`nlink == 0` on Linux) for both `GET` and `HEAD`, preserving `403`/`500` errors instead of reporting `404`.
- **Runtime, reload, and TLS passthrough**:
  - Fixed `max_connections` double-counting on WebSocket upgrades by using a reference-counted admission lease.
  - Updated idle `accept()` workers to release previous-generation state immediately on `SIGUSR1` reloads and bound `Server::run` HTTP listeners before spawning ACME renewals.
  - Allowed spec-valid multi-record 16 KiB TLS ClientHellos in `read_sni`, rejected multi-trailing-dot SNIs, and handled graceful drain cancellation during TLS passthrough handshakes.
- **ACME and Cloudflare**:
  - Preserved fallback reads from legacy `v0.5.2` certificate cache directories on upgrade, drained sibling DNS-01 cleanups on concurrent issuance errors, added idempotent `81058` duplicate recovery to `Cloudflare::set_records`, ignored zero/past `Retry-After` values, and prevented 60-second renewal loops on short-lived or clock-skewed certificates.

### Security

- Enforced strict RFC 3986 origin-form URI byte validation in the HTTP/1.1 proxy fast path (closing `#` fragment and illegal-character route-matcher bypasses) and strict `Host` validation (validating bracketed IPv6 with `Ipv6Addr`, rejecting port `0`/leading zeros and malformed dots, and requiring `:authority`/`Host` on HTTP/2).
- Eliminated exponential backtracking (ReDoS) in escaped path glob matching (`PathMode::Escaped`) with failure memoization and a bounded step budget, and fixed wildcard metacharacter handling after `*`/`%*`.
- Escaped backslashes in static directory redirect `Location` headers to prevent `/\host/` open redirects, and enforced directory-inode protection from the first request for lazily created external/bind-mounted `data_dir` paths.
- Tightened ACME DNS-01 `identifier_allowed` wildcard verification, restricted IP hosts to `GeneralName::IPAddress` SAN matching only, and eliminated a `0o755` TOCTOU window when creating secret directories.

## [0.5.2] - 2026-12-08

### Added

- **Mixed direct TLS and trusted PROXY listener (`proxy_protocol_accept <port> from_trusted ...`)**: Allows a single TLS-capable port (such as 443) to require PROXY protocol v1/v2 headers from trusted load balancers while accepting direct TLS clients without a PROXY header.
- **Tuned jemalloc allocator on Linux**: Enabled `tikv-jemallocator` with `background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:0` on Linux builds to return memory promptly after connection bursts, overridable via `_RJEM_MALLOC_CONF`.
- **Release benchmarks**: Added Debian stable release comparison benchmarks (`v0.5.1` vs `v0.5.2`) and Pingap comparisons.

### Fixed

- Waited for mixed listener reload completion before probing during graceful reload transitions.

## [0.5.1] - 2026-11-23

### Added

- **Multiline site address lists**: Supported trailing commas in Caddyfile HTTP(S) site blocks to continue address lists across multiple lines with comments and blank lines.
- **Bounded WebSocket half-close handling**: Added a 10-second half-close grace period once either peer sends EOF on an upgraded WebSocket connection while keeping active/idle WebSocket tunnels free of idle timeouts (`tests/ws_half_close.py`).

## [0.5.0] - 2026-11-22

### Added

- **Independent multiple HTTPS listeners**: Supported multiple HTTPS ports with independent bind addresses, SNI certificate selection, and HTTP routes in both Caddyfile (`https://host:port` + `bind`) and JSON (`listen`).
- Added multi-listener HTTPS integration tests (`tests/https_listeners.py`).

## [0.4.1] - 2026-11-22

### Added

- **Per-route HTTP proxy timeouts**: Added `connect_timeout`, `response_header_timeout`, and `stream_idle_timeout` inside `reverse_proxy` (and `*_secs` JSON equivalents), with duplex upload-activity idle extension on the same HTTP exchange.
- **Aggregated TLS handshake noise logging**: Added `HandshakeLog` (`src/tls_log.rs`) to log expected pre-handshake closes, invalid TLS record types, and handshake timeouts at debug level and emit per-minute info summaries without client IPs or SNIs (`tests/tls_logging.py`).

## [0.4.0] - 2026-11-20

### Added

- **Xray & proxy hardening**: Expanded HTTP/2 (`h2c`), WebSocket, XHTTP, and Layer 4 TLS passthrough proxying with end-to-end Xray soak testing (`tests/xray_soak.py`) and HTTP proxy integration tests (`tests/http_proxy.py`).
- **Benchmark suites and documentation**: Made English the default README (`README.md` + `README.ru.md`), added `docs/CONFIGURATION.md` / `docs/CONFIGURATION.ru.md`, and published HTTP static, reverse proxy, and Layer 4 benchmark suites and SVG charts.

## [0.3.0] - 2026-11-20

### Added

- Initial public release of Raddy: single-binary Rust HTTP(S) reverse proxy, static file server, Layer 4 TCP/SNI TLS passthrough proxy, Caddyfile and JSON configuration, PROXY protocol v1/v2, Cloudflare DNS-01 ACME automation, `SIGUSR1` hot reload, and Docker Compose deployment support.

[0.6.1-rc.1]: https://github.com/raddyserver/raddy/compare/v0.6.0...v0.6.1-rc.1
[0.6.0]: https://github.com/raddyserver/raddy/compare/v0.5.3...v0.6.0
[0.6.0-rc.17]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.16...v0.6.0-rc.17
[0.6.0-rc.16]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.15...v0.6.0-rc.16
[0.6.0-rc.15]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.14...v0.6.0-rc.15
[0.6.0-rc.14]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.13...v0.6.0-rc.14
[0.6.0-rc.13]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.12...v0.6.0-rc.13
[0.6.0-rc.12]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.11...v0.6.0-rc.12
[0.6.0-rc.11]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.10...v0.6.0-rc.11
[0.6.0-rc.10]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.9...v0.6.0-rc.10
[0.6.0-rc.9]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.8...v0.6.0-rc.9
[0.6.0-rc.8]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.7...v0.6.0-rc.8
[0.6.0-rc.7]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.6...v0.6.0-rc.7
[0.6.0-rc.6]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.5...v0.6.0-rc.6
[0.6.0-rc.5]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.4...v0.6.0-rc.5
[0.6.0-rc.4]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.3...v0.6.0-rc.4
[0.6.0-rc.3]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.2...v0.6.0-rc.3
[0.6.0-rc.2]: https://github.com/raddyserver/raddy/compare/v0.6.0-rc.1...v0.6.0-rc.2
[0.6.0-rc.1]: https://github.com/raddyserver/raddy/compare/v0.5.3...v0.6.0-rc.1
[0.5.3]: https://github.com/raddyserver/raddy/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/raddyserver/raddy/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/raddyserver/raddy/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/raddyserver/raddy/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/raddyserver/raddy/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/raddyserver/raddy/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/raddyserver/raddy/releases/tag/v0.3.0
