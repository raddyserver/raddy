# Raddy

Raddy — высокопроизводительный обратный прокси, файловый сервер и Layer 4 TCP/TLS/UDP/QUIC-маршрутизатор на Rust. Обслуживает сайты с автоматическим HTTPS, проксирует HTTP/1.1, WebSocket и `h2c` (gRPC, Xray и Ferrum XHTTP) через TCP и Unix-сокеты, маршрутизирует UDP и QUIC по SNI и диапазонам портов `:start-end`, а также умеет делить порт `443` между завершением HTTPS, Layer 4 TLS-терминацией (`tls_terminate`), SNI TLS passthrough (Xray REALITY), QUIC SNI passthrough и обычным TCP/UDP.

[English](README.md) · [Настройка](docs/CONFIGURATION.ru.md) · [Замеры](docs/BENCHMARKS.md) · [История изменений](CHANGELOG.md) · [Релизы](https://github.com/raddyserver/raddy/releases) · [Панель управления (`raddy-panel`)](https://github.com/raddyserver/panel) · [Агент узла (`raddy-agent`)](https://github.com/raddyserver/agent)

## Почему Raddy

- **Быстрее nginx и HAProxy на статике, HTTP/HTTPS-прокси, Unix-сокетах и Layer 4** (1 физическое ядро CPU, Linux amd64 `c2d-standard-4`, честные настройки TLS session tickets по умолчанию):
  - **HTTP-статика (1 КиБ):** `119 302 RPS` (`2.45×` nginx) · **HTTPS-статика:** `83 892 RPS` (`2.07×` nginx) · **HTTP/2-статика (64 КиБ, 2-VM):** `18 695 RPS` / `1 167.4 МиБ/с` (`1.72×` nginx)
  - **HTTP reverse proxy:** `+21.2%` к nginx и `+6.7%` к HAProxy (`32 028 RPS` 1-VM; `51 517 RPS` 2-VM — `#1` среди 6 прокси)
  - **HTTPS reverse proxy:** `+44.1%` к nginx и `+8.1%` к HAProxy (`26 266 RPS` 1-VM; `44 408 RPS` 2-VM) · **64 КиБ HTTPS GET / POST (2-VM):** `827.2 МиБ/с` (`1.68×` HAProxy) / `719.3 МиБ/с` (`+33.9%` к HAProxy) · **HTTPS reconnect (2-VM):** `4 008 RPS` (`2.07×` nginx с TLS tickets)
  - **Xray и Ferrum XHTTP (`h2c+unix//`, 2-VM):** `420.0–491.6 МиБ/с` на Xray `26.11.9` (`+38%–44%` к `nginx grpc_pass` с пулом `keepalive`, `0` против `1 862` ошибок churn) и `876.4 МиБ/с` на Ferrum `0.29.0` · **Layer 4 TLS-терминация:** `54 811 RPS` / `1 010.2–1 121.6 МиБ/с` (`+24.1%` к HAProxy)
  - **Bulk Layer 4 TCP (Linux `splice(2)`):** `1 163.5 МиБ/с` (линейная скорость 10 Гбит/с NIC за `0.20s` CPU — в `4.25×` меньше CPU, чем у HAProxy; `6 545.8 МиБ/с` на loopback)
  - **Память WebSocket:** `133.0 МиБ` на `10 000` открытых WSS-туннелей и `234.1 → 31.0 МиБ` на `20 000` туннелей (`~10 КиБ/туннель`, `12 → 40 012 → 12` FD)
- **Автоматический HTTPS и Layer 4 ACME, локальный CA (`tls internal`) и мульти-сертификаты:** **ACME HTTP-01** без настройки и без DNS-токена, а также встроенные **Cloudflare DNS-01** и **HostUp API v2 DNS-01** (`acme_dns hostup` / `tls { dns hostup }`) как для HTTPS-сайтов, так и напрямую для Layer 4 `tls_terminate` потоков (`tls acme` / `tls <email>` / `tls { dns ... }` с горячим автопродлением без разрыва открытых туннелей), двухъярусный локальный ECDSA P-256 CA **`tls internal`** в стиле Caddy (домены, wildcard, IP-адреса, catchall on-demand SNI и L4 `tls_terminate`), а также несколько директив `tls <cert> <key>` в одном сайте или Layer 4 listener с автоматическим выбором по SAN и wildcard.
- **Общий порт Layer 4 (TCP/TLS/UDP/QUIC), диапазоны портов, совместимость с nginx и маршрутизация по IP:** совмещайте HTTPS, Layer 4 TLS-терминацию (`tls_terminate` с `tls_alpn`), SNI TLS passthrough (Xray REALITY) и TCP на `:443/tcp`, а также RFC 9000 QUIC v1/v2 SNI passthrough (`quic://`, включая сборку многопакетных постквантовых ML-KEM ClientHello) и `udp://` на `:443/udp`; проксируйте диапазоны портов `:start-end` (до `1 024` портов со смещением 1:1 или `{port}`); включайте полный профиль совместимости с nginx (`profile nginx-1.28-openssl-3`); фильтруйте подсети за `O(log N)` (`remote_ip` / `client_ip`), используйте `trusted_proxies` с защитой от спуфинга справа налево и PROXY protocol v1/v2 (`from_trusted`).
- **Устойчивые туннели, защита от блокировок и обновление без простоя:** Unix domain socket upstream для HTTP/1.1, WebSocket, `h2c` и Layer 4; возобновляемые сессии XHTTP (`xhttp_resumption`), активные проверки мостов (`bridge_probe`), подписанный `h2c` транзит `mesh`, `s3_decoy`, `probe_detector`, `packet_shaping` и `TCP_INFO` `blocking_telemetry`; мгновенный pre-send failover потоковых `h2c`/HTTP-запросов; горячая перезагрузка `SIGUSR1`; интеграция с `systemd` (`Type=notify`) и обновление бинарника без обрыва соединений по `SIGUSR2`.
- **Встроенная наблюдаемость, WAF и rate limiting:** Unix-сокет метрик Prometheus (`0.0.4`) + JSON `/metrics`, `/healthz` и `/readyz` по умолчанию (`$RUNTIME_DIRECTORY/metrics.sock` `0660`, lock-free телеметрия по каждому сайту и L4-потоку с гистограммами задержек, `raddy_http_bytes_{in,out}_total`, `raddy_build_info`, `raddy_cert_expiry_seconds`, `raddy_waf_*_total`), нативный линейный Rust **WAF** (`waf` и `coraza_waf` с 22-правильным OWASP-пресетом и потоковой проверкой префикса тела `process_partial`), многозонный `rate_limit` за `O(1)` и `max_connections_per_ip`.

## Быстрый старт

Создайте `Raddyfile` в пустом каталоге:

```caddyfile
:8080 {
    respond "Hello from Raddy"
}
```

Запустите контейнер (`raddyserver/raddy:v0.6.0-rc.17` в Docker Hub или `ghcr.io/raddyserver/raddy:v0.6.0-rc.17` в GHCR, либо `:latest` для последнего стабильного релиза):

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount type=bind,src="$PWD/Raddyfile",dst=/etc/raddy/Raddyfile,readonly \
  ghcr.io/raddyserver/raddy:v0.6.0-rc.17
```

Откройте `http://127.0.0.1:8080/`. Для этого примера не нужны домен или DNS-токен. Для продакшн-развёртывания на Linux с сохранением сертификатов или через `systemd` (`deploy/raddy.service`) смотрите [пример Docker Compose (Linux, сеть хоста)](docs/CONFIGURATION.ru.md#docker-compose-linux-сеть-хоста).

## Экосистема управления флотом

Централизованное mTLS-управление парком серверов Raddy без root-прав:

- **[`raddyserver/panel`](https://github.com/raddyserver/panel)** — веб-панель управления и REST API (PostgreSQL 17, write-only шифрование секретов ChaCha20-Poly1305, автоматический mTLS PKI, шаблоны профилей Raddyfile/JSON с `{{var}}`, управляемые TLS/WAF/CIDR-файлы, просмотр diff дрейфа конфигурации и синхронизация флота в один клик).
- **[`raddyserver/agent`](https://github.com/raddyserver/agent)** — лёгкий непривилегированный mTLS-агент узла (`User=raddy`, Docker Compose и `systemd`) с предпроверкой `raddy validate`, атомарной подменой файлов через `RENAME_EXCHANGE`, проверкой `SIGUSR1`-перезагрузки по `metrics.sock` и автоматическим откатом.

## Что дальше

- [Автоматический HTTPS без DNS-токена (ACME HTTP-01)](docs/CONFIGURATION.ru.md#автоматический-https-http-01) · [Локальный CA (`tls internal`)](docs/CONFIGURATION.ru.md#локальный-ca-tls-internal)
- [Автоматический HTTPS и wildcard через Cloudflare DNS-01](docs/CONFIGURATION.ru.md#cloudflare-dns-01) · [HostUp DNS-01](docs/CONFIGURATION.ru.md#hostup-dns-01)
- [TCP, Layer 4 `tls_terminate` / passthrough, маршрутизация и PROXY protocol](docs/CONFIGURATION.ru.md#tcp-и-tls-passthrough)
- [Unix-сокеты, маршрутизация по IP (CIDR), `trusted_proxies` (Cloudflare) и настройка HTTP/2](docs/CONFIGURATION.ru.md#unix-domain-socket-upstream)
- [Метрики Prometheus/JSON (`/metrics`, `/readyz`), `max_connections_per_ip`, многозонный `rate_limit` и `access_log`](docs/CONFIGURATION.ru.md#наблюдаемость-rate-limiting-и-защита-по-ip) · [Встроенный WAF (`waf` / `coraza_waf`)](docs/CONFIGURATION.ru.md#встроенный-waf-waf-и-coraza_waf)
- [Динамика релизов: пропускная способность HTTPS и память 20 000 WSS-туннелей](docs/BENCHMARKS.releases.md)
- Сравнить Raddy, nginx, HAProxy, Caddy, Traefik и Pingap: [HTTP/HTTPS-прокси и Xray/Ferrum](docs/BENCHMARKS.proxy.md) · [TCP, TLS passthrough и L4 TLS-терминация](docs/BENCHMARKS.layer4.md) · [Прямая раздача статики](docs/BENCHMARKS.md)

Raddy поддерживает подмножество синтаксиса Caddyfile и JSON и [не является полной заменой Caddy](docs/CONFIGURATION.ru.md#границы-совместимости).

[Apache-2.0](LICENSE) · [История изменений](CHANGELOG.md) · [Сообщить об уязвимости](SECURITY.md)
