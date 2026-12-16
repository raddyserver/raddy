# Raddy

Raddy — высокопроизводительный обратный прокси, файловый сервер и Layer 4 TCP/TLS-маршрутизатор на Rust. Он обслуживает сайты с автоматическим HTTPS, проксирует HTTP/1.1, WebSocket и `h2c` (gRPC/XHTTP), а также умеет делить порт `443` между завершением HTTPS, SNI TLS passthrough и обычным TCP.

[English](README.md) · [Настройка](docs/CONFIGURATION.ru.md) · [Замеры](docs/BENCHMARKS.md) · [История изменений](CHANGELOG.md) · [Релизы](https://github.com/raddyserver/raddy/releases)

## Почему Raddy

- **Быстрее nginx на статике, HTTP, HTTPS, Unix-сокетах и bulk Layer 4** (1 CPU, Linux amd64):
  - **HTTP-статика (1 КиБ):** `326 060 RPS` (`2.42×` nginx) · **HTTPS-статика:** `157 513 RPS` (`+70.6%` к nginx)
  - **HTTP reverse proxy:** `119 693 RPS` (`+18.9%` к nginx, `+12.0%` к HAProxy)
  - **HTTPS reverse proxy:** `94 272 RPS` (`+39.5%` к nginx, `+38.0%` к HAProxy) · **HTTPS reconnect:** `2 842 RPS` (`+61.3%` к nginx)
  - **HTTPS HTTP/2 через Unix-сокет:** `75 734 RPS` (`+58.9%`, `4.8×` ниже p99 к nginx) · **Xray XHTTP (`h2c+unix//`):** `320.6 МиБ/с` (`4.71×` к nginx `grpc_pass`)
  - **Bulk Layer 4 TCP (Linux `splice(2)`):** `6 545.8 МиБ/с` (`2.59×` быстрее и в `5.0×` меньше CPU, чем nginx `ngx_stream_module`)
  - **Память WebSocket:** `136.0 МиБ` на 10 000 открытых WSS-туннелей и `234.0 → 33.2 МиБ` на 20 000 туннелей (`~10 КиБ/туннель`, `-58.3%` к `v0.5.2`)
- **Автоматический HTTPS из коробки:** **ACME HTTP-01** без настройки и без DNS-токена, а также встроенные **Cloudflare DNS-01** и **HostUp API v2 DNS-01** (`acme_dns hostup` / `tls { dns hostup }`, wildcard-сертификаты, двухфазная публикация TXT, проверка по авторитетным NS и совмещение провайдеров в одном процессе).
- **Общий порт Layer 4 и маршрутизация по IP:** завершение HTTPS, SNI TLS passthrough (например, Xray REALITY) и обычный TCP на одном порту — с маршрутизацией по исходному IP за `O(log N)` (`remote_ip` / `client_ip` и CIDR-файлы с перезагрузкой), `trusted_proxies` (включая `cloudflare` с анти-спуфингом справа налево, удалением `client_ip_headers` от недоверенных пиров, динамическими подстановками `{client_ip}` в `header_up`/`header_down` и блоком `{ servers { ... } }`), PROXY protocol v1/v2 (`from_trusted`), `proxy { to ... }` с failover и TTL-кэшем DNS.
- **Unix-сокеты, долгоживущие туннели и бережный HTTP/2:** Unix domain socket upstream для HTTP/1.1, WebSocket, `h2c` (Xray XHTTP `h2c+unix//`, `transport http { versions h2c 2 }` и `flush_interval -1`) и Layer 4; совместимые с Caddy настройки простоя (`stream_idle_timeout off` по умолчанию для HTTP-ответов, опциональный `idle_timeout off` для Layer 4 с опорой на TCP `SO_KEEPALIVE`); настраиваемый HTTP/2 PING (`h2_keepalive_interval off` / `0s` по умолчанию, размер кадра `16384`); zero-heap в простое `WsRelay`; горячая перезагрузка `SIGUSR1` без обрыва активных туннелей.
- **Наблюдаемость, WAF, rate limiting и отказоустойчивость:** встроенные Prometheus (`0.0.4`) + JSON `/metrics` и `/healthz` (`metrics_addr`, включая `raddy_cert_expiry_seconds` и `raddy_waf_*_total`), нативный линейный Rust **WAF** (`waf` и совместимый `coraza_waf` SecLang с 22-правильным OWASP-пресетом, нулевой ценой при отключении, безопасным повтором тела и пропуском WebSocket/gRPC), многозонный скользящий HTTP `rate_limit` за `O(1)` (`ipv4_prefix`/`ipv6_prefix`, произвольные ключи, `jitter`, `429` + `Retry-After`), лимит соединений на IP (`max_connections_per_ip` с автоматическим исключением edge-адресов `trusted_proxies` на HTTP/HTTPS), опциональный неблокирующий JSON `access_log` (`off` по умолчанию), пассивный circuit breaker (`fail_duration` / `max_fails`) и активные проверки здоровья Layer 4 (`health_interval` / `health_timeout`).

## Быстрый старт

Создайте `Raddyfile` в пустом каталоге:

```caddyfile
:8080 {
    respond "Hello from Raddy"
}
```

Запустите контейнер (`ghcr.io/raddyserver/raddy:v0.5.3` или `:latest` для последнего стабильного релиза):

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount type=bind,src="$PWD/Raddyfile",dst=/etc/raddy/Raddyfile,readonly \
  ghcr.io/raddyserver/raddy:v0.5.3
```

Откройте `http://127.0.0.1:8080/`. Для этого примера не нужны домен или токен Cloudflare. Для развёртывания на Linux с отдельным томом для сертификатов и ротацией логов смотрите [пример Docker Compose (Linux, сеть хоста)](docs/CONFIGURATION.ru.md#docker-compose-linux-сеть-хоста).

## Что дальше

- [Автоматический HTTPS без токена Cloudflare (ACME HTTP-01)](docs/CONFIGURATION.ru.md#автоматический-https-http-01)
- [Автоматический HTTPS и wildcard через Cloudflare DNS-01](docs/CONFIGURATION.ru.md#cloudflare-dns-01) · [HostUp DNS-01](docs/CONFIGURATION.ru.md#hostup-dns-01)
- [TCP, TLS passthrough, маршрутизация и PROXY protocol](docs/CONFIGURATION.ru.md#tcp-и-tls-passthrough)
- [Unix-сокеты, маршрутизация по IP (CIDR), `trusted_proxies` (Cloudflare) и настройка HTTP/2](docs/CONFIGURATION.ru.md#unix-domain-socket-upstream)
- [Метрики Prometheus/JSON, `max_connections_per_ip`, многозонный `rate_limit` и `access_log`](docs/CONFIGURATION.ru.md#наблюдаемость-rate-limiting-и-защита-по-ip) · [Встроенный WAF (`waf` / `coraza_waf`)](docs/CONFIGURATION.ru.md#встроенный-waf-waf-и-coraza_waf)
- [Сравнить стабильные релизы `v0.5.1` → `v0.5.2` → `v0.5.3`: скорость HTTPS и память 20 000 WSS-туннелей](docs/BENCHMARKS.releases.md)
- Сравнить Raddy, nginx, HAProxy, Caddy, Traefik и Pingap: [HTTP/HTTPS-прокси](docs/BENCHMARKS.proxy.md) · [TCP/TLS passthrough](docs/BENCHMARKS.layer4.md) · [Прямая раздача статики](docs/BENCHMARKS.md)

Raddy поддерживает подмножество синтаксиса Caddyfile и JSON и [не является полной заменой Caddy](docs/CONFIGURATION.ru.md#границы-совместимости).

[Apache-2.0](LICENSE) · [История изменений](CHANGELOG.md) · [Сообщить об уязвимости](SECURITY.md)
