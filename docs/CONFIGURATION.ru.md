# Настройка Raddy

[English](CONFIGURATION.md) · [Главная](../README.ru.md) · [История изменений](../CHANGELOG.md) · [Пример Raddyfile](../Raddyfile) · [Пример JSON](../raddy.example.json)

## Возможности

- HTTP/1.1 и HTTP/2, TLS 1.2/1.3, выбор сертификата по SNI и автоматический выбор шифра (`tls_cipher_preference auto`) на x86-64 и aarch64.
- Streaming proxy и файлов: тела не буферизуются целиком.
- Прямой быстрый путь для HTTP/1.1 reverse proxy и выделенный keep-alive пул (`http1_pool`), многосоединительный пул `h2c://` / `h2c+unix//` для gRPC/XHTTP, Unix domain sockets для HTTP/1.1, WebSocket, `h2c` и Layer 4, zero-heap в простое `WsRelay` для WebSocket.
- Маршрутизация по исходному IP (CIDR) для HTTP (`remote_ip` / `client_ip` и `*_file`) и Layer 4 (`tls://`, `tcp://`, `layer4`), доверенные прокси (`trusted_proxies` / `client_ip_headers` с анти-спуфингом справа налево и пресетом `cloudflare`), настраиваемые HTTP/2 PING (`h2_keepalive_interval off` по умолчанию) и `h2_max_frame_size`, а также адаптивный zero-copy `splice(2)` для bulk TCP/TLS-потоков на Linux.
- Наблюдаемость и защита края: встроенные Prometheus (`0.0.4`) + JSON метрики и `/healthz` (`metrics_addr`), лимит одновременных соединений на IP (`max_connections_per_ip`), HTTP `rate_limit` (`429` + `Retry-After`), опциональный JSON `access_log` (`off` по умолчанию — ноль накладных расходов), пассивный circuit breaker (`fail_duration` / `max_fails`) и активные проверки здоровья Layer 4 (`health_interval` / `health_timeout`).
- Zero-copy `sendfile` для plaintext HTTP/1.1 статики на macOS/Linux. На Linux мелкие файлы отправляются вместе с заголовком одним системным вызовом, а крупные передаются потоком с асинхронным ожиданием готовности сокета. Кэш открытых файлов с общепроцессным бюджетом FD и защита от выхода по символическим ссылкам.
- Автоматический HTTPS через **ACME HTTP-01** (без токена Cloudflare) и **Cloudflare DNS-01** (включая wildcard-сертификаты): двухфазная публикация TXT, проверка по авторитетным NS, журнал очистки challenge и пропорциональное продление (`min(30 дней, срок / 3)`).
- Постоянное хранение ACME account, ключей и сертификатов с изоляцией по CA, каталогами `0700` и атомарной записью секретов с правами `0600` на Unix.
- Cloudflare API: get/append/set/delete, список зон, пагинация, кэш активных зон, два токена, retry с jitter для 429/5xx, идемпотентные повторы `POST`/`DELETE` и параллельные запросы.
- Совместимы форматы токенов caddy-dns/cloudflare: `api_token`, `zone_token` и подстановка `{env.NAME}`.
- TCP streams и TLS passthrough по SNI: отдельные порты или общий порт с HTTPS, несколько backend через `proxy { to ... }` с round-robin и failover при ошибке подключения, TTL-кэш DNS, `SO_KEEPALIVE`, PROXY protocol v1/v2 (включая смешанный режим `from_trusted`). TLS handshake и шифрование остаются end-to-end с backend.
- Caddyfile/Raddyfile: автоматический HTTPS, Cloudflare DNS, reverse proxy, маршрутизация, статика, response headers, `import` и короткий синтаксис `tls://sni:port`/`tcp://listen:port` для Layer 4 (плюс совместимый `layer4`).

## Запуск

```sh
# Опционально для примера Cloudflare DNS-01 в Raddyfile:
# export CF_API_TOKEN='ваш-scoped-api-token'
cargo build --locked --release
./target/release/raddy --config Raddyfile validate
./target/release/raddy --config Raddyfile run
```

Если `--config` не задан, выбираются `raddy.json`, `Raddyfile`, `Caddyfile` в этом порядке. Путь с расширением `.json` разбирается как JSON, остальные — как Caddyfile. Для запуска используется один файл: смешивать JSON и Caddyfile нельзя.

Токен `CF_API_TOKEN` нужен только для Cloudflare DNS-01 и должен иметь права **Zone:Read** и **DNS:Edit**. Для раздельного доступа добавьте `zone_token` с **Zone:Read**, а основному токену оставьте **DNS:Edit**. Секреты лучше передавать через окружение, а не записывать напрямую в конфигурацию.

### Несколько адресов в блоке сайта

Запятая в конце строки продолжает список HTTP(S)-адресов на следующей строке. Между адресами можно оставлять пустые строки и комментарии. Каждый адрес сохраняет свой порт, а обработчики и `bind` применяются ко всему списку.

```caddyfile
https://*.edge.example.com:9443,
https://one.example.com,
two.example.com {
    respond "OK"
}
```

Если только `:9443` должен слушать на loopback, вынесите его в отдельный блок. Для `tcp://` и `tls://` указывается один адрес на блок.

### Сайты на Unix domain сокетах (`bind unix//...`)

HTTP- и HTTPS-сайты могут слушать на Unix domain сокетах вместо TCP-портов — это удобно для локальной передачи трафика без лишних портов за Xray `fallbacks` (`"dest": "/dev/shm/raddy-fallback.sock", "xver": 2`), Layer 4 SNI-маршрутизаторами (`proxy unix//...`), HAProxy или через общие volume между контейнерами:

```caddyfile
# Catch-all HTTP-сайт на Unix-сокете с правами 0666 (по умолчанию 0660)
# и приёмом входящего PROXY protocol v1/v2 (например, от Xray fallback с "xver": 2):
unix//run/raddy/fallback.sock|0666 {
    proxy_protocol v2
    root * /srv/decoy
    file_server
}

# Виртуальный хост HTTP на Unix-сокете параллельно с TCP :80 без конфликта bind:
http://*.app.example.com {
    bind unix//run/raddy/app.sock|0660
    reverse_proxy http://127.0.0.1:9001
}

:80 {
    respond 301 {
        header Location https://{host}{uri}
    }
}

# Внутреннее завершение HTTPS поверх Unix-сокета:
https://unix//run/raddy/internal-tls.sock|0600 {
    tls internal
    respond "TLS over Unix socket" 200
}
```

- **Форматы адресов и права доступа:** поддерживаются `unix//abs/path.sock`, `unix:///abs/path.sock`, `unix:/abs/path.sock` и `unix/rel/path.sock` (разрешается относительно файла конфигурации) с опциональным восьмеричным суффиксом `|<mode>`, например `|0666` или `|0600` (по умолчанию `0660`). В Docker-образе каталог `/run/raddy` предустановлен с правами `0755` (`10001:10001`), а в `deploy/raddy.service` задано `RuntimeDirectoryMode=0755`, чтобы внешние сервисы вне группы `raddy` (например, `xray.service`) могли подключаться к сокетам с `|0666`, тогда как сокеты `0660` остаются приватными для группы; в Docker Compose смонтируйте `/run/raddy:/run/raddy` (или общий volume) для обмена сокетами с хостом или соседними контейнерами. Сокет создаётся атомарно через приватный `0700` каталог перед `rename(2)`, мёртвые сокеты безопасно заменяются без перехвата живых слушателей, а при удалении из конфига или завершении процесса сокет удаляется автоматически (`SIGUSR2` бесшовно наследует открытые FD).
- **Изоляция от TCP `:80` / `:443`:** Unix-сайты не конфликтуют с `bind` на TCP-слушателях, их маршруты строго изолированы от TCP, а если в конфиге настроены только Unix-сайты (и не требуется ACME HTTP-01), Raddy вообще не открывает TCP `:80` и `:443`.
- **Протоколы и входящий `proxy_protocol`:** поддерживаются HTTP/1.1 (включая fast-path `reverse_proxy` и `profile nginx-1.28-openssl-3`), `h2c` prior knowledge, WebSocket Upgrade, `file_server`, WAF, `rate_limit` и TLS (`tls internal`, статические PEM, ACME). Директива сайта `proxy_protocol` (`proxy_protocol [on|off|v1|v2]`) разбирает входящий заголовок PROXY protocol v1/v2 и передаёт реальный IP клиента в `X-Forwarded-For`, `@matcher remote_ip`/`client_ip`, `rate_limit`, WAF, `max_connections_per_ip` и access-логи.
- **Эквивалент в JSON:** поля `"unix_listen": "/run/raddy/fallback.sock"` (или `"unix//..."`), `"unix_mode": "0666"` и `"proxy_protocol": true` в объекте сайта (`"sites"`).

## Docker

Готовые образы публикуются для `linux/amd64` и `linux/arm64` в Docker Hub (`raddyserver/raddy:v0.6.1`) и GHCR (`ghcr.io/raddyserver/raddy:v0.6.1`), а тег `:latest` указывает на последний стабильный релиз. Также можно собрать образ из исходников или загрузить архив из раздела Releases через `docker load`.

```sh
docker build -t raddy:local .
docker run --rm --name raddy -p 80:80 -p 443:443 \
  --mount type=bind,src="$PWD/Raddyfile",dst=/etc/raddy/Raddyfile,readonly \
  --mount type=volume,src=raddy-data,dst=/data \
  --env CF_API_TOKEN ghcr.io/raddyserver/raddy:v0.6.1
```

Перед запуском адаптируйте `Raddyfile`: адреса upstream должны быть доступны из контейнера, а для статики нужно смонтировать каталог. Для дополнительных TCP listener публикуйте соответствующие порты отдельными `-p`. Сертификаты и ACME-аккаунт храните в `/data`; монтируемые конфиг и сертификаты должны быть доступны для чтения UID `10001`. `CF_API_TOKEN` нужен только при использовании Cloudflare и передаётся из окружения хоста.

### Закрытие WebSocket

После `101 Switching Protocols` Raddy не ограничивает время простоя туннеля и использует zero-heap в простое `WsRelay`. Когда Raddy прочитает EOF от клиента или backend, обратное направление может дослать данные в течение 10 секунд. Если за это время туннель не закроется, Raddy освободит оба сокета. Настройки `stream_idle_timeout`, TCP и TLS passthrough от этого не меняются.

В Linux-сборках jemalloc освобождает неиспользуемые страницы после всплесков подключений. Параметры по умолчанию — `background_thread:true,narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:0`. Их можно переопределить переменной окружения процесса или контейнера `_RJEM_MALLOC_CONF`. Значение `confirm_conf:true` выводит настройки при запуске.

### Docker Compose (Linux, сеть хоста)

Сохраните `compose.yaml` рядом с вашим `Raddyfile`:

```yaml
services:
  raddy:
    image: ghcr.io/raddyserver/raddy:v0.6.1
    container_name: raddy
    restart: unless-stopped
    stop_grace_period: 35s
    network_mode: host
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      - CF_API_TOKEN
    volumes:
      - ./Raddyfile:/etc/raddy/Raddyfile:ro
      - raddy-data:/data

volumes:
  raddy-data:
```

Подготовьте свой `Raddyfile` и запустите:

```sh
docker compose run --rm raddy validate
docker compose up -d
```

В режиме `host` секция `ports:` не нужна: Raddy слушает порты прямо на хосте. Проверьте, что они свободны, и ограничьте доступ к внутренним портам через `bind` или файрвол. Если Xray работает на том же Linux-хосте, upstream `127.0.0.1:10001` будет указывать на него, а не на отдельную сеть контейнера.

### Автоматический HTTPS (HTTP-01)

Именованный HTTPS-сайт без PEM-файлов и токена Cloudflare автоматически получает сертификат через **ACME HTTP-01**. Направьте записи `A`/`AAAA` на сервер, откройте TCP-порт `80` для центра сертификации и сохраняйте `data_dir` между запусками. При первом запуске HTTPS для нового имени станет доступен после проверки домена; при перезапуске Raddy сразу загружает действующий кэшированный сертификат. Для wildcard-сертификатов нужен DNS-01 или готовые PEM-файлы.

### Предпочтение шифров для входящего HTTPS

Глобальная директива `tls_cipher_preference` по умолчанию имеет значение `auto`:

- На **x86-64** Raddy предпочитает ChaCha20-Poly1305, если CPU не поддерживает одновременно AES-NI и PCLMULQDQ; иначе учитывается порядок шифров клиента.
- На **aarch64** Raddy предпочитает ChaCha20-Poly1305, если CPU не поддерживает одновременно AES и PMULL; иначе учитывается порядок шифров клиента.
- На других архитектурах используется порядок клиента.

Значения `client`, `chacha20` и `aes128` принудительно задают поведение. При явном серверном предпочтении выбранный набор TLS 1.3 ставится первым, а другие поддерживаемые шифры остаются запасными. Настройка действует на новые HTTPS-соединения после reload.

### Cloudflare DNS-01

Для автоматического HTTPS через Cloudflare DNS-01 (включая wildcard-домены вроде `*.example.com`) положите `.env` рядом с `compose.yaml` и запускайте Compose из этого каталога:

```dotenv
CF_API_TOKEN=ваш_токен_Cloudflare
```

Не коммитьте `.env`. Если переменная уже экспортирована в оболочке, её значение имеет приоритет. В `Raddyfile` укажите `api_token {env.CF_API_TOKEN}` в блоке `cloudflare` и храните данные под `/data` (например, `data_dir /data/raddy-data`). Без Cloudflare токен не нужен. Если образ из GHCR недоступен, в клоне репозитория замените `image:` на `build: .` и выполните `docker compose build`.

При выпуске через DNS-01 Raddy сначала создаёт все нужные TXT-записи (устраняя коллизии кэша для совместных заказов `example.com` + `*.example.com`), затем проверяет их распространение напрямую на авторитетных NS-серверах зоны и только после этого запускает проверку у CA. Если в одном сайте одновременно перечислены wildcard (`*.example.com`) и покрываемые им одноуровневые поддомены (`test.example.com`), Raddy автоматически исключает избыточные одноуровневые поддомены из ACME-заказа (предотвращая ошибку Let's Encrypt `urn:ietf:params:acme:error:malformed` и переиспользуя кэшированный сертификат `*.example.com`), сохраняя при этом корневой домен (`example.com`) и многоуровневые поддомены (`a.b.example.com`). Продление выполняется автоматически при остатке срока меньше `min(30 дней, срок действия / 3)` (работает и с обычными 90-дневными, и с короткоживущими сертификатами).

### HostUp DNS-01

Raddy включает встроенный клиент **HostUp API v2** (`https://cloud.hostup.se/api/v2`, Bearer-токен с правами `read:dns` и `write:dns`, чтение `HOSTUP_API_KEY` из окружения по умолчанию). Поддерживаются курсорная пагинация зон, сериализация изменений по зоне (для совместного выпуска `example.com` + `*.example.com`), ограничение TTL в диапазоне `60..=86400` секунд, ошибки RFC 7807 Problem Details, повторы с учётом `Retry-After` и отказоустойчивый журнал очистки TXT с привязкой к провайдеру.

HostUp можно задать глобально (`acme_dns hostup`, `dns hostup` или `hostup { ... }`) либо на уровне сайта (`tls { dns hostup ... }`). В одном экземпляре Raddy можно свободно комбинировать сайты с Cloudflare DNS-01, HostUp DNS-01 и HTTP-01:

```caddyfile
{
    # Глобальный провайдер по умолчанию (берёт HOSTUP_API_KEY из окружения):
    acme_dns hostup
    # Или явный токен / имя переменной окружения:
    # hostup {
    #     api_token {env.HOSTUP_API_KEY}
    #     api_token_env HOSTUP_API_KEY
    # }
}

app.example.se, *.app.example.se {
    tls {
        dns hostup {
            api_token {env.HOSTUP_API_KEY}
        }
    }
    reverse_proxy http://127.0.0.1:10001
}
```

В JSON задаются `"hostup": {"api_token": "...", "api_token_env": "HOSTUP_API_KEY"}`, опциональный `"default_dns_provider": "hostup"` и `"dns_provider": "hostup" | "cloudflare"` в объекте сайта.

### Локальный CA (`tls internal`)

Для локальной разработки, приватных LAN/VPN-узлов, IP-адресов без домена и внутренних сервисов без публичного DNS или ACME укажите **`tls internal`** (либо `tls internal { on_demand }` / `tls { issuer internal; on_demand }`):

```caddyfile
# Домены, wildcard и смешанные блоки HTTP + HTTPS:
example.local, *.example.local {
    tls internal
    reverse_proxy http://127.0.0.1:8080
}

http://localhost, https://localhost {
    tls internal
    respond "Hello from local HTTPS"
}

# IPv4 / IPv6-адреса (работают без SNI):
https://127.0.0.1:8443, https://[::1]:8443 {
    tls internal
    respond "IP literal TLS"
}

# Catchall / порт без хоста (автоматический выпуск по SNI на лету + IP fallback):
:9443 {
    tls internal
    respond "On-demand internal TLS"
}

# Layer 4 TLS-терминация (`tls://`, `tcp://` или `layer4`):
tls://l4.example.local:10443 {
    tls internal
    tls_alpn h2 http/1.1
    proxy 127.0.0.1:9000
}
```

В JSON укажите `"tls_internal": true` (или `"internal": true`) и опционально `"tls_on_demand": true` (или `"on_demand": true`) в объекте сайта `"sites"` либо в `"streams"` с `"type": "tls_terminate"`.

- **Двухъярусный локальный ECDSA P-256 PKI:** Raddy создаёт 10-летний корневой CA (`Raddy Local Authority - ECC Root`) и 60-дневный промежуточный CA (`Raddy Local Authority - ECC Intermediate`) с автообновлением, отдавая полную цепочку `leaf + intermediate` (`BasicConstraints: CA:FALSE`, `DigitalSignature`, `ServerAuth`, `SanType::IpAddress` для IP и `SanType::DnsName` для доменов/wildcard).
- **Хранение и офлайн-проверка:** файлы сохраняются в `<data_dir>/pki/local/{root.crt,root.key,intermediate.crt,intermediate.key}` (`0644` сертификаты, `0600` приватные ключи); `<data_dir>` определяется по приоритету `RADDY_DATA_DIR`, явный `data_dir`, `$STATE_DIRECTORY` / `/var/lib/raddy` (systemd), `/data` (Docker) или `~/.local/share/raddy`. `raddy validate` всегда работает полностью офлайн без записи на диск, а при read-only ФС `raddy run` автоматически переключается на in-memory CA. При активации `tls internal` путь к `root.crt` выводится в `INFO`-лог.
- **On-demand SNI, reload и метрики:** для catchall (`https://*`, `:8443`, `tcp://:port { tls internal }`) и `tls internal { on_demand }` листовые сертификаты выпускаются на лету в ограниченном LRU-кэше на `1 024` записи (при подключении по IP без SNI отдаётся fallback-сертификат на `localhost` / `127.0.0.1` / `::1`). Перезагрузка по `SIGUSR1` сохраняет Root/Intermediate CA и кэш листьев, фоновая задача продлевает сертификаты до истечения срока, `/metrics` экспортирует `raddy_cert_expiry_seconds`, а `file_server` блокирует доступ к `<data_dir>/pki/local` внутри webroot.
- **Доверие к `root.crt`:**
  - **curl:** `curl --cacert /var/lib/raddy/pki/local/root.crt https://example.local/`
  - **Debian / Ubuntu:** `sudo cp /var/lib/raddy/pki/local/root.crt /usr/local/share/ca-certificates/raddy-local-root.crt && sudo update-ca-certificates`
  - **macOS:** `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.local/share/raddy/pki/local/root.crt`

Минимальная конфигурация для HTTP без Cloudflare:

```json
{
  "http_addr": "127.0.0.1:8080",
  "sites": [{"hosts": ["localhost"], "tls": false, "root": "./public"}]
}
```

### Поля

- `http_addr`, `https_addr`: адреса прослушивания, по умолчанию `:80`, `:443`.
- `email`: контакт для нового ACME account.
- `acme_ca`: URL ACME directory; по умолчанию production Let's Encrypt. Для тестирования используйте `https://acme-staging-v02.api.letsencrypt.org/directory`.
- `data_dir`: ACME accounts и сертификаты, по умолчанию `./raddy-data`.
- `redirect_http`: перенаправление HTTP на HTTPS, по умолчанию `true`.
- `request_timeout_secs`: значение по умолчанию для ожидания заголовков upstream (`response_header_timeout`, по умолчанию `60`). Передача порций тела запроса продлевает ожидание заголовков; после завершения загрузки у upstream есть этот интервал на ответ (`504` при таймауте). После получения заголовков ответа потоковая передача тела по умолчанию **не ограничена по простою** (`stream_idle_timeout off`), если не задан явный `stream_idle_timeout`. TCP-подключение к HTTP-upstream имеет отдельный лимит 10 секунд.
- `max_header_size`: максимум для HTTP/1 буфера заголовков, по умолчанию `65536`.
- `max_connections`: общий лимит принятых клиентских TCP-соединений на процесс, включая HTTPS, passthrough и WebSocket после Upgrade. `0` (по умолчанию) отключает лимит. В Raddyfile — глобальная опция `max_connections 4096`. При превышении новые соединения закрываются без HTTP-ответа; reload не прерывает уже принятые потоки и не сбрасывает счётчик. Это не лимит файловых дескрипторов или HTTP/2-потоков; оставляйте запас для соединений к backend. При `EMFILE`/`ENFILE` и временных ошибках нехватки буферов приём новых соединений повторяется после паузы.
- `static_cache_entries`: максимум записей на один файловый кэш, по умолчанию `1024`; `0` отключает кэш. На Unix запись может содержать тело файла до 128 КиБ в пределах общепроцессного бюджета закэшированных тел до 64 МиБ (без учёта метаданных и активных ответов). Общее число закэшированных дескрипторов файлов также ограничено общепроцессным бюджетом FD. Большие файлы передаются потоком.
- `static_cache_ttl_secs`: TTL файлового кэша, по умолчанию `30`. Для малых файлов значения ETag, метаданных и тела могут оставаться прежними до истечения TTL, даже после замены или удаления файла. При `0` Raddy открывает путь заново для каждого запроса. Для частого обновления статики используйте имена с хэшем содержимого или уменьшите TTL.
- `h2_keepalive_interval_secs`, `h2_keepalive_timeout_secs`, `h2_max_frame_size`: глобальные параметры HTTP/2 (по умолчанию `null` / `off`, `10`, `16384`; подробнее в разделе [Настройка HTTP/2](#настройка-http2)).
- `trusted_proxies`, `trusted_proxies_file`, `client_ip_headers`: доверенные прокси (например, `["cloudflare"]`) и заголовки реального IP клиента (по умолчанию `["X-Forwarded-For"]`; подробнее в разделе [Доверенные прокси и реальный IP клиента](#доверенные-прокси-и-реальный-ip-клиента)).
- `metrics_addr`, `max_connections_per_ip`, `access_log`: встроенные метрики (`/metrics`, `/healthz`), лимит соединений на IP и структурированный JSON access log (подробнее в разделе [Наблюдаемость, rate limiting и защита по IP](#наблюдаемость-rate-limiting-и-защита-по-ip)).
- `sites`: массив сайтов.
  - `listen`: индивидуальный TCP-адрес прослушивания HTTPS-сайта (`IP:порт`, по умолчанию `https_addr`; несовместим с `unix_listen`).
  - `unix_listen`, `unix_mode`, `proxy_protocol`: путь к Unix domain сокету сайта (`"/run/raddy/site.sock"` или `"unix//..."`), восьмеричные права доступа (например, `"0660"` или `"0666"`, по умолчанию `"0660"`) и приём входящего PROXY protocol v1/v2 (`true`/`false`, только для `unix_listen`).
  - `hosts`: точные имена, `*.example.com` или `"*"`.
  - `upstreams`: origin URL без пути (`http://`, `https://`, `h2c://`) или Unix domain socket (`unix//...`, `h2c+unix//...`).
  - `root`: каталог статики; по умолчанию ищутся `index.html`, `index.htm`.
  - `index`: собственный приоритет index-файлов.
  - `tls`: включить TLS, по умолчанию `true`.
  - `tls_internal` (`internal`): использовать встроенный двухъярусный локальный CA (`tls internal`) вместо ACME или внешних PEM-файлов; опционально `tls_on_demand` (`on_demand`) включает выпуск по SNI на лету.
  - `certificate_file`, `private_key_file`: использовать существующие PEM вместо ACME.

`hosts: ["*"]` для HTTPS поддерживается с готовыми PEM-сертификатами или с `tls internal` (`"tls_internal": true`); для автоматического ACME необходимо перечислить конкретные доменные имена и иметь открытый порт 80 (HTTP-01) или DNS-зону Cloudflare/HostUp (DNS-01).

## DNS CLI

Можно использовать только `CF_API_TOKEN`, без `raddy.json`:

```sh
export CF_API_TOKEN='ваш-scoped-api-token'
raddy dns zones
raddy dns list example.com
raddy dns add example.com --type TXT _acme-challenge 'значение' --ttl 120
raddy dns set example.com --type A www '192.0.2.1' --ttl 300
raddy dns delete example.com --type TXT _acme-challenge 'значение'
raddy dns challenge www.example.com 'значение-acme'
raddy dns cleanup www.example.com 'значение-acme'
```

`set` ищет запись по имени и типу, затем создаёт или обновляет её через PATCH. `delete` без значения удаляет все совпадения по имени и типу; TXT сопоставляется после RFC 1035 декодирования (некорректные посторонние TXT-записи пропускаются). При явном значении удаляются только точные совпадения. Пустая строка TXT в значении интерпретируется как wildcard при удалении.

## TCP и TLS passthrough

В Caddyfile/Raddyfile рекомендуется короткий синтаксис `tls://`/`tcp://`:

```caddyfile
# :9443 — порт прослушивания, app.example.com — SNI-маршрут.
tls://app.example.com:9443 {
	proxy {
		to 10.0.0.10:443 10.0.0.11:443
	}
}

tls://*.internal.example.com:9443 {
	proxy 10.0.1.10:443
}

# Необязательный fallback для остального SNI.
tls://*:9443 {
	proxy 10.0.2.10:443
}

# Обычный TCP без SNI.
tcp://:5432 {
	proxy 10.0.0.20:5432
}
```

Для TLS все блоки с одним портом объединяются в один listener. Имя до `:port` — только SNI, а не адрес bind. Для TCP `:port` означает `default_bind` (по умолчанию `0.0.0.0`); можно указать `tcp://127.0.0.1:5432`. Для TLS bind задаётся внутри блока: `bind 127.0.0.1`. На общем порту адрес bind должен совпадать, а заданные параметры TLS-инспекции должны совпадать между `tls://` блоками.

`tls://` без вложенной директивы `tls` работает как **passthrough**: Raddy читает ClientHello, выбирает backend и передаёт исходные TLS-байты (подходит для Xray REALITY и других сквозных TLS-бэкендов). Если внутри `tls://host:port`, `tcp://:port` или маршрута `layer4` указать **`tls acme`**, **`tls <email@domain>`**, **`tls { dns cloudflare [token] }`**, **`tls { dns hostup [token] }`**, `tls internal` либо одну или несколько директив `tls <cert.pem> <key.pem>` (и опционально `tls_alpn <proto...>`; в JSON: `"type": "tls_terminate"`, `"tls_acme": true` / `"acme": true`, `"dns_provider": "cloudflare" | "hostup"` на уровне stream или отдельных `"routes"`, `"tls_internal": true` или `"certificates"`), включается **Layer 4 TLS-терминация** (аналог nginx `stream { listen 443 ssl; proxy_pass ...; }`) с нативным выпуском и горячим автопродлением сертификатов ACME (HTTP-01 и DNS-01 без обрыва открытых L4-соединений и с экспортом `raddy_cert_expiry_seconds{host="<sni>"}`), выбором по SAN/wildcard или on-demand выпуском для `tls internal`, и передачей расшифрованного TCP-потока (с опциональным `proxy_protocol v1|v2`) в TCP или Unix-сокет. Для ACME на L4 требуется явное доменное имя SNI (`*` и IP-литералы отклоняются, а для `*.example.com` обязателен DNS-01). Если список HTTP `sites` пуст и маршрут L4 использует HTTP-01, Raddy автоматически поднимает `http_addr` (`:80`) только для `/.well-known/acme-challenge/<token>`; если используется только DNS-01 и `sites` пуст, порт `80` вообще не открывается. Приоритет на общем порту: точный SNI, wildcard на одну DNS-метку, затем `tls://*:port`, затем `tcp://`. Внутри каждого уровня SNI маршруты с фильтром IP (`handle remote_ip` / `remote_ip_file`) проверяются в порядке объявления раньше безусловного маршрута. Одинаковый безусловный шаблон одновременно в `tls://` и HTTPS запрещён, но `tls://` маршрут с IP-фильтром может разделять SNI с HTTPS-сайтом: клиенты с несовпадающим IP переходят на HTTPS-терминацию (и используют быстрый путь `HttpsDirect` без `peek`, если ни один passthrough/TCP-маршрут не подходит для их IP). Обычный TCP или полноценный ClientHello без подходящего маршрута попадает в TCP fallback, если он настроен. Невалидный или незавершённый ClientHello не переключается на TCP. Если клиент ничего не отправляет, TCP fallback получает соединение после таймаута распознавания TLS (по умолчанию 10 с); для протоколов, где сервер говорит первым, лучше использовать отдельный порт.

Внутри `proxy` (в `tls://`, `tcp://` и `layer4`) можно перечислять несколько upstream в одной строке (`proxy addr1 addr2`) или внутри блока через `to` / `upstream` (`proxy { to addr1 addr2 }` или несколько строк `to`). Несколько upstream балансируются по round-robin с автоматическим failover на следующий backend при ошибке подключения. Для доменных upstream используется TTL-кэш DNS, а на клиентских и upstream-сокетах включается TCP `SO_KEEPALIVE` (`60s` idle / `15s` interval / `4` повтора на Linux/macOS).

**Диапазоны портов в upstream и 1-к-1 перенаправление диапазонов listener (`host:start-end` и `{port}`, до `1024` портов в диапазоне):**

- **Диапазоны портов пула балансировки upstream:** в HTTP `reverse_proxy` / `to` / `upstream` (`http://`, `https://`, `h2c://` или `host:start-end`, включая IPv6 `[::1]:10000-10009` и домены `backend.local:10000-10009`, как в Raddyfile, так и в JSON `upstreams`) и в однопортовых Layer 4 `proxy` (`tcp://`, `tls://`, `udp://`, `quic://`, `layer4`) запись `host:start-end` автоматически разворачивается в пул отдельных backend (`1..=65535`, `start <= end`, не более `1024` портов). Доменные имена с дефисом (`my-app-1.local:8080`) и пути Unix-сокетов (`unix//dev/shm/xray-1.sock`) работают без изменений.
- **1-к-1 диапазоны портов на Layer 4 listener:** `tcp://:10000-10009`, `tcp://127.0.0.1:10000-10009`, `tcp://[::]:10000-10009`, `tls://app.example.com:10000-10009`, `udp://:20000-20099`, `quic://hy2.example.com:20000-20009`, `layer4 { :10000-10009 { ... } udp/:20000-20009 { ... } }` и JSON `"listen": "0.0.0.0:10000-10009"` открывают каждый порт диапазона (до `1024` портов с проверкой пересечений отдельно для TCP и UDP) и сопоставляют upstream по правилам:
  - **Диапазон upstream той же длины** (`proxy 127.0.0.1:10000-10009` или со смещением `proxy 127.0.0.1:20000-20009`, в том числе несколько таких диапазонов для балансировки): **1-к-1** (`listen_start + i` → `up_start + i`; несовпадение длины диапазонов отклоняется при валидации).
  - **Плейсхолдер `{port}`** (`proxy 127.0.0.1:{port}` / `[::1]:{port}` / `backend.local:{port}`): **1-к-1** (`listen_port` → `host:listen_port`; в HTTP `reverse_proxy` отклоняется).
  - **Одиночный фиксированный upstream** (`proxy 127.0.0.1:9000`, или `unix//...` для TCP/TLS): **все-к-одному** для всех портов диапазона (например, Hysteria2 UDP port hopping `udp://:20000-20099 { proxy 127.0.0.1:10010 }`).

### Layer 4 UDP-прокси (`udp://`) и QUIC SNI passthrough (`quic://`)

Пространства портов TCP и UDP полностью независимы: `quic://...:443` и `udp://:443` могут работать на порту `443` одновременно с HTTPS-сайтами, `tls://` и `tcp://` (а `udp://:80` — одновременно с `http_addr` `:80`).

```caddyfile
# Мультиплексирование нескольких QUIC-бэкендов (Hysteria2, TUIC, Xray XHTTP/H3, HTTP/3) по SNI на UDP :443
quic://hy2.example.com:443 {
    idle_timeout 60s
    max_sessions 4096
    handle remote_ip 10.0.0.0/8 {
        proxy 127.0.0.1:10011
    }
    proxy {
        to 127.0.0.1:10010 127.0.0.1:10012
        lb_policy ip_hash
        fail_duration 10s
        max_fails 2
    }
}

quic://*.tuic.example.com:443 {
    proxy 127.0.0.1:10020
}

# Необязательный fallback для QUIC Initial с любым другим SNI (или без SNI)
quic://*:443 {
    proxy 127.0.0.1:10030
}

# Необязательный fallback для не-QUIC UDP на ТОМ ЖЕ порту UDP :443 (например, WireGuard / Salamander)
udp://:443 {
    proxy 127.0.0.1:51820
}

# Hysteria2 port hopping (все-к-одному) и 1-к-1 проброс диапазона UDP-портов
udp://:20000-20099 {
    proxy 127.0.0.1:10010
}

udp://:21000-21009 {
    proxy 127.0.0.1:{port}
}
```

- **Расшифровка QUIC Initial и маршрутизация по SNI (`quic://`, JSON `"type": "quic_passthrough"`):** Raddy расшифровывает пакеты QUIC v1 (`0x00000001`, RFC 9000 / RFC 9001) и QUIC v2 (`0x6b3343cf`, RFC 9369) Initial в памяти (включая coalesced-датаграммы и ограниченную сборку фрагментов `CRYPTO` до `16 КиБ` / `8` пакетов / `2 с` TTL для крупных постквантовых `X25519MLKEM768` `ClientHello`), выбирает маршрут по приоритету `точный SNI > *.wildcard > *` (с проверкой `handle remote_ip` / `remote_ip_file` перед безусловным маршрутом внутри каждого уровня) и пересылает **исходные нетронутые UDP-датаграммы** на выделенный эфемерный upstream UDP-сокет для каждой клиентской сессии. Не-QUIC пакеты (или QUIC-пакеты без совпавшего маршрута и без `quic://*`) передаются в `udp://` fallback на том же порту (если он задан) либо отбрасываются.
- **Таймауты сессий, защита от флуда и параметры:**
  - `idle_timeout <duration>` (JSON: `"idle_timeout_secs"`, по умолчанию `60s` для UDP/QUIC): закрывает неактивные UDP-сессии и освобождает эфемерные сокеты. Так как в UDP нет `FIN`/`RST`, значение `idle_timeout off` / `0s` для UDP и QUIC отклоняется.
  - `max_sessions <N>` (JSON: `"max_sessions"`, по умолчанию `4096`, диапазон `1..=1000000`): лимит активных сессий на UDP-порт; при заполнении таблицы сначала удаляются просроченные сессии, а лишние новые отбрасываются с инкрементом `raddy_udp_sessions_dropped_total`.
  - В `proxy` поддерживаются `to` / `upstream` (включая диапазоны портов и `{port}`), `lb_policy round_robin|least_conn|lowest_latency|ip_hash`, пассивный `fail_duration` / `max_fails` (срабатывает при ошибках DNS и ICMP `ECONNREFUSED`) и `bind <ip>`. TCP-специфичные опции (`proxy_protocol`, терминация `tls`, `unix//` upstream, `connect_timeout`, `handshake_timeout`, `max_handshake_bytes` и активные TCP/TLS/XHTTP health checks) для UDP/QUIC отклоняются.
  - В блоке `{ layer4 { ... } }` доступны `udp/:443 { ... }` и `udp://:443 { ... }` (в том числе с диапазонами портов) и матчер `@name { quic sni ...; remote_ip ... }`. В `/metrics` и `/metrics?format=json` экспортируются маршруты с `mode="udp"` и `mode="quic_passthrough"`, а `SIGUSR1` перезагружает маршруты без разрыва неизменившихся активных сессий.

Для Layer 4 маршрутов с несколькими backend (TCP или Unix) внутри блока `proxy` поддерживаются пассивный circuit breaker и активные проверки подключения:

- `fail_duration <duration>|off` (JSON: `fail_duration_secs`): пауза (cooldown) после `max_fails` подряд ошибок подключения (по умолчанию `10s` при нескольких upstream; `0s` / `off` отключает cooldown). Если все backend оказались в cooldown, Raddy всё равно пробует их по round-robin для мгновенного восстановления.
- `max_fails <N>` (JSON: `max_fails`, по умолчанию `1`): число подряд ошибок подключения для срабатывания cooldown.
- `health_interval <duration>` / `health_timeout <duration>` (JSON: `health_interval_secs` / `health_timeout_secs`, таймаут по умолчанию `3s` и требует `health_interval`): периодические параллельные TCP/Unix-пробы, автоматически исключающие недоступные backend и возвращающие их в ротацию при восстановлении.

Общий порт с HTTPS и passthrough выглядит так:

```caddyfile
tls://test.example.com:443 {
    proxy 127.0.0.1:10002
}

*.example.com {
    respond "HTTPS"
}

tcp://:443 {
    proxy 127.0.0.1:10003
}
```

Для HTTPS укажите Cloudflare DNS-01 или PEM, как в обычном HTTPS-сайте. `tcp://` необязателен: без него обычный TCP и неизвестные TLS-имена не передаются backend.

Поля внутри блока: `proxy`, `bind`, `connect_timeout`, `idle_timeout`, `handshake_timeout`, `max_handshake_bytes`. Для TCP доступны только `proxy`, `bind`, `connect_timeout` и `idle_timeout`: handshake-настройки относятся только к TLS. Значения по умолчанию: `10s`, `5m`, `10s` и `16384` (до `65536` для крупных постквантовых ClientHello). `idle_timeout` (и глобальный `stream_idle_timeout`) также принимает `off` / `0s` для отключения таймаута простоя на долгоживущих тихих туннелях (обрыв полуоткрытых соединений контролируется через `SO_KEEPALIVE`).

Синтаксис `layer4` также поддерживается; для общего порта проще использовать отдельные `tls://` и `tcp://` блоки. Полный пример — `Raddyfile`.

Для JSON TCP и TLS passthrough задаются отдельно от HTTP `sites` в массиве `streams`. Они могут работать вместе с HTTP или отдельно, без занятия портов 80/443.

```json
{
  "sites": [],
  "streams": [
    {
      "listen": "0.0.0.0:9443",
      "type": "tls_passthrough",
      "routes": [
        {"sni": "app.example.com", "upstreams": ["10.0.0.10:443", "10.0.0.11:443"]},
        {"sni": "*.internal.example.com", "upstreams": ["10.0.1.10:443"]},
        {"sni": "*", "upstreams": ["10.0.2.10:443"]}
      ]
    },
    {
      "listen": "0.0.0.0:5432",
      "type": "tcp",
      "routes": [{"upstreams": ["10.0.0.20:5432"]}]
    }
  ]
}
```

- `type: "tcp"`: одна default route, никакого SNI; поддерживаются любые TCP-протоколы.
- `type: "tls_passthrough"`: Raddy читает только TLS ClientHello, выбирает route по SNI и отправляет исходные байты upstream. Сертификаты backend используются напрямую: Raddy их не расшифровывает и не подменяет.
- SNI: точное имя, `*.example.com` на один DNS-label, `"*"` для fallback. Без SNI и без fallback соединение закрывается.
- `connect_timeout_secs`: подключение к upstream, по умолчанию `10`.
- `idle_timeout_secs`: отсутствие данных в любую сторону, по умолчанию `300` (`0` отключает таймаут простоя, полагаясь на `SO_KEEPALIVE`).
- `handshake_timeout_secs`: чтение ClientHello, по умолчанию `10`.
- `max_handshake_bytes`: максимум данных ClientHello, по умолчанию `16384` (до `65536`).

SNI — не аутентификация: клиент может указать чужое имя. Для ограничения доступа используйте firewall, mTLS на backend или другую защиту приложения. Plain HTTP не делит порт со stream или HTTPS.

### Пул HTTP/1.1, быстрый путь и таймауты HTTP reverse proxy по маршрутам

```caddyfile
reverse_proxy http://127.0.0.1:10001 {
    http1_pool on
    connect_timeout 10s
    response_header_timeout 60s
    stream_idle_timeout off
    flush_interval -1
}
```

По умолчанию (`http1_pool on`) `reverse_proxy` переиспользует соединения с незашифрованным HTTP/1.1-бэкендом через выделенный пул на каждый upstream (до 128 свободных соединений до 90 секунд) и обслуживает подходящие keep-alive маршруты через прямой однозадачный быстрый путь HTTP/1.1 reverse proxy. Для HTTPS, `h2c`, WebSocket Upgrade, `CONNECT`, запросов к `*` и исходящего PROXY protocol автоматически используются соответствующие транспорты. Чтобы вернуться к стандартному пулу клиента Hyper для конкретного маршрута, укажите `http1_pool off` внутри `reverse_proxy` или `"http1_pool": false` в JSON-объекте `proxy`.

Опции таймаутов и потоковой передачи внутри `reverse_proxy`:

- `connect_timeout`: положительный лимит TCP-подключения в целых секундах (по умолчанию `10s`, не таймаут TLS).
- `response_header_timeout`: ожидание заголовков upstream с учётом повторов (по умолчанию равно глобальному `request_timeout`, т. е. `60s`; также принимает `off` / `0s`, в JSON `0`, для отключения). Активная отправка тела запроса продлевает ожидание.
- `stream_idle_timeout`: пауза между кадрами тела ответа после заголовков. По умолчанию **`off`** (отключено после получения заголовков ответа, как в Caddy — тихие туннели XHTTP, gRPC и SSE не разрываются через 60 секунд). Если задан явный положительный интервал, активная отправка тела **того же HTTP-запроса** также продлевает ожидание (активность разных запросов XHTTP не суммируется; к WebSocket после Upgrade этот таймер не применяется).
- `flush_interval`: директива совместимости с Caddy v2; принимает `-1`, `0` или `0s` как no-op (Raddy всегда передаёт ответы потоково без буферизации; положительные интервалы буферизации отклоняются).
- `max_streams_per_conn <1|auto|0|N>` (также поддерживается внутри `transport http { ... }`; JSON: `h2c_max_streams_per_conn` или псевдоним `max_streams_per_conn` в `proxy`): управляет числом одновременных потоков на одно `h2c://` / `h2c+unix//` соединение с upstream:
  - **`1` (по умолчанию):** выделенное `h2c`-соединение на каждый активный поток с тёплым keep-alive переиспользованием (до 256 простаивающих соединений, TTL простоя 90 секунд, без потолка активных соединений — как keepalive в nginx). Полностью устраняет head-of-line блокировку окна управления потоком HTTP/2 как на скачивание, так и на загрузку при совместной работе быстрых и зависших туннелей XHTTP/gRPC.
  - **`auto` / `0`:** мультиплексирование до значения `SETTINGS_MAX_CONCURRENT_STREAMS`, объявленного upstream, с автоматическим масштабированием до 1 024 соединений и окном приёма соединения `512 МиБ`.
  - **`<N>` (`>= 2`):** мультиплексирование до `min(N, SETTINGS_MAX_CONCURRENT_STREAMS)` потоков на соединение.
- `fail_duration <duration>|off` (JSON: `fail_duration_secs`): пассивный cooldown для `reverse_proxy` с несколькими upstream (по умолчанию `10s` при `upstreams.len() > 1`; `0s` / `off` отключает). Срабатывает как при ошибках транспорта, так и при таймаутах подключения/заголовков (`504`), сразу пропуская недоступный backend при наличии живых (и возвращаясь к перебору всех при cooldown всех backend).

JSON: `connect_timeout_secs`, `response_header_timeout_secs` (`0` отключает) и `stream_idle_timeout_secs` (отсутствие/`null`/`0` отключает) в `proxy`.

### Unix domain socket upstream

На Unix-платформах (Linux/macOS) Raddy поддерживает Unix domain socket upstream для HTTP/1.1, WebSocket, `h2c` (Xray XHTTP/gRPC), активных health checks и Layer 4 (`tls://`, `tcp://`, `layer4`), включая списки `to` и исходящий `proxy_protocol v1|v2`:

- **Синтаксис HTTP/1.1, WebSocket и Layer 4:** `unix//abs/path.sock`, `unix:///abs/path.sock`, `unix:/abs/path.sock` или относительный путь `unix/rel.sock` (`unix:./rel.sock`, `unix:../rel.sock`).
- **Синтаксис `h2c` (HTTP/2 cleartext):** `h2c+unix//abs/path.sock`, `h2c://unix//abs/path.sock` (или любой вариант `unix` выше), либо блок в стиле Caddy `transport http { versions h2c }` (а также `versions h2c 2` / `versions 2 h2c`) внутри `reverse_proxy` (преобразует `unix//...` в `h2c+unix//...` и `http://...` в `h2c://...` как на уровне сайта, так и внутри `handle` / `handle_path` / `route`).
- **Сохранение `Host` / `:authority`:** для Unix upstream клиентский заголовок `Host` / `:authority` сохраняется по умолчанию (подстановка `localhost` используется только если заголовок отсутствует, например в HTTP/1.0 или при health check; явное переопределение — через `header_up Host ...`).

```caddyfile
tls://reality.example.com:443 {
    proxy unix//run/xray/reality.sock {
        proxy_protocol v2
    }
}

app.example.com {
    handle /xhttp/* {
        reverse_proxy unix//run/xray/xhttp.sock {
            transport http {
                versions h2c
            }
        }
    }

    handle /ws/* {
        reverse_proxy unix//run/xray/ws.sock {
            proxy_protocol v2
        }
    }

    handle {
        reverse_proxy unix//run/app/http.sock
    }
}
```

### Маршрутизация по исходному IP (CIDR)

Raddy компилирует списки IP/CIDR и внешние CIDR-файлы в объединённые интервалы `IpSet` с поиском за `O(log N)` без аллокаций и автоматической канонизацией IPv4-mapped IPv6 (`::ffff:0:0/96`–`/128`). В любом IP-списке доступны встроенные пресеты `cloudflare` (официальные диапазоны IPv4 + IPv6) и `private_ranges` (RFC 1918, loopback, link-local, CGNAT `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`).

- **HTTP-матчеры:** внутри именованного `@matcher` используйте `remote_ip <cidrs...>` / `remote_ip_file <path>` (непосредственный адрес сокета или источник `proxy_protocol_accept`) и `client_ip <cidrs...>` / `client_ip_file <path>` (реальный IP клиента за `trusted_proxies`, иначе равен `remote_ip`). Оба матчера работают и на быстром пути `http1_proxy_fast`, и в полном HTTP-роутере.
- **Layer 4 (`tls://`, `tcp://`, `layer4`):** в `tls://` и `tcp://` используйте `handle remote_ip <cidrs...> { proxy ... }`, `handle remote_ip_file <path> { proxy ... }` или `handle { remote_ip ...; remote_ip_file ...; proxy ... }` перед необязательным верхнеуровневым fallback `proxy`. В `layer4` поддерживаются `@name { tls { sni ... }; remote_ip ...; remote_ip_file ... }`. Приоритет: уровень SNI (`exact > wildcard > *`) → маршруты с IP-фильтром (в порядке записи) → безусловный fallback.
- **Файлы CIDR и перезагрузка:** обычные файлы до 16 МиБ с комментариями `#` (полнострочными и встроенными), пустыми строками, CRLF и опциональным UTF-8 BOM. Относительные пути разрешаются относительно каталога исходного Caddyfile или JSON-конфига. `SIGUSR1` перечитывает обновлённые CIDR-файлы вне рабочих потоков Tokio, а все подключённые файлы автоматически защищены от раздачи статикой (`ProtectedPaths`).

```caddyfile
tls://edge.example.com:443 {
    handle remote_ip_file /etc/raddy/mobile-asns.cidr {
        proxy unix//run/xray/mobile.sock
    }
    proxy unix//run/xray/default.sock
}

app.example.com {
    @mobile {
        client_ip_file /etc/raddy/mobile-asns.cidr
    }
    handle @mobile {
        reverse_proxy unix//run/xray/mobile-http.sock
    }
    handle {
        reverse_proxy unix//run/xray/default-http.sock
    }
}
```

В JSON используйте `remote_ip` / `remote_ip_file` / `client_ip` / `client_ip_file` в `matcher` HTTP-маршрутов и `remote_ip` / `remote_ip_file` в `streams[].routes[]`.

### Доверенные прокси и реальный IP клиента

Если Raddy стоит за Cloudflare или другим обратным прокси, задайте `trusted_proxies` / `trusted_proxies_file` и `client_ip_headers` в глобальном блоке (также поддерживается совместимый с Caddy v2 блок `{ servers { ... } }` и одноимённые поля верхнего уровня в JSON):

```caddyfile
{
    servers {
        trusted_proxies static cloudflare
        # Или загрузка из файла:
        # trusted_proxies_file /etc/raddy/trusted-proxies.cidr
        client_ip_headers CF-Connecting-IP X-Forwarded-For
    }
}

app.example.com {
    reverse_proxy http://127.0.0.1:10001 {
        header_up X-Real-IP {client_ip}
        header_up X-Forwarded-For {client_ip}
    }
}
```

- **Анти-спуфинг справа налево и валидация:** заголовки клиентского IP учитываются **только** если непосредственный TCP-пир (или принятый источник `proxy_protocol_accept`) входит в `trusted_proxies`. Цепочка значений разбирается справа налево по всем экземплярам заголовка и элементам через запятую (поддерживаются обычные IP, `IP:port` и `[IPv6]:port`), останавливаясь на первом недоверенном IP или некорректном токене — поддельные префиксы клиента игнорируются. Валидация отклоняет `client_ip_headers`, если и `trusted_proxies`, и `trusted_proxies_file` пусты, а также запрещает wildcard-сети `/0` (включая `::ffff:0:0/96` и пары `/1`, покрывающие весь IPv4 или IPv6) как в инлайне, так и в файле.
- **Очистка заголовков от недоверенных пиров, синтез `X-Forwarded-For` и `X-Forwarded-Proto`:**
  - Если `trusted_proxies` настроен, а запрос пришёл от **недоверенного** прямого пира, Raddy **удаляет** настроенные `client_ip_headers` (например, `CF-Connecting-IP`) перед отправкой в upstream и перезаписывает `X-Forwarded-For` адресом прямого пира.
  - Для **доверенного** прокси: если `client_ip` извлечён из выделенного авторитетного заголовка из `client_ip_headers` (например, `CF-Connecting-IP`), Raddy пересобирает `X-Forwarded-For` как `<client_ip>, <peer_ip>`, чтобы поддельный клиентский префикс `X-Forwarded-For` никогда не попадал в backend. Если использовался только `X-Forwarded-For`, адрес пира дописывается к доверенной цепочке (с чистой пересборкой при не-ASCII `obs-text`).
  - Валидный одиночный входящий `X-Forwarded-Proto` (`http` или `https`) от доверенного прокси сохраняется; для недоверенных пиров, некорректных или отсутствующих значений записывается схема слушателя.
- **Опции TLS к `https://`-upstream (`reverse_proxy` / `transport http`):** `tls_insecure_skip_verify` отключает проверку сертификата для самоподписанных локальных бэкендов (`https://127.0.0.1:8443`), `tls_trusted_ca_certs <путь>` задаёт свой PEM CA (перечитывается по `SIGUSR1`), а `tls_server_name <имя|{http.request.host}|{host}>` задаёт SNI к upstream (аналог `proxy_ssl_verify off; proxy_ssl_name $host` в nginx).
- **Заголовки в `respond` и `{request_id}`:** внутри блока `respond ... { ... }` поддерживаются директивы `header <Имя> <Значение>` и подстановки `{request_id}` / `{http.request.uuid}` (единый 16-символьный hex ID в заголовках и теле одного запроса), `{host}`, `{method}`, `{client_ip}`, `{remote_ip}`, `{uri}`, `{path}`, `{query}` (удобно для ответа `403` в стиле S3 XML `AccessDenied` с `x-amz-request-id`).
- **Профиль паритета с nginx (`profile nginx-1.28-openssl-3`), Catchall TLS (`https://*`), телеметрия блокировок, `SIGUSR2` и Layer 4 мосты:**
  - `profile nginx-1.28-openssl-3` включает полный паритет на всех слоях: `tls_alpn_mode nginx` (фатальный алерт `no_application_protocol` на чужой ALPN, поддержка `http/1.0` и `http/0.9`, без ALPN → HTTP/1.1 — как nginx 1.21.4+; по умолчанию `strict`; режим без алерта — `permissive`), `tls_cipher_preference nginx` + `tls_ciphers` + `tls_prefer_server_ciphers on|off` (порядок шифров TLS 1.3 и TLS 1.2 на стороне сервера), `http1_profile nginx` (Title-Case, порядок `Server, Date, Content-Type, Content-Length, Connection`, `Server: nginx`, HTML-страницы `400/404/408/413/414/494/497` байт в байт и закрытие соединения после `400`), `h2_profile nginx` (`3=128, 4=65536, 5=16777215` без ID 6, `WINDOW_UPDATE 2147418112` перед `SETTINGS ACK`), `client_header_timeout 60s` и `keepalive_timeout 75s`.
  - Сайт `https://*` с сертификатом `tls cert.pem key.pem` отвечает на неизвестный и пустой SNI (аналог `default_server` в nginx) и сосуществует с Layer 4 TLS passthrough на том же порту.
  - `tcp_keepalive off | <idle> [<interval> [<retries>]]`, `log_level <level|filter>` (поддерживает фильтры вроде `raddy=debug,hyper=warn`, перечитывается по `SIGUSR1`), `h2c_retry_stale_get on | off` (глобально и в `reverse_proxy`).
  - `blocking_telemetry { asn_db <path.mmdb>; top_asns 50; failed_hello_ring 256 }` — раннее обнаружение блокировок и обрывов 14–64 КиБ по `/24`/`/48` и локальной базе ASN (метрики в `/metrics`, диагностика в `/debug/failed-hellos` и `/debug/blocking`, алерты в `deploy/prometheus-blocking-alerts.yml`).
  - `SIGUSR2` передаёт слушающие сокеты новому бинарнику без обрыва активных туннелей (`upgrade_timeout`, `upgrade_drain_timeout`, откат при сбое, метрика `raddy_draining_connections`).
  - Layer 4 `proxy` поддерживает `lb_policy round_robin | least_conn | lowest_latency | ip_hash`, активные проверки `health_check_type tcp | tls | xhttp`, `health_tls_sni`, `health_http_path`, `health_rise`, `health_fall` и метрики `raddy_l4_backend_*`.
- **Динамические подстановки `header_up` / `header_down`, CEL и исходящий `proxy_protocol`:** `header_up` и `header_down` раскрывают динамические плейсхолдеры для HTTP/1.1, `h2c` и WebSocket Upgrade (неизвестные или незакрытые `{...}` отклоняются при загрузке конфига): `{client_ip}`, `{http.vars.client_ip}`, `{remote_host}`, `{http.request.remote.host}`, `{host}`, `{http.request.host}`, `{scheme}`, `{http.request.scheme}`, `{method}`, `{http.request.method}`, `{path}`, `{http.request.uri.path}`, `{query}`, `{http.request.uri.query}`, `{uri}`, `{http.request.uri}`, `{upstream_hostport}`, `{http.reverse_proxy.upstream.hostport}` и `{http.request.header.<Name>}`. Подстановки `{client_ip}` и `{remote_host}` в `header_up` сохраняют быстрый путь `http1_proxy_fast`. Если `reverse_proxy` отправляет `proxy_protocol v1|v2` для запроса от доверенного прокси, исходящий заголовок PROXY содержит реальный `client_ip` (включая IPv6-клиентов за IPv4 и dual-stack слушателями). По умолчанию `client_ip_headers` равен `X-Forwarded-For`.

### Настройка HTTP/2

Глобальные параметры HTTP/2 задаются в блоке глобальных опций:

```caddyfile
{
    h2_keepalive_interval off
    h2_keepalive_timeout 10s
    h2_max_frame_size 16384
    # Опциональный профиль nginx или явная настройка окон и лимита потоков:
    # h2_profile nginx
    # h2_max_concurrent_streams 512
    # h2_initial_stream_window_size 4MiB
    # h2_initial_connection_window_size 16MiB
    # h2c_initial_stream_window_size 4MiB
    # h2c_initial_connection_window_size 512MiB
}
```

- `h2_keepalive_interval`: `off` / `0` / `0s` (по умолчанию `off`; в JSON `null` или `0`) или положительный интервал в целых секундах (например, `30s`). При отключении Raddy отправляет **ноль незапрошенных HTTP/2 `PING`-кадров**, что экономит батарею мобильных клиентов и не мешает простаивающим туннелям XHTTP/gRPC. При включении периодические PING применяются к TCP HTTP/2 соединениям (и пропускаются на локальных Unix-сокетах `h2c`).
- `h2_keepalive_timeout`: таймаут ожидания `PING ACK` при включённом `h2_keepalive_interval` (по умолчанию `10s`).
- `h2_max_frame_size`: RFC 9113 `SETTINGS_MAX_FRAME_SIZE` в байтах (`16384..=16777215`, по умолчанию `16384`), применяется к входящим HTTP/2-серверам и исходящим HTTP/2 / `h2c`-клиентам.
- `h2_profile default | nginx` и настраиваемые окна/лимиты: `default` объявляет `max_concurrent_streams = 512`, `4 МиБ` на поток и `16 МиБ` на соединение к клиенту; `nginx` отдаёт точный префикс nginx 1.28 (`3=128, 4=65536, 5=16777215` без ID 6, `WINDOW_UPDATE 2147418112` перед `SETTINGS ACK`). Явные директивы `h2_max_concurrent_streams`, `h2_initial_stream_window_size`, `h2_initial_connection_window_size`, `h2c_initial_stream_window_size` (по умолчанию `4 МиБ`) и `h2c_initial_connection_window_size` (по умолчанию `512 МиБ`) переопределяют профиль. В сочетании с `max_streams_per_conn 1` по умолчанию на `h2c` зависшие потоки не блокируют соседние туннели ни в одном направлении.

### Наблюдаемость, rate limiting и защита по IP

```caddyfile
{
    metrics_addr 127.0.0.1:9100
    max_connections_per_ip 128
    access_log off
}

app.example.com {
    handle /api/* {
        rate_limit 100 1m
        reverse_proxy {
            to unix//run/app/a.sock unix//run/app/b.sock
            fail_duration 10s
        }
    }
    handle {
        reverse_proxy unix//run/app/web.sock
    }
}
```

- **Метрики Prometheus + JSON, `/healthz` и `/readyz` (`metrics_addr`):** по умолчанию (если `metrics_addr` не задан) Raddy поднимает Unix-сокет `$RUNTIME_DIRECTORY/metrics.sock` под systemd (либо `<каталог_конфига>/metrics.sock`, с автоматическим откатом на `/run/raddy/metrics.sock` при read-only каталоге конфига) с правами `0660`, чтобы локальный агент в группе `raddy` собирал метрики без открытия TCP-порта. Укажите `metrics_addr off` (или `none`) для отключения, `metrics_addr unix:///путь/metrics.sock` или `metrics_addr 127.0.0.1:9100`; флаг `--metrics-addr` и переменная `RADDY_METRICS_ADDR` переопределяют конфиг:
  - `GET /metrics` — текстовый формат Prometheus (`version=0.0.4`): `raddy_build_info{version,commit}`, `raddy_uptime_seconds`, `raddy_uptime_since_reload_seconds`, `raddy_draining_connections`, `raddy_process_open_fds` (Linux), `raddy_active_connections{kind="http|https|stream|websocket"}`, `raddy_http_requests_total{class="2xx|3xx|4xx|5xx"}`, `raddy_http_bytes_in_total`, `raddy_http_bytes_out_total`, lock-free серии по сайтам (`raddy_site_active_requests{site,tls}`, `raddy_site_requests_total{site,tls,class}`, `raddy_site_bytes_{in,out}_total{site,tls}`, `raddy_site_upstream_errors_total{site,tls}`, `raddy_site_rate_limited_total{site,tls}`, `raddy_site_waf_blocked_total{site,tls}`, `raddy_site_request_duration_microseconds_sum{site,tls}`, `raddy_site_request_duration_milliseconds_bucket{site,tls,le}`, с защитой кардинальности `"_unmatched"` и сохранением при `SIGUSR1`), `raddy_rate_limited_total`, `raddy_per_ip_rejected_total`, `raddy_waf_blocked_total`, `raddy_waf_detected_total`, `raddy_upstream_errors_total`, `raddy_pool_hits_total`, `raddy_pool_dials_total`, `raddy_pool_waiters`, `raddy_pool_active_conns`, `raddy_pool_active_streams`, `raddy_pool_acquire_errors_total`, `raddy_pool_acquire_timeouts_total`, `raddy_static_cache_hits_total`, `raddy_static_cache_misses_total`, `raddy_stream_connections_total`, `raddy_stream_bytes_in_total`, `raddy_stream_bytes_out_total`, серии по Layer 4 маршрутам (`raddy_stream_route_{active_connections,connections_total,bytes_in_total,bytes_out_total,dial_errors_total}{listener,sni,mode}`), `raddy_l4_backend_*`, `raddy_reloads_total{status="ok|error"}` и `raddy_cert_expiry_seconds{host="..."}` (обновляется при запуске, продлении и успешном `SIGUSR1`; очищается при удалении всех HTTPS-сайтов).
  - `GET /metrics?format=json` — структурированный JSON-снимок тех же метрик (включая поля `"version"`, `"commit"`, `"http_bytes_in_total"`, `"http_bytes_out_total"`, `"sites"`, `"streams"` и `"l4_backends"`).
  - `GET /healthz` — ответ `200 OK` (`ok\n`) для проверок живости процесса/контейнера.
  - `GET /readyz` — ответ `200 OK` (`ready\n`) в штатном режиме и `503 Service Unavailable` (`draining\n`) во время плавного завершения `SIGTERM` / `SIGUSR2`.
- **Лимит соединений на IP (`max_connections_per_ip`):** глобальная опция `max_connections_per_ip <N>` (JSON: `"max_connections_per_ip"`, по умолчанию `0` — отключено с нулевыми накладными расходами) ограничивает число одновременных соединений с одного канонического клиентского IP для HTTP, HTTPS, активных WebSocket-туннелей и Layer 4 TCP/TLS-потоков. На портах с `proxy_protocol_accept` учёт ведётся по декодированному исходному IP, поэтому доверенный балансировщик не блокируется как один клиент; на HTTP/HTTPS-слушателях адреса из `trusted_proxies` (например, edge-узлы Cloudflare) автоматически освобождаются от `max_connections_per_ip`, а конечные клиенты продолжают ограничиваться индивидуально через HTTP `rate_limit`. Отказы увеличивают `raddy_per_ip_rejected_total`.
- **Многозонный скользящий HTTP `rate_limit`:** поддерживается как однострочная форма `rate_limit [<matcher>] <events> <window>`, так и полный блок с зонами (также принимается глобальная директива совместимости `{ order rate_limit ... }`):
  ```caddyfile
  rate_limit {
      zone per_subnet {
          key {client_ip}
          ipv4_prefix 24
          ipv6_prefix 64
          events 100
          window 1m
      }
      zone api_keys {
          match {
              path /api/*
          }
          key {http.request.header.X-API-Key}
          events 30
          window 10s
      }
      jitter 0.1
      log_key
  }
  ```
  Каждая зона использует двухкорзинный скользящий счётчик за `O(1)` на 64 шардах с потолком 1 024 записи/шард (`65 536` ключей на зону), без выделений памяти для IP (`{client_ip}`, `{remote_host}`, `{http.request.remote.ip}`) и `static` и с фиксированными 16-байтными SHA-256 ключами для произвольных шаблонов/заголовков (защита от амплификации RAM). При превышении возвращается `429 Too Many Requests` с заголовком `Retry-After` (с опциональным `jitter` `0..=1`, сохраняется в `handle_errors 429`) и инкрементируется `raddy_rate_limited_total`. JSON поддерживает и старый формат `{"type": "rate_limit", "requests": 100, "window_secs": 60}`, и многозонный `{"type": "rate_limit", "zones": [...], "jitter": 0.1, "log_key": false}`.
- **Опциональный JSON `access_log`:** глобальная директива `access_log off | stdout | stderr` (JSON: `"access_log": "off"|"stdout"|"stderr"`, по умолчанию `off`), плюс переопределение `access_log on | off` на уровне сайта или отдельного маршрута (например, `handle /secret/* { access_log off; ... }`). В режиме `off` форматирование и замер времени полностью пропускаются (нулевые накладные расходы). При включении завершённые HTTP/HTTPS-запросы пишутся компактными JSON-строками (`ts`, `client_ip`, `method`, `host`, `path`, `status`, `duration_ms`, `proto`) через неблокирующий буферизованный фоновый поток, чтобы медленный лог-канал не тормозил обработку запросов.

### Встроенный WAF (`waf` и `coraza_waf`)

Raddy включает нативный Rust WAF на линейных DFA `RegexSet` (гарантированное `O(n)` без ReDoS) с **нулевыми накладными расходами, когда не используется** — сайты без `waf`/`coraza_waf` полностью сохраняют быстрые пути статики и `http1_proxy_fast`.

- **Встроенный пресет OWASP (`preset owasp` / `load_owasp_crs`):** 22 выверенных правила по 6 категориям (`protocol`, `lfi`, `rce`, `sqli`, `xss`, `scanner`) с накопительным anomaly scoring (`anomaly_threshold`, по умолчанию `5`).
- **Режимы, исключения и проверка тела:** `mode on | detect | off` (`detect` логирует и инкрементирует `raddy_waf_detected_total` без блокировки), `status <400..599>` (по умолчанию `403`, проходит через `handle_errors 403/413`), `inspect_body on | off` (JSON/form/text/XML/multipart до `max_body_bytes`, по умолчанию `128 КиБ`, с побайтовым воспроизведением чистого тела в upstream и автоматическим пропуском WebSocket Upgrade, `application/grpc` и бинарных потоков), `body_limit_action process_partial | reject | skip` (по умолчанию `process_partial` — проверяет префикс `max_body_bytes` и безопасно стримит остаток чистого тела), `exclude_path` (с защитой от обхода через `..`), `exclude_rule`, `exclude_category`, `exclude_ip`, пользовательские `rule <id> { target ...; regex ...; action deny|log|pass; score ...; status ...; msg ... }` и внешние `rules_file` (защищены от раздачи `file_server` и перечитываются по `SIGUSR1`). Блокировки увеличивают `raddy_waf_blocked_total`.
- **Совместимая обёртка `coraza_waf`:** принимает `{ order coraza_waf first }` и `coraza_waf { load_owasp_crs; directives `...`; include <path> }` с поддержкой базовых директив SecLang (`SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyLimit`, `SecRequestBodyLimitAction`, `SecRuleRemoveById`, `Include` и `SecRule`).

```caddyfile
{
    order coraza_waf first
}

app.example.com {
    waf {
        mode on
        preset owasp
        anomaly_threshold 5
        inspect_body on
        max_body_bytes 131072
        body_limit_action process_partial
        exclude_path /xhttp/* /ws/*
        exclude_ip 127.0.0.1/32
    }
    reverse_proxy unix//run/app/http.sock
}
```

## PROXY protocol

Поддерживается отправка PROXY v1/v2 к backend. Включайте её только на тех маршрутах, где backend ожидает заголовок перед первым байтом своего протокола:

```caddyfile
tls://pass.example.com:443 {
    proxy 127.0.0.1:10002 {
        proxy_protocol v2
    }
}

*.example.com {
    handle /tunnel/* {
        reverse_proxy h2c://127.0.0.1:10003 {
            proxy_protocol v2
        }
    }
}
```

В `tcp://` и `layer4` опция задаётся внутри `proxy` так же, как в `tls://`. Для WebSocket и XHTTP она задаётся внутри `reverse_proxy http://…`; для HTTPS-upstream заголовок идёт до TLS-рукопожатия. Для `reverse_proxy` с этой опцией соединения с backend не переиспользуются между запросами: заголовок PROXY относится ко всему TCP-соединению. Активные health checks на таком маршруте тоже отправляют заголовок, но без клиентского адреса.

Приём заголовка включается отдельно для порта и применяется ко всем режимам на этом порту, до HTTP, TLS и выбора SNI:

```caddyfile
{
    proxy_protocol_accept 443 192.0.2.10 2001:db8::10/128
}
```

**Смешанный режим (`from_trusted`):** в глобальном блоке `proxy_protocol_accept 443 from_trusted 192.0.2.10` требует PROXY v1/v2 от перечисленных TCP-пиров, а от остальных ожидает обычный TLS без PROXY-заголовка. Доверие определяется по реальному адресу сокета (IPv4-mapped IPv6 адреса канонизируются автоматически), до SNI. Прямой клиент сохраняет свой IP и не попадает в сырой TCP fallback, даже если тот настроен на этом порту. Для доверенного прокси после корректного заголовка маршрутизация не меняется. Нужен порт с HTTPS или TLS passthrough. Это не ограничение сайта: подходящие HTTPS/passthrough-сайты доступны и напрямую, если не ограничить доступ отдельно. Строгий и смешанный режимы нельзя совмещать на одном порту. JSON: `"proxy_protocol_accept": {"443": {"from_trusted": ["192.0.2.10"]}}`.

В строгом режиме заголовок обязателен и принимается только от перечисленных адресов/CIDR; без заголовка или с недоверенного IP соединение закрывается. Не добавляйте `proxy_protocol_accept`, если клиенты подключаются напрямую. `X-Forwarded-For` использует принятый исходный IP вместо адреса балансировщика. Поддерживаются IPv4/IPv6 поверх TCP, `UNKNOWN`/`LOCAL` сохраняют адрес непосредственного соединения, TLV не пересылаются. В JSON приём задаётся в `proxy_protocol_accept` (словарь портов и доверенных адресов), отправка — `"proxy_protocol": "v1"` или `"v2"` в stream route или в HTTP `proxy`.

На слушателе с завершением HTTPS закрытие соединения до конца рукопожатия, неверный тип TLS-записи и таймаут рукопожатия пишутся по отдельности на уровне `debug`. На `info` раз в минуту, а также при смене конфигурации, появляется `TLS handshake summary`, если счётчики ненулевые. Сводка не содержит IP клиентов или SNI. Другие ошибки рукопожатия и ошибки расшифровки уже установленных соединений пишутся на уровне `warn` с ограничением частоты.

## Проверка

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
python3 tests/network.py target/release/raddy
python3 -B tests/http_proxy.py target/release/raddy
# При наличии Caddy 2.10.2 в PATH:
python3 tests/caddy_parity.py target/release/raddy
```

`RADDY_CLOUDFLARE_API_BASE` переопределяет URL Cloudflare API для локального mock. Файлы `raddy-data` и `raddy.json` не нужно коммитить.

Перед публичным запуском проверьте `raddy --config Raddyfile validate`, затем выпуск сертификата на ACME staging с реальной тестовой зоной. Проверка конфига подготавливает обработчики, проверяет корни файловых маршрутов и читает заданные PEM, но не занимает порты и не обращается к CA. Автоматические сертификаты сохраняются с ключом в `bundle.pem` с правами `0600` (в каталогах `0700`), отдельно для каждого URL ACME CA. Сохраняйте копию `data_dir` для отката. Запланированное удаление TXT записывается в журнал до изменения DNS; незавершённая очистка повторяется при запуске и при плановом продлении, если Cloudflare настроен.

Raddy умеет завершать HTTPS на нескольких портах в одном процессе. Например, `*.example.com` и `https://*.example.com:9443` с `bind 127.0.0.1` во втором блоке используют независимые маршруты и сертификаты; `tls://pass.example.com:443` влияет только на порт 443. В JSON адрес задаётся полем `listen` сайта HTTPS (`IP:порт`, по умолчанию `https_addr`). На одном порту разрешён один адрес привязки; одинаковый шаблон имени на разных портах допустим. При нескольких портах автоматические HTTP-редиректы используют только сайты основного HTTPS-слушателя и не перенаправляют на дополнительный внутренний порт. Для обычного TCP HTTP сохраняется один TCP-слушатель, но HTTP- и HTTPS-сайты можно также привязывать к **Unix domain сокетам**: `bind unix//run/raddy/site.sock[|0666]` внутри блока сайта или краткий заголовок `unix//run/raddy/site.sock[|0666] { ... }` (также поддерживаются `unix:///...`, `unix:/...`, `unix/...`, `http://unix//...`, `https://unix//...`, права по умолчанию `0660`). Сайты на Unix-сокетах полностью изолированы от TCP `:80`/`:443`, не конфликтуют с `bind` на TCP HTTP-слушателе и не открывают TCP `:80`/`:443`, если в конфиге нет TCP-сайтов (и не требуется ACME HTTP-01); поддерживаются HTTP/1.1 (включая `profile nginx-1.28-openssl-3`), `h2c` prior knowledge, WebSocket, `file_server`, TLS, `SIGUSR1` live reload, `SIGUSR2` передача FD и приём входящего PROXY protocol v1/v2 через директиву сайта `proxy_protocol [on|v1|v2]` (например, для Xray `fallbacks` с `"xver": 2`). В JSON: `"unix_listen": "/run/raddy/site.sock"`, `"unix_mode": "0666"`, `"proxy_protocol": true`. В Caddyfile `root` только задаёт каталог, для раздачи нужен `file_server`. В JSON-формате поле сайта `root` включает раздачу напрямую.

Для HTTP reverse proxy без совпадения с `trusted_proxies` заголовок `X-Forwarded-For` перезаписывается адресом непосредственного пира, а при настроенном `trusted_proxies` настроенные `client_ip_headers` (например, `CF-Connecting-IP`) от недоверенных пиров удаляются перед отправкой в upstream. Если пир входит в `trusted_proxies`, Raddy извлекает реальный `client_ip` справа налево, дописывает адрес пира в `X-Forwarded-For` (или синтезирует `X-Forwarded-For: <client_ip>, <peer_ip>`, если заголовок отсутствовал) и сохраняет валидный `X-Forwarded-Proto`. Все подключённые CIDR-файлы (`trusted_proxies_file`, `remote_ip_file`, `client_ip_file`) и внешние файлы правил WAF (`rules_file`, SecLang `Include`) автоматически защищены от раздачи статикой. Запускайте Raddy под выделенной учётной записью и не открывайте наружу TCP listener для внутренних сервисов.

На Unix `SIGUSR1` перечитывает исходный конфиг и импортированные файлы (`docker compose kill -s SIGUSR1 raddy` для Docker Compose). При ошибке конфига, сертификата или привязки нового порта старый конфиг остаётся активным. Незавершённые TLS-рукопожатия, текущие HTTP-запросы, WebSocket и TCP/TLS passthrough сохраняются при перезагрузке. `SIGTERM`/`SIGINT` отправляют `STOPPING=1` в `systemd` (`Type=notify`), переводят `GET /readyz` в `503 Service Unavailable` (`draining\n`), прекращают принимать соединения и дают активному трафику до 30 секунд на завершение (повторный сигнал завершает процесс немедленно). Срок можно задать через `run --grace-period-secs`; настройте и таймаут остановки контейнера (`stop_grace_period`), иначе Docker может принудительно завершить процесс раньше. Юнит `deploy/raddy.service` работает от непривилегированного `User=raddy` (`CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `RuntimeDirectory=raddy`); сигнал `SIGUSR2` запускает новый бинарник (`upgrade_binary` / `argv[0]`) с передачей открытых сокетов, отправляет HTTP/2 `GOAWAY` и плавно дренирует старый процесс без потери соединений.

## Границы совместимости

Caddyfile-поддержка ограничена существующим движком Raddy. Для сайтов поддерживаются адреса `http://`, `https://`, `host[:port]`, `root`, `file_server` с `root`/`index`, `reverse_proxy` (включая Unix-сокеты, `fail_duration`, `core_health`, `flush_interval -1|0|0s` и `transport http { versions h2c | h2c 2 | 2 h2c }`) и `upstream`, `rate_limit` (однострочный и многозонный блок), `waf`, `coraza_waf`, `s3_decoy`, `xhttp_resumption`, `respond`, `header`, несколько директив `tls` с PEM в одном блоке сайта, email, `ca`, `dns cloudflare` и `dns hostup`. Входящий HTTP/1.1 принимает до `256` заголовков в пределах `max_header_size` (по умолчанию `64 КиБ`), ответы HTTP/1.1 upstream — до `1024` заголовков. Для Xray-core XHTTP в режимах `stream-up`/`stream-one` используйте `h2c://` или `h2c+unix//` (HTTP/1.1 сервер Go в Xray-core не поддерживает full-duplex `stream-up`, тогда как `packet-up` работает и по `http://`, и по `h2c://`). Глобальные опции: `email`, `acme_ca`, `acme_dns`, `data_dir`, `default_bind`, `http_port`, `https_port`, `http_addr`, `https_addr`, `auto_https off|disable_redirects`, `profile`, `http1_profile`, `h2_profile`, `server_header`, `tls_cipher_preference`, `tls_ciphers`, `tls_prefer_server_ciphers`, `h2_keepalive_interval`, `h2_keepalive_timeout`, `h2_max_frame_size`, `trusted_proxies`, `trusted_proxies_file`, `client_ip_headers` (также внутри блока `servers { ... }`), `metrics_addr`, `max_connections_per_ip`, `access_log`, `blocking_telemetry`, `xhttp_resumption`, `client_reports`, `packet_shaping`, `mesh`, `drr`, `probe_detector`, `upgrade_binary`, `order`, `cloudflare`, `hostup`, `dns cloudflare|hostup`, `layer4` (включая `tls_terminate` и `bridge_probe`), `proxy_protocol_accept` и настройки таймаутов/кэша из JSON.

```caddyfile
:80 {
    respond /healthz "ok" 200
    reverse_proxy app:8080
}
```

`respond` принимает тело, конечный статус `200`–`599` или тело и статус. Можно указать точный путь, префикс (`/api/*`) или `*` для всех путей. Путь проверяется без учёта регистра и query; более длинные совпадения идут раньше, точное совпадение выигрывает у префикса той же длины. Совпавший `respond` выполняется до `reverse_proxy` и `file_server`, а вариант без пути перехватывает весь сайт. Для блока `respond` доступны `body` и `close` (`close` применяется только для HTTP/1.x). В теле можно использовать перечисленные ниже подстановки запроса и захваты. Эквивалент в JSON: `"responses": [{"path":"/healthz","status":200,"body":"ok"}]` внутри сайта.

У `reverse_proxy` есть `to` (или `upstream`), `http1_pool on|off`, `max_streams_per_conn 1|auto|0|<N>`, `lb_policy round_robin|first`, `health_uri`, `health_interval`, `health_timeout` и `flush_interval -1|0|0s`. Активная проверка ожидает статус `2xx`; неисправный backend исключается до успешной проверки. `lb_retries` ограничивает число дополнительных попыток при ошибке транспорта, только для `GET`/`HEAD`/`OPTIONS` без тела и без Upgrade; запрос не посылается повторно на тот же backend. `header_up` и `header_down` поддерживают литеральные значения и динамические плейсхолдеры (`{client_ip}`, `{remote_host}`, `{host}`, `{scheme}`, `{method}`, `{path}`, `{query}`, `{uri}`, `{upstream_hostport}`, `{http.request.header.<Name>}` и эквиваленты `{http.*}`), префикс `+` для добавления или `-` для удаления (HTTP/1.1, `h2c` и WebSocket Upgrade). По умолчанию `https://` upstream получает свой `Host`, а `X-Forwarded-Host` содержит исходное имя клиента; `header_up Host` позволяет явно переопределить значение.

Для именованного адреса без схемы, например `app.example.com:8443`, используется HTTPS, кроме настроенного HTTP-порта. Для HTTP на нестандартном порту явно укажите `http://`. Точное имя имеет приоритет перед `*.example.com` (ровно одна метка) и сайтом без имени.

В `layer4` используется синтаксис caddy-l4: `@name tls [sni names...]`, `route [@name] { proxy ... }`, `to` (или `upstream`) и `lb_policy round_robin|least_conn|lowest_latency|ip_hash` (для `tls://`, `tcp://`, `udp://`, `quic://` и `layer4` внутри блока `proxy` можно перечислять несколько backend через `to addr1 addr2` или несколько строк `to`, как в `reverse_proxy`). Без директивы `tls` у listener наличие TLS matcher включает SNI passthrough; добавление `tls <cert> <key>`, `tls internal` или `tls acme` на уровне listener в `layer4` / `tls://` включает Layer 4 TLS termination (`tls_terminate`). Для SNI fallback используйте отдельный `@name tls` без SNI, а `route { proxy ... }` без матчера задаёт сырой TCP fallback. Для listener доступны `connect_timeout`, `idle_timeout`, `handshake_timeout`, `max_handshake_bytes`. Полный пример: `Raddyfile`.

HTTP-маршруты позволяют разделить приложение и статику на одном домене:

```caddyfile
http://localhost:8080 {
    root * /srv/site

    handle /api/* {
        reverse_proxy 127.0.0.1:9001
    }

    handle_path /ws/* {
        reverse_proxy 127.0.0.1:9002
    }

    handle /example.Service/* {
        reverse_proxy h2c://127.0.0.1:9003
    }

    handle {
        try_files {path} /index.html
        file_server
    }
}
```

`handle` сохраняет путь, `handle_path` убирает указанный префикс. Из соседних `handle` выбирается первый совпавший блок; блок без условия идёт последним вне `route`. `route` выполняет директивы в порядке записи. Поддерживаются точные пути, префиксы, шаблоны вроде `/items/*/info` и именованные матчеры `@name` с `path`, `method`, `query`, `header`, `path_regexp`, `header_regexp`, `remote_ip`, `remote_ip_file`, `client_ip` и `client_ip_file`. Шаблоны путей поддерживают явные percent-последовательности, например `%2F`, и `%*` для сопоставления с кодированным сегментом. В `header` доступны точное значение, префикс/суффикс/подстрока через `*`, наличие и `!Field` для отсутствия. Матчеры можно объявлять внутри блоков, но нельзя переопределять унаследованное имя. Условия разных типов объединяются через И.

В маршрутах `header` поддерживает установку, добавление (`+`), удаление по имени или шаблону (`-`), значение по умолчанию (`?`), отложенные операции (`>`, `>+`, `>-`, `>?` и `defer`), замену по regexp и блок `match` по статусу или заголовкам ответа. Заголовки, управляющие HTTP-фреймингом и WebSocket Upgrade, защищены. `rewrite` и `respond` поддерживают `{path}`, `{query}`, `{uri}` и захваты `{re.name.group}` / `{re.1}`. `try_files` проверяет точные имена и glob без следования по символическим ссылкам; поддерживаются политики `first_exist`, `first_exist_fallback`, `smallest_size`, `largest_size`, `most_recently_modified` и конечный `=4xx`/`=5xx` с `first_exist`. `handle_errors` может обрабатывать код (`404`) или класс (`5xx`): он вызывается при `error`, отсутствии файла или транспортном сбое прокси, но не для намеренных ответов `respond 404` и не для ответа backend со статусом `4xx`/`5xx`. В `respond` внутри обработчика ошибок доступны `{err.status_code}`, `{err.status_text}` и `{err.message}`.

Для CEL поддерживаются `` @name expression `...` `` и краткая форма `` @name `...` ``, базовые подстановки запроса и захватов, а из функций Caddy — `method(...)` и `path(...)`. Не все подстановки, функции и расширения CEL из Caddy доступны. Regexp использует Rust `regex`; общие шаблоны работают, но полной эквивалентности Go RE2 нет. Сайты с обычным `file_server` сохраняют быстрый путь `sendfile` для HTTP/1.x; статика внутри маршрутов отдаётся через общий HTTP-обработчик.

`import` подключает файл или glob относительно файла, в котором записана директива. Внутри сайта можно подключать именованные snippets `(name) { ... }`, объявленные ранее. Аргументы доступны как `{args[0]}`, списки — отдельным токеном `{args[:]}` или `{args[1:]}`. `{$VAR:default}` подставляется до разбора конфига; `{env.NAME}` остаётся доступным. При `SIGUSR1` перечитываются и подключённые файлы. Рекурсивные импорты отклоняются; `import` с блоком и glob `**` пока не поддерживаются.

Это не бинарная замена `caddy`: нет admin API, Caddy plugins и полной поддержки матчеров и директив Caddy. `file_server browse`, терминация HTTP/3 (при этом Layer 4 `quic://` SNI passthrough и `udp://` проксирование поддерживаются) и ACME TLS-ALPN-01 не реализованы. Для локального CA поддерживается `tls internal` (включая `on_demand`), а для автоматического выпуска ACME — HTTP-01, Cloudflare DNS-01 и HostUp DNS-01.

`file_server` возвращает `ETag`, `Last-Modified` и `Accept-Ranges: bytes`. Поддерживаются условные `GET`/`HEAD`, один диапазон в `GET`, `If-Range`, `206` и `416`. Запрос с несколькими диапазонами получает полный ответ. Запросы с одним диапазоном используют тот же обработчик, что и полная отдача. На быстром пути HTTP/1.x большие файлы передаются через `sendfile` и целиком, и по диапазону.

`reverse_proxy` поддерживает WebSocket Upgrade по HTTP/1.1 без дополнительных директив. Например, для `wss://` с завершением TLS на Raddy укажите `reverse_proxy http://127.0.0.1:10000` и настройте на этом порту WebSocket-бэкенд без TLS. Raddy сохраняет путь запроса и использует zero-heap в простое `WsRelay`. WebSocket поверх HTTP/2 (`CONNECT` по RFC 8441) не поддерживается.

Для gRPC и XHTTP с завершением TLS на Raddy используйте `reverse_proxy h2c://127.0.0.1:10000`, `reverse_proxy h2c+unix//run/xray/xhttp.sock` или `reverse_proxy unix//run/xray/xhttp.sock { transport http { versions h2c } }` (также поддерживаются `versions h2c 2` и `versions 2 h2c`). Клиент подключается к Raddy по HTTP/2 поверх TLS, а Raddy по умолчанию (`max_streams_per_conn 1`) выделяет отдельное keep-alive `h2c`-соединение на каждый активный поток (до 256 тёплых соединений, 90 с TTL, без потолка активных потоков — устраняет HOL-блокировку окна HTTP/2 в обе стороны; `max_streams_per_conn auto` или `<N>` включает мультиплексирование), сохраняя `:authority`, путь и трейлеры ответа. Обычный `http://` или `unix//` upstream без `h2c` использует HTTP/1.1; для WebSocket Upgrade указывайте его, а не `h2c://`.
