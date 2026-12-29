# syntax=docker/dockerfile:1
FROM rust:1.94.0-bookworm AS planner
WORKDIR /plan
COPY Cargo.toml Cargo.lock ./
RUN awk 'NR<=10 && /^version = "/ { print "version = \"0.0.0\""; next } { print }' Cargo.toml > Cargo.toml.norm \
    && awk '/^\[\[package\]\]/ { in_pkg=1; target_pkg=0 } in_pkg && $0 == "name = \"raddy\"" { target_pkg=1 } in_pkg && target_pkg && /^version = "/ { print "version = \"0.0.0\""; target_pkg=0; next } { print }' Cargo.lock > Cargo.lock.norm \
    && mv Cargo.toml.norm Cargo.toml \
    && mv Cargo.lock.norm Cargo.lock

FROM rust:1.94.0-bookworm AS build
WORKDIR /build
COPY --from=planner /plan/Cargo.toml /plan/Cargo.lock ./
RUN mkdir -p src \
    && printf 'pub fn _deps() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src \
       target/release/raddy target/release/raddy.d \
       target/release/libraddy* \
       target/release/deps/raddy-* target/release/deps/libraddy-* \
       target/release/.fingerprint/raddy-*
ARG GIT_COMMIT=unknown
ENV GIT_COMMIT=${GIT_COMMIT}
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && groupadd --gid 10001 raddy \
    && useradd --uid 10001 --gid 10001 --home-dir /data --no-create-home --shell /usr/sbin/nologin raddy \
    && install -d -o raddy -g raddy -m 0700 /data \
    && install -d -o raddy -g raddy -m 0755 /etc/raddy \
    && install -d -o raddy -g raddy -m 0755 /run/raddy \
    && printf ':80 {\n    respond /healthz "ok" 200\n}\n' > /etc/raddy/Raddyfile \
    && printf '{"sites":[{"hosts":["*"],"tls":false,"responses":[{"path":"/healthz","status":200,"body":"ok"}]}]}\n' > /etc/raddy/raddy.json \
    && chown 10001:10001 /etc/raddy/Raddyfile /etc/raddy/raddy.json \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/raddy /usr/local/bin/raddy
COPY LICENSE NOTICE /usr/share/doc/raddy/
RUN apt-get update \
    && apt-get install -y --no-install-recommends libcap2-bin \
    && setcap cap_net_bind_service=+ep /usr/local/bin/raddy \
    && apt-get purge -y --auto-remove libcap2-bin \
    && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.description="Raddy high-performance HTTPS reverse proxy, static file server, and Layer 4 TLS/TCP/UDP/QUIC proxy"
EXPOSE 80/tcp 443/tcp 443/udp
USER 10001:10001
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/raddy", "--config", "/etc/raddy/Raddyfile"]
CMD ["run"]
