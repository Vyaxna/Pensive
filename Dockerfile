# syntax=docker/dockerfile:1
FROM rust:1.88-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY assets ./assets
COPY vendor ./vendor
COPY src ./src
RUN cargo build --release --locked --bin parsa

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 parsa \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin parsa \
    && mkdir -p /app/data /app/assets \
    && chown parsa:parsa /app/data \
    && chmod 0700 /app/data

WORKDIR /app
COPY --from=builder /build/target/release/parsa /app/parsa
COPY LICENSE THIRD_PARTY_NOTICES /app/
COPY start.sh /app/start.sh
COPY .env.example /app/.env.example
COPY assets/ /app/assets/
RUN chmod 0755 /app/parsa /app/start.sh

USER parsa:parsa
ENV SERVER_PORT=8080
EXPOSE 8080/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/app/parsa", "--healthcheck"]

ENTRYPOINT ["/bin/sh", "/app/start.sh"]
