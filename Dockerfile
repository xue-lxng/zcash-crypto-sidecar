# syntax=docker/dockerfile:1
# check=skip=SecretsUsedInArgOrEnv
# The check matches by name: KEY_CACHE_SIZE is a cache size, not a secret.

ARG RUST_VERSION=1.100.1
ARG CARGO_CHEF_VERSION=0.1.78

FROM rust:${RUST_VERSION}-trixie AS chef
# These libraries are copied into the runtime image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libc6 libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*
ARG CARGO_CHEF_VERSION
RUN cargo install cargo-chef --locked --version ${CARGO_CHEF_VERSION}
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
# Dependencies only: cached until Cargo.toml or Cargo.lock change.
RUN cargo chef cook --release --locked --recipe-path recipe.json --bin zcash-crypto-sidecar
COPY . .
# Not static: a static glibc build measured ~3% slower.
RUN cargo build --release --locked --bin zcash-crypto-sidecar \
    && install -D target/release/zcash-crypto-sidecar /rootfs/usr/local/bin/zcash-crypto-sidecar \
    && ldd target/release/zcash-crypto-sidecar | grep -oE '/[^ ]+' | xargs cp -L --parents -t /rootfs

# Works only while the binary needs no DNS lookups, TLS roots or writable files.
FROM scratch AS runtime
COPY --from=builder /rootfs /

USER 10001:10001
# The binary defaults to 127.0.0.1; publish this port only to an isolated internal network.
ENV BIND_ADDR=0.0.0.0:8080 \
    MAX_BODY_MB=10 \
    KEY_CACHE_SIZE=10000 \
    RUST_LOG=info \
    LOG_FORMAT=json
EXPOSE 8080
STOPSIGNAL SIGTERM

# Built-in client, so the image needs no curl.
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/zcash-crypto-sidecar", "healthcheck"]

LABEL org.opencontainers.image.title="zcash-crypto-sidecar" \
    org.opencontainers.image.description="Stateless watch-only HTTP/JSON crypto adapter for Zcash (Orchard, Ironwood, Sapling)" \
    org.opencontainers.image.source="https://github.com/xue-lxng/zcash-crypto-sidecar" \
    org.opencontainers.image.licenses="MIT"

ENTRYPOINT ["/usr/local/bin/zcash-crypto-sidecar"]
