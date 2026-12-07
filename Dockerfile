FROM rust:1-slim-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./

# Pre-compile dependencies in a cached layer before copying application sources.
RUN mkdir -p src \
    && printf 'pub fn _stub() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src \
       target/release/proxy-rotator \
       target/release/libproxy_rotator* \
       target/release/deps/proxy_rotator* \
       target/release/deps/libproxy_rotator* \
       target/release/.fingerprint/proxy-rotator-*

COPY src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN groupadd --system --gid 10001 rotator \
    && useradd --system --uid 10001 --gid rotator --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin rotator \
    && mkdir -p /config \
    && chown rotator:rotator /config

COPY --from=builder /app/target/release/proxy-rotator /usr/local/bin/proxy-rotator

USER rotator:rotator

EXPOSE 8080 1080 9090

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/proxy-rotator", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/proxy-rotator"]
