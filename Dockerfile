# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder
WORKDIR /build

# Copy manifests and sources
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY migrations migrations
RUN cargo build --release --locked --bin dovecrate

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 dovecrate \
    && useradd --system --uid 10001 --gid dovecrate --home-dir /var/lib/dovecrate --create-home --shell /usr/sbin/nologin dovecrate \
    && mkdir -p /var/lib/dovecrate/data /etc/dovecrate \
    && chown -R dovecrate:dovecrate /var/lib/dovecrate /etc/dovecrate

COPY --from=builder /build/target/release/dovecrate /usr/local/bin/dovecrate
COPY dovecrate.example.toml /etc/dovecrate/dovecrate.example.toml

USER dovecrate:dovecrate
WORKDIR /var/lib/dovecrate

# 143: IMAP, 993: IMAPS, 110: POP3, 995: POP3S, 24: LMTP, 4190: ManageSieve, 8080: JMAP/Metrics/Health
EXPOSE 143 993 110 995 24 4190 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/dovecrate"]
CMD ["serve"]
