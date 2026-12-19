# dovecrate

[![CI](https://github.com/foisalislambd/dovecrate/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/dovecrate/actions/workflows/ci.yml)
[![Release](https://github.com/foisalislambd/dovecrate/actions/workflows/release.yml/badge.svg)](https://github.com/foisalislambd/dovecrate/actions/workflows/release.yml)
[![Rust](https://img.shields.io/badge/rust-1.82%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**Memory-safe Rust IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP & Tantivy FTS mail store** — built as the modern Dovecot replacement for the **[Mailox](https://github.com/foisalislambd/mailox)** mail server suite, and fully usable standalone.

---

## Ecosystem Role

| Engine | Role | Replaces |
| --- | --- | --- |
| **[mailox](https://github.com/foisalislambd/mailox)** | Admin Console, API, Webmail, ACME/TLS, Watchdog | Mailcow UI + ACME |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | SMTP/SMTPS/Submission/LMTP MTA, Queue, DKIM, MTA-STS/DANE | Postfix |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, Attachment Inspector | Rspamd + Olefy |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** *(this repo)* | IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP, Tantivy FTS | Dovecot |
| **[davbay](https://github.com/foisalislambd/davbay)** | CalDAV & CardDAV Groupware Server | SOGo DAV |

## Capabilities & Supported RFCs

- **IMAP4rev2 & IMAPS:** RFC 9051 / RFC 3501, STARTTLS & implicit TLS (143/993), `IDLE` (RFC 2177), `CONDSTORE`/`QRESYNC` (RFC 7162), `MOVE` (RFC 6851), `ACL` (RFC 4314), `IMAPSieve` (RFC 6785), `ESEARCH`/`SORT`/`THREAD`, `QUOTA` (RFC 9208), `XOAUTH2`.
- **JMAP Core & Mail:** RFC 8620 / RFC 8621 JSON API, back-references, blob upload/download, EventSource SSE push, and message submission (powers Mailox Webmail).
- **LMTP & Sieve:** RFC 2033 LMTP local delivery with `+subaddress` routing, RFC 5228 Sieve filtering, and RFC 5804 ManageSieve (port 4190).
- **POP3 & POP3S:** RFC 1939 / RFC 2595 with STARTTLS and implicit TLS (110/995).
- **Full-Text Search:** Embedded **Tantivy** FTS indexing headers, bodies, and attachments.
- **Storage & Observability:** In-memory or **PostgreSQL 17** (`PgMailStore`) + blob storage, Argon2id authentication, `/healthz` and Prometheus `/metrics`.

## Workspace Crates (8 Crates)

| Crate | Description |
| --- | --- |
| `dovecrate-store` | `MailStore` / `BlobStore`, `PgMailStore` migrations, MIME parser, quotas, ACLs, metrics |
| `dovecrate-fts` | Tantivy full-text search index for messages and attachments |
| `dovecrate-sieve` | Sieve script engine, IMAPSieve hooks, and ManageSieve server |
| `dovecrate-lmtp` | LMTP local mail delivery server |
| `dovecrate-imap` | IMAP4rev2/IMAPS server with IDLE, CONDSTORE, QRESYNC, ACL, QUOTA |
| `dovecrate-pop3` | POP3/POP3S server |
| `dovecrate-jmap` | JMAP Core & Mail HTTP API, SSE events, `/healthz` & `/metrics` |
| `dovecrate-cli` | `dovecrate` multi-protocol daemon CLI |

## Quick Start

### Docker (GHCR)

```bash
docker pull ghcr.io/foisalislambd/dovecrate:latest
docker run -d --name dovecrate \
  -p 143:143 -p 993:993 -p 110:110 -p 995:995 -p 4190:4190 -p 8080:8080 \
  -v $(pwd)/dovecrate.toml:/etc/dovecrate/dovecrate.toml:ro \
  -e DOVECRATE_CONFIG=/etc/dovecrate/dovecrate.toml \
  ghcr.io/foisalislambd/dovecrate:latest
```

### Build from Source

```bash
cargo build --release --locked --bin dovecrate
cp dovecrate.example.toml dovecrate.toml

# Start all configured listeners (IMAP, POP3, LMTP, ManageSieve, JMAP)
./target/release/dovecrate --config dovecrate.toml serve
```

## Ports & Endpoints

| Port | Protocol | Purpose |
| --- | --- | --- |
| `143/tcp` / `993/tcp` | IMAP / IMAPS | Mail client access (STARTTLS / implicit TLS) |
| `110/tcp` / `995/tcp` | POP3 / POP3S | Legacy POP3 access (STARTTLS / implicit TLS) |
| `24/tcp` | LMTP | Local mail delivery from `mxwire` (internal only) |
| `4190/tcp` | ManageSieve | Remote Sieve filter management |
| `8080/tcp` | HTTP / JMAP | JMAP API (`/.well-known/jmap`, `/jmap`), `GET /healthz`, `GET /metrics` |

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/check.py --all
```

Live PostgreSQL integration test:

```bash
DATABASE_URL=postgres://dovecrate:dovecrate@127.0.0.1:5432/dovecrate_test \
  cargo test -p dovecrate-store --test postgres_live -- --ignored --nocapture
```

## Releases

Releases are driven by root `VERSION.md` (strict `X.Y.Z` semver). Pushing to `main` with a version strictly greater than the latest `vX.Y.Z` tag triggers `.github/workflows/release.yml` to run the full quality gate, publish `ghcr.io/foisalislambd/dovecrate`, and create a GitHub Release with tarball and `SHA256SUMS.txt`.

## Documentation

- [Operations Guide](docs/OPERATIONS.md) — configuration, ports, Prometheus metrics, Docker/systemd deployment & troubleshooting
- [Architecture](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [Mailcow / Dovecot Comparison](docs/mailcow-comparison.md)
- [Agent & Contributor Guide](AGENTS.md)
