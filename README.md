# dovecrate

[![Crates.io](https://img.shields.io/crates/v/dovecrate.svg)](https://crates.io/crates/dovecrate)
[![Docs.rs](https://docs.rs/dovecrate/badge.svg)](https://docs.rs/dovecrate)
[![CI](https://github.com/foisalislambd/dovecrate/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/dovecrate/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**dovecrate** is a modern, memory-safe Rust mail store and mailbox access server built with `#![forbid(unsafe_code)]`. It serves IMAP4rev2/IMAPS, POP3/POP3S, LMTP local delivery, ManageSieve filtering, JMAP over HTTP, and embedded Tantivy full-text search from a single binary backed by compressed filesystem blobs and PostgreSQL (or in-memory metadata for quick local setups).

## Highlights

- **Complete mailbox protocols** — IMAP4rev2/IMAPS (IDLE, CONDSTORE, QRESYNC, MOVE, SPECIAL-USE, QUOTA), POP3/POP3S, LMTP, ManageSieve (RFC 5228), and JMAP (RFC 8620/8621).
- **Embedded full-text search** — fast, zero-dependency Tantivy indexing right inside the daemon.
- **Compressed mail storage** — content-addressed filesystem blob store with Zstd compression and PostgreSQL metadata (plus instant in-memory mode for local development).

## Quick Start

### 1. Install via Cargo

Available on [crates.io/crates/dovecrate](https://crates.io/crates/dovecrate):

```bash
cargo install dovecrate
```

### 2. Run with Docker

```bash
docker pull ghcr.io/foisalislambd/dovecrate:latest
docker run -d --name dovecrate \
  -p 143:143 -p 993:993 -p 110:110 -p 995:995 -p 24:24 -p 4190:4190 -p 8080:8080 \
  -v $(pwd)/dovecrate.example.toml:/etc/dovecrate/dovecrate.toml:ro \
  -v dovecrate_data:/var/lib/dovecrate \
  ghcr.io/foisalislambd/dovecrate:latest
```

Check health:

```bash
curl http://localhost:8080/healthz
```

### 3. Build from Source

```bash
git clone https://github.com/foisalislambd/dovecrate.git
cd dovecrate
cargo build --release
./target/release/dovecrate --help
```

## Easy Usage & Configuration Guide

Copy the example configuration file:

```bash
cp dovecrate.example.toml dovecrate.toml
```

Minimal `dovecrate.toml`:

```toml
[storage]
data_dir = "./var/maildata"
# Omit database_url for local in-memory metadata; set PostgreSQL URL for production:
# database_url = "postgres://dovecrate:secret@localhost:5432/dovecrate"

[listeners]
imap_bind = "0.0.0.0:143"
imaps_bind = "0.0.0.0:993"
pop3_bind = "0.0.0.0:110"
pop3s_bind = "0.0.0.0:995"
lmtp_bind = "0.0.0.0:24"
managesieve_bind = "0.0.0.0:4190"
http_bind = "0.0.0.0:8080"
```

### Common CLI Commands

```bash
# Validate your configuration file
dovecrate --config dovecrate.toml check-config

# Validate a Sieve filter script (RFC 5228)
dovecrate check-sieve ./filters/default.sieve

# Start all mailbox listeners (IMAP, POP3, LMTP, ManageSieve, JMAP)
dovecrate --config dovecrate.toml serve
```

### Ports & Endpoints

| Port / Path | Purpose |
| :--- | :--- |
| `143` / `993` | IMAP4rev2 (STARTTLS) / IMAPS (implicit TLS) |
| `110` / `995` | POP3 (STARTTLS) / POP3S (implicit TLS) |
| `24` | LMTP local mail delivery |
| `4190` | ManageSieve script management |
| `8080` | JMAP API, `GET /healthz`, and `GET /metrics` |

## The Mailox Suite

Mailox is built as five focused, standalone Rust engines that work seamlessly together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
