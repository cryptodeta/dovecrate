# Mailcow Dovecot vs. dovecrate

In **mailcow-dockerized**, mail storage and access rely on Dovecot (C), Pigeonhole Sieve (C), Flatcurve/Xapian (C++), MariaDB, and external scripts glued together across containers. **dovecrate** replaces that entire layer with a unified, memory-safe Rust workspace.

## Component-by-Component Comparison

| Area | Mailcow (Dovecot) | dovecrate (Rust) |
| --- | --- | --- |
| **Language & Safety** | C + C++ plugins | 100% safe Rust (`unsafe_code = "forbid"`) |
| **Async Concurrency** | Multi-process prefork (`imap-login`, `imap`, `lmtp`) | Single-binary Tokio async runtime |
| **Metadata DB** | MariaDB / MySQL + local Dovecot index files | PostgreSQL (`0001_initial.sql`) + `MailStore` trait |
| **Body Storage** | Maildir / mdbox | Content-addressed SHA-256 `FsBlobStore` (deduplicated, atomic) |
| **Full-Text Search** | Flatcurve (Xapian) or legacy Apache Solr (JVM) | Built-in **Tantivy** (`dovecrate-fts`), zero external daemon |
| **Sieve & ManageSieve** | Dovecot Pigeonhole | Built-in `dovecrate-sieve` (RFC 5228 + RFC 5804) |
| **Webmail Backend** | SOGo polling IMAP over TCP | Native **JMAP** (RFC 8620/8621) via `dovecrate-jmap` |
| **Configuration** | Dozens of `dovecot.conf` / `conf.d/*.conf` files | Single typed `dovecrate.toml` |
| **Library Reuse** | Monolithic daemon only | 6 reusable Cargo crates + 1 CLI daemon |

## Planned Roadmap Beyond Foundation

- Native `sqlx` PostgreSQL `MailStore` implementation wired to `migrations/0001_initial.sql`
- TLS / STARTTLS (`rustls`) for IMAP (993), LMTP, and ManageSieve
- IMAP `IDLE` (RFC 2177) push notifications via Tokio broadcast channels
- JMAP `Email/set`, `Mailbox/set`, blob upload/download, and EventSource push
- Optional S3 / object-storage `BlobStore` backend
