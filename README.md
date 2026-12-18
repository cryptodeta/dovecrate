# dovecrate

**Modern Rust mail store, IMAP4rev1/rev2 + IMAPS + IDLE, POP3/POP3S, LMTP, Sieve/ManageSieve, JMAP, and Tantivy FTS engine** — built as the Dovecot + Solr/Flatcurve replacement for the **Mailox** mail suite.

## Workspace Crates (8 crates)

| Crate | Purpose |
|---|---|
| `dovecrate-store` | Core `MailStore` trait, PostgreSQL (`sqlx`) `PgMailStore` & `InMemoryMailStore`, transactional UID/UIDVALIDITY/MODSEQ (RFC 7162 CONDSTORE), quotas (`OVERQUOTA`), SHA-256 content-addressed `FsBlobStore` (with optional `gzip` / `zstd` compression), RFC 5322/MIME parser (`ParsedMime` for IMAP `ENVELOPE`/`BODYSTRUCTURE`/`HEADER.FIELDS` & JMAP), `EventBus` (`tokio::sync::broadcast`), and `rustls` TLS config loader |
| `dovecrate-fts` | Embedded full-text email search powered by **Tantivy** (indexing MIME-decoded text/plain & HTML bodies + headers per account & mailbox) |
| `dovecrate-sieve` | RFC 5228 Sieve parser/evaluator (`if`/`elsif`/`else`, `allof`/`anyof`/`not`, `header`/`address`/`size`/`exists`; `fileinto`, `keep`, `discard`, `reject`, `redirect`, `addflag`/`setflag`, `vacation` with `VacationTracker`) + RFC 5804 **ManageSieve** TCP server with `STARTTLS` |
| `dovecrate-lmtp` | Async RFC 2033 **LMTP** local delivery server executing active Sieve scripts, enforcing quotas, storing to `MailStore` (broadcasting `IDLE` events), and indexing into Tantivy FTS |
| `dovecrate-imap` | Async **IMAP4rev1 / IMAP4rev2** server with `STARTTLS` (143), Implicit **IMAPS** (993), live **`IDLE` (RFC 2177)**, `LIST RETURN (STATUS ...)`, `SPECIAL-USE`, `MOVE` (RFC 6851), `UIDPLUS`, `CONDSTORE`, Tantivy-backed `SEARCH`, and MIME `ENVELOPE`/`BODYSTRUCTURE`/`BODY.PEEK[...]` `FETCH` |
| `dovecrate-pop3` | Async RFC 1939 **POP3** + `CAPA` + `STLS` (110) + Implicit **POP3S** (995) server with `USER`/`PASS`/`AUTH PLAIN`, `STAT`, `LIST`, `UIDL`, `RETR`, `TOP`, `DELE`, `RSET`, and transactional `QUIT` commit |
| `dovecrate-jmap` | RFC 8620 / RFC 8621 **JMAP** HTTP server (`GET /.well-known/jmap`, `POST /jmap` with `#resultOf` back-references, `Mailbox/get|set|changes`, `Email/get|query|set|changes`, `Thread/get`, `EmailSubmission/set`) |
| `dovecrate-cli` | Standalone `dovecrate` daemon & CLI (`serve`, `check-config`, `check-sieve`) with startup config validation and `tokio::signal` graceful shutdown draining connections |

## Security & Engineering Standards

- `#![forbid(unsafe_code)]` across every crate in the workspace
- Zero `unwrap()` / `expect()` / `panic!` in non-test code
- Structured `tracing` logs with per-session spans
- Bounded line and literal sizes + read/write timeouts on every network stream
- Graceful shutdown via `tokio::signal` + `CancellationToken` draining active sessions
- CI runs `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, `cargo audit`, and `cargo deny`

## Quick Start

```bash
# Validate configuration
cargo run -p dovecrate-cli -- -c dovecrate.example.toml check-config

# Run full workspace test suite (unit + live TCP/TLS/HTTP E2E integration tests)
cargo test --workspace

# Start all protocol listeners (IMAP, POP3, LMTP, ManageSieve, JMAP)
cargo run -p dovecrate-cli -- -c dovecrate.example.toml serve
```
