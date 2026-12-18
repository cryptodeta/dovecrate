# dovecrate

**dovecrate** is a modern, memory-safe Rust mail store and access engine designed as a standalone library & daemon—and as the core Dovecot + Flatcurve FTS replacement for the **Mailox** (Rust Mailcow alternative) suite.

It combines **IMAP4rev1/rev2**, **LMTP (RFC 2033)**, **Sieve (RFC 5228)** + **ManageSieve (RFC 5804)**, **JMAP (RFC 8620/8621)**, content-addressed blob storage, PostgreSQL metadata schema, and built-in **Tantivy** full-text search in a single Cargo workspace.

---

## Architecture Overview

```text
                        +-----------------------------+
  mxwire / Postfix ---> |   dovecrate-lmtp (RFC 2033) |
                        +--------------+--------------+
                                       |  1. Evaluate active Sieve rules
                                       v
                        +--------------+--------------+
  ManageSieve (4190) -> |  dovecrate-sieve (RFC 5228) |
                        +--------------+--------------+
                                       |  2. Enforce quota & persist
                                       v
                        +--------------+--------------+
                        |       dovecrate-store       |
                        |  - MailStore trait + PG SQL |
                        |  - SHA-256 FsBlobStore      |
                        +------+---------------+------+
                               |               | 3. Index headers & body
                               v               v
      +------------------------+--+         +--+------------------------+
      | dovecrate-imap (1143)     |         | dovecrate-fts (Tantivy)   |
      | IMAP4rev1/rev2 + CONDSTORE| <-----> | Per-account / mailbox FTS |
      +---------------------------+         +--+------------------------+
                                               ^
      +----------------------------------------+
      | dovecrate-jmap (8080) — RFC 8620/8621  |
      | /.well-known/jmap, Mailbox/get, Email/*|
      +----------------------------------------+
```

---

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `dovecrate-store` | Core mailbox, message, flag, UID/UIDVALIDITY, MODSEQ, quota, `MailStore` trait, content-addressed `FsBlobStore`, and PostgreSQL schema (`migrations/0001_initial.sql`). |
| `dovecrate-fts` | Built-in full-text email search engine powered by **Tantivy** (replaces Dovecot Flatcurve / Solr). |
| `dovecrate-sieve` | RFC 5228 Sieve lexer, parser, and evaluator (`fileinto`, `redirect`, `reject`, `discard`, `keep`, `vacation`, `header`/`size`/`exists` tests) + RFC 5804 ManageSieve server. |
| `dovecrate-lmtp` | Async RFC 2033 LMTP local delivery server with per-recipient status codes, Sieve routing, quota enforcement, and automatic FTS indexing. |
| `dovecrate-imap` | Async Tokio IMAP4rev1/rev2 server (`CAPABILITY`, `LOGIN`, `SELECT`/`EXAMINE`, `LIST`, `STATUS`, `FETCH`, `SEARCH`, `STORE`, `APPEND`, `COPY`/`MOVE`, `EXPUNGE`, `NAMESPACE`, `NOOP`, `LOGOUT`). |
| `dovecrate-jmap` | RFC 8620/8621 JMAP HTTP API foundation built on `axum` (`/.well-known/jmap`, `Core/echo`, `Mailbox/get`, `Email/query`, `Email/get`). |
| `dovecrate-cli` | Standalone `dovecrate` binary (`serve`, `reindex`, `mailbox list`, `sieve-check`) with TOML config and `tracing`. |

---

## Mailcow Dovecot + Flatcurve Parity Matrix

| Mailcow / Dovecot Capability | dovecrate Component | Status |
| --- | --- | --- |
| IMAP4rev1 / IMAP4rev2 + UIDPLUS + MOVE + CONDSTORE | `dovecrate-imap` | Foundational implementation + TCP integration tests |
| LMTP local delivery (from Postfix / `mxwire`) | `dovecrate-lmtp` | Implemented with per-recipient RFC 2033 responses |
| Pigeonhole Sieve filtering | `dovecrate-sieve` | Implemented (parser + evaluator + implicit keep) |
| ManageSieve (port 4190) | `dovecrate-sieve` | Implemented (`AUTHENTICATE PLAIN`, `PUTSCRIPT`, `SETACTIVE`, `LISTSCRIPTS`) |
| Dovecot Flatcurve / Solr FTS | `dovecrate-fts` | Built-in Tantivy FTS (zero JVM / zero C++ Xapian) |
| Maildir / mdbox storage + deduplication | `dovecrate-store` | Content-addressed SHA-256 `FsBlobStore` (atomic writes) |
| MariaDB mailbox metadata | `dovecrate-store` | PostgreSQL schema in `migrations/0001_initial.sql` |
| Quotas & Special-Use folders | `dovecrate-store` | Enforced on LMTP & IMAP APPEND |
| JMAP for modern webmail (replaces SOGo IMAP polling) | `dovecrate-jmap` | Foundational RFC 8620/8621 router |

See [docs/mailcow-comparison.md](docs/mailcow-comparison.md) for a deep dive.

---

## Quickstart

```bash
# 1. Copy the example config
cp dovecrate.example.toml dovecrate.toml

# 2. Run the full test suite
cargo test --workspace

# 3. Start the standalone daemon (IMAP :1143, LMTP :2424, ManageSieve :4190, JMAP :8080)
cargo run -p dovecrate-cli -- serve --config dovecrate.toml

# 4. Validate a Sieve script
cargo run -p dovecrate-cli -- sieve-check path/to/filter.sieve

# 5. List mailboxes for an account
cargo run -p dovecrate-cli -- mailbox list --config dovecrate.toml --account alice@example.com
```

---

## Documentation

- [Architecture Guide](docs/architecture.md)
- [Configuration Reference](docs/configuration.md)
- [Mailcow Dovecot Comparison](docs/mailcow-comparison.md)
- [Contributing](CONTRIBUTING.md)

## License

Dual-licensed under [MIT OR Apache-2.0](LICENSE).
