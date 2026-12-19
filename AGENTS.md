# AGENTS.md — dovecrate

Guide for AI coding agents and contributors working on **dovecrate** (the Rust IMAP4rev2, POP3, LMTP, Sieve/ManageSieve, JMAP, and Tantivy FTS mail store engine of the Mailox suite).

## 1. Role in the Mailox Suite

`dovecrate` is one of five standalone repositories in the Mailox mail server ecosystem:

- **[mailox](https://github.com/foisalislambd/mailox)** — Main suite, Admin API/UI, Webmail (talks to `dovecrate` via JMAP), ACME/TLS, Watchdog.
- **[mxwire](https://github.com/foisalislambd/mxwire)** — Rust SMTP/LMTP MTA (delivers local mail into `dovecrate` via LMTP port 24).
- **[mxshield](https://github.com/foisalislambd/mxshield)** — Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, attachment security engine.
- **[dovecrate](https://github.com/foisalislambd/dovecrate)** *(this repo)* — Memory-safe Rust mail store & access server (replaces Dovecot): IMAP4rev2/IMAPS, POP3/POP3S, LMTP, Sieve/ManageSieve, JMAP, Tantivy full-text search, PostgreSQL + blob storage.
- **[davbay](https://github.com/foisalislambd/davbay)** — CalDAV & CardDAV server.

## 2. Workspace Layout (8 Crates)

| Crate | Purpose |
| --- | --- |
| `crates/dovecrate-store` | `MailStore` & `BlobStore` traits, in-memory store, `PgMailStore` (PostgreSQL migrations `0001_initial.sql` + `0002_acls_and_vanished.sql`), Argon2id auth, deep MIME parser, quotas, ACLs, QRESYNC vanished UIDs, Prometheus `MetricsRegistry`. |
| `crates/dovecrate-fts` | Tantivy full-text search indexing & querying (headers, text/HTML bodies, attachment extraction). |
| `crates/dovecrate-sieve` | RFC 5228 Sieve parser & interpreter (vacation, fileinto, reject, subaddress, regex, IMAPSieve hooks) and RFC 5804 ManageSieve TLS server. |
| `crates/dovecrate-lmtp` | RFC 2033 LMTP local delivery server with subaddress (`user+tag@domain`) routing, Sieve execution, and quota enforcement. |
| `crates/dovecrate-imap` | IMAP4rev2/IMAPS server: STARTTLS, IDLE, CONDSTORE, QRESYNC, MOVE, ACL, IMAPSieve, ESEARCH, SORT, THREAD, QUOTA, XOAUTH2. |
| `crates/dovecrate-pop3` | POP3/POP3S (RFC 1939/2595) server with STARTTLS & implicit TLS. |
| `crates/dovecrate-jmap` | JMAP Core & Mail (RFC 8620/8621) HTTP/JSON API, EventSource SSE, blob upload/download, submission, `/healthz` & `/metrics`. |
| `crates/dovecrate-cli` | `dovecrate` binary: `serve`, `check-config`, etc. |

## 3. Non-Negotiable Engineering & Security Invariants

1. **Zero `unsafe` code:** `#![forbid(unsafe_code)]` is enforced workspace-wide.
2. **No panics in production code:** Zero `unwrap()`, `expect()`, `panic!` in non-test code. Return typed errors cleanly.
3. **Standalone buildability:** Never add sibling path dependencies (e.g., `../mailox`, `../mxwire`).
4. **Mail store & protocol safety:**
   - Never corrupt mailbox UIDs, `UIDVALIDITY`, or `HIGHESTMODSEQ` invariants (required by IMAP CONDSTORE/QRESYNC and JMAP state tokens).
   - Enforce per-account storage quotas atomically on LMTP delivery and IMAP/JMAP append.
   - Parse untrusted MIME trees with strict recursion and size limits.
   - Never log plaintext user passwords, OAuth bearer tokens, or private message bodies.

## 4. Local Development & Quality Gate

Run all four checks before committing or opening a PR:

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

## 5. Release Process (`VERSION.md` Strict Semver Rule)

Releases are automated by `.github/workflows/release.yml` on push to `main`:

- **Source of truth:** Root `VERSION.md` contains a single strict `X.Y.Z` semver line (e.g. `0.1.0`) and **must match** `[workspace.package].version` in `Cargo.toml`.
- **Strict bump gate:** If `VERSION.md <= latest vX.Y.Z git tag`, CI skips cleanly without tagging or publishing.
- **Never create git tags manually.** Bump `VERSION.md` and `Cargo.toml` together when ready to release.
- **crates.io Trusted Publishing (OIDC):** `.github/workflows/release.yml` authenticates via `rust-lang/crates-io-auth-action@v1` (`id-token: write`) with no long-lived API token secret and publishes all workspace crates in topological order (`dovecrate-store` -> `dovecrate-fts` -> `dovecrate-sieve` -> `dovecrate-lmtp` -> `dovecrate-imap` -> `dovecrate-jmap` -> `dovecrate-pop3` -> `dovecrate-cli`). Keep internal `[workspace.dependencies]` versions in sync with `VERSION.md`.

## 6. Porting & Progress Honesty Rules

1. **`FEATURES.tsv` is the single source of truth.** Never hand-edit `PROGRESS.md` — regenerate it with `python3 tools/progress.py`.
2. **Never mark a feature `done` without real Rust implementation AND passing test(s)** (e.g., keep `postgres_mail_store` honest until verified against live PostgreSQL).
3. **Never delete or shrink tests** to pass `tools/check.py --all`.
4. **Keep docs truthful:** Update `README.md`, `dovecrate.example.toml`, and `docs/OPERATIONS.md` whenever ports, env vars, or metrics change.
