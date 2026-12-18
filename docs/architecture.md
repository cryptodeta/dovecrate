# dovecrate Architecture

## Design Principles

1. **Library-first, standalone-capable:** Every protocol engine (`dovecrate-imap`, `dovecrate-lmtp`, `dovecrate-sieve`, `dovecrate-jmap`, `dovecrate-fts`, `dovecrate-store`) is an independent library crate. External Rust applications can embed a single engine, while `dovecrate-cli` and the **Mailox** suite compose them into a single binary.
2. **Memory safety & low footprint:** Zero `unsafe` code (`unsafe_code = "forbid"` across the workspace) and async I/O on Tokio, targeting a fraction of Dovecot + Solr/Flatcurve RAM usage.
3. **Separation of metadata and immutable blobs:** Message bodies are content-addressed by SHA-256 and never mutated in place, making deduplication, backups, and crash recovery straightforward.

---

## Storage Layout

### Content-Addressed Filesystem Blob Store (`FsBlobStore`)

Inspired by Maildir's crash-safe atomic delivery and Git's sharded object directory:

```text
<blob_dir>/
  tmp/
    <uuid>.tmp                  # Written + fsync'd before atomic rename
  blobs/
    <aa>/
      <bb>/
        <sha256>.eml            # Immutable RFC 5322 message bytes
```

- **Atomic writes:** Every message is written to `tmp/<uuid>.tmp`, synced with `sync_all()`, and atomically renamed into `blobs/<aa>/<bb>/<sha256>.eml`.
- **Deduplication:** Identical messages (e.g., multi-recipient LMTP deliveries or IMAP `COPY`) share the same SHA-256 blob on disk.

### PostgreSQL Metadata Schema

The relational schema lives in `crates/dovecrate-store/migrations/0001_initial.sql` and is embedded at compile time via `dovecrate_store::POSTGRES_INITIAL_MIGRATION`:

- **`accounts`:** User credentials, active state, and byte quota limit.
- **`blobs`:** Content-addressed SHA-256 registry with size and reference count.
- **`mailboxes`:** Per-account folders with `special_use`, `uid_validity`, `next_uid`, `highest_modseq` (CONDSTORE), and `subscribed`.
- **`messages`:** Per-mailbox UID/MODSEQ rows referencing `blobs(sha256)`, parsed headers (`JSONB`), subject, sender, recipients, and `internal_date`.
- **`message_flags`:** Normalized IMAP system flags and custom keywords.
- **`quota_usage`:** Cached used bytes and message counts per account.
- **`sieve_scripts`:** Per-account ManageSieve scripts with a partial unique index guaranteeing at most one active script per account.

---

## Built-in Full-Text Search (`dovecrate-fts`)

Powered by **Tantivy** (a pure-Rust Lucene-class search engine):

- **Indexed fields:** `account` (exact), `mailbox_id` (exact), `uid` (u64), `message_id`, `subject`, `from`, `to`, `headers`, and `body`.
- **Isolation:** Every search query injects a mandatory `Occur::Must` filter on `account` (and optionally `mailbox_id`) so accounts can never see each other's hits.
- **Lifecycle:**
  - `dovecrate-lmtp` and `dovecrate-imap` `APPEND` index incoming messages immediately.
  - `dovecrate-imap` `EXPUNGE` deletes removed UIDs from the index.
  - `dovecrate reindex` rebuilds the Tantivy index from the store.

---

## Protocol Flows

### 1. Local Delivery (LMTP -> Sieve -> Store -> FTS)

1. `mxwire` (or Postfix) connects to `dovecrate-lmtp` and sends `LHLO`, `MAIL FROM`, one or more `RCPT TO`, and `DATA`.
2. After the terminating `.`, `dovecrate-lmtp` processes each recipient independently:
   - Fetches the recipient's active Sieve script from `MailStore`.
   - Evaluates the script via `dovecrate-sieve` (`fileinto`, `discard`, `reject`, `redirect`, `vacation`, `keep`).
   - Persists the message via `MailStore::append_message` (enforcing quota and advancing `UID` and `MODSEQ`).
   - Indexes the message in `FtsIndex`.
   - Emits one RFC 2033 status line per recipient (e.g., `250 2.0.0`, `552 5.2.2` quota exceeded, or `550 5.7.1` Sieve reject).

### 2. Mail Access (IMAP4rev1/rev2)

- `dovecrate-imap` maintains per-connection state (`NotAuthenticated` -> `Authenticated` -> `Selected`).
- Supports `UID` and sequence-number addressing, `LITERAL+` non-sync literals, `SPECIAL-USE` attributes, `CONDSTORE` `MODSEQ` tracking, and delegates `SEARCH TEXT` queries to `dovecrate-fts` when enabled.

### 3. Modern Webmail API (JMAP)

- `dovecrate-jmap` exposes `GET /.well-known/jmap` for RFC 8620 session discovery and `POST /jmap` for batched JSON method calls (`Core/echo`, `Mailbox/get`, `Email/query`, `Email/get`).
- Designed as the primary backend for the **Mailox** webmail frontend, eliminating IMAP connection pooling overhead.
