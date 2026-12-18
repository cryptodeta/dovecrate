-- dovecrate PostgreSQL initial schema
-- Replacement for Dovecot SQL dictionary / MariaDB mailbox metadata in Mailcow.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Mail accounts (users)
CREATE TABLE IF NOT EXISTS accounts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    quota_bytes     BIGINT NOT NULL DEFAULT 1073741824, -- 1 GiB default
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_accounts_email ON accounts (LOWER(email));

-- Content-addressed immutable message body blobs (SHA-256)
CREATE TABLE IF NOT EXISTS blobs (
    sha256          TEXT PRIMARY KEY,
    size_bytes      BIGINT NOT NULL CHECK (size_bytes >= 0),
    storage_backend TEXT NOT NULL DEFAULT 'fs',
    ref_count       INTEGER NOT NULL DEFAULT 1 CHECK (ref_count >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Mailboxes (folders) per account with IMAP UIDVALIDITY, UIDNEXT, CONDSTORE HIGHESTMODSEQ
CREATE TABLE IF NOT EXISTS mailboxes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    special_use     TEXT CHECK (special_use IN ('inbox', 'sent', 'drafts', 'trash', 'junk', 'archive')),
    uid_validity    BIGINT NOT NULL CHECK (uid_validity > 0),
    next_uid        BIGINT NOT NULL DEFAULT 1 CHECK (next_uid > 0),
    highest_modseq  BIGINT NOT NULL DEFAULT 1 CHECK (highest_modseq > 0),
    subscribed      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (account_id, name)
);

CREATE INDEX IF NOT EXISTS idx_mailboxes_account ON mailboxes (account_id);
CREATE INDEX IF NOT EXISTS idx_mailboxes_account_subscribed ON mailboxes (account_id) WHERE subscribed = TRUE;

-- Messages stored in mailboxes
CREATE TABLE IF NOT EXISTS messages (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    mailbox_id      UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    uid             BIGINT NOT NULL CHECK (uid > 0),
    modseq          BIGINT NOT NULL CHECK (modseq > 0),
    blob_sha256     TEXT NOT NULL REFERENCES blobs(sha256),
    size_bytes      BIGINT NOT NULL CHECK (size_bytes >= 0),
    internal_date   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rfc_message_id  TEXT,
    subject         TEXT NOT NULL DEFAULT '',
    sender          TEXT NOT NULL DEFAULT '',
    recipients      TEXT[] NOT NULL DEFAULT '{}',
    headers_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (mailbox_id, uid)
);

CREATE INDEX IF NOT EXISTS idx_messages_mailbox_uid ON messages (mailbox_id, uid);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox_modseq ON messages (mailbox_id, modseq);
CREATE INDEX IF NOT EXISTS idx_messages_account_internal_date ON messages (account_id, internal_date DESC);
CREATE INDEX IF NOT EXISTS idx_messages_rfc_message_id ON messages (rfc_message_id) WHERE rfc_message_id IS NOT NULL;

-- Normalized message flags (IMAP system flags & custom keywords)
CREATE TABLE IF NOT EXISTS message_flags (
    message_id      UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    flag            TEXT NOT NULL,
    PRIMARY KEY (message_id, flag)
);

CREATE INDEX IF NOT EXISTS idx_message_flags_flag ON message_flags (flag);

-- Account quota usage cache table
CREATE TABLE IF NOT EXISTS quota_usage (
    account_id      UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    used_bytes      BIGINT NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    message_count   BIGINT NOT NULL DEFAULT 0 CHECK (message_count >= 0),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ManageSieve scripts per account
CREATE TABLE IF NOT EXISTS sieve_scripts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    source          TEXT NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (account_id, name)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sieve_one_active_per_account
    ON sieve_scripts (account_id)
    WHERE is_active = TRUE;
