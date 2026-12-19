-- Phase 3 migration: RFC 4314 mailbox ACLs and RFC 7162 QRESYNC vanished UID log.

CREATE TABLE IF NOT EXISTS mailbox_acls (
    mailbox_id      UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    identifier      TEXT NOT NULL,
    rights          TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (mailbox_id, identifier)
);

CREATE INDEX IF NOT EXISTS idx_mailbox_acls_identifier ON mailbox_acls (LOWER(identifier));

CREATE TABLE IF NOT EXISTS vanished_messages (
    mailbox_id      UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    uid             BIGINT NOT NULL CHECK (uid > 0),
    expunge_modseq  BIGINT NOT NULL CHECK (expunge_modseq > 0),
    expunged_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (mailbox_id, uid)
);

CREATE INDEX IF NOT EXISTS idx_vanished_mailbox_modseq ON vanished_messages (mailbox_id, expunge_modseq);
