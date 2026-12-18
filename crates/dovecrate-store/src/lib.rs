//! Core mail storage abstractions, content-addressed blob storage,
//! RFC 5322 header parsing, and PostgreSQL schema migrations for `dovecrate`.

pub mod blob;
pub mod error;
pub mod headers;
pub mod memory;
pub mod store;
pub mod types;

pub use blob::{sha256_hex, BlobStore, FsBlobStore, MemoryBlobStore};
pub use error::{StoreError, StoreResult};
pub use headers::{extract_body_text, parse_headers, split_headers_and_body};
pub use memory::{InMemoryMailStore, DEFAULT_QUOTA_BYTES};
pub use store::MailStore;
pub use types::{
    AppendRequest, Flag, FlagOperation, FlagUpdate, Mailbox, MailboxId, MailboxStatus, MessageId,
    MessageMeta, ParsedHeaders, QuotaUsage, SearchQuery, SieveScriptRecord, SpecialUse,
    StoredMessage,
};

/// Embedded PostgreSQL initial schema SQL (`migrations/0001_initial.sql`).
pub const POSTGRES_INITIAL_MIGRATION: &str = include_str!("../migrations/0001_initial.sql");
