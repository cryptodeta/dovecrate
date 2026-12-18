use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::broadcast;

use crate::error::StoreResult;
use crate::events::StoreEvent;
use crate::types::{
    AppendRequest, FlagUpdate, Mailbox, MailboxId, MailboxStatus, MessageId, MessageMeta,
    QuotaUsage, SearchQuery, SieveScriptRecord, SpecialUse, StoredMessage,
};

/// Core async storage abstraction implemented by in-memory and PostgreSQL backends.
#[async_trait]
pub trait MailStore: Send + Sync + std::fmt::Debug {
    /// Subscribes to live mailbox mutation events for IMAP IDLE and JMAP state updates.
    fn subscribe(&self) -> broadcast::Receiver<StoreEvent>;

    /// Creates an account (with default mailboxes) if it does not already exist.
    async fn ensure_account(
        &self,
        email: &str,
        password: &str,
        quota_bytes: u64,
    ) -> StoreResult<()>;

    /// Verifies credentials for IMAP / POP3 / `ManageSieve` / JMAP authentication.
    async fn authenticate(&self, email: &str, password: &str) -> StoreResult<bool>;

    /// Lists all accounts currently registered in the store.
    async fn list_accounts(&self) -> StoreResult<Vec<String>>;

    /// Creates a new mailbox for an account.
    async fn create_mailbox(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<Mailbox>;

    /// Deletes a mailbox (INBOX cannot be deleted).
    async fn delete_mailbox(&self, account: &str, name: &str) -> StoreResult<()>;

    /// Renames a mailbox.
    async fn rename_mailbox(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()>;

    /// Fetches a mailbox by account and name (case-insensitive for INBOX).
    async fn get_mailbox(&self, account: &str, name: &str) -> StoreResult<Mailbox>;

    /// Fetches a mailbox by its UUID.
    async fn get_mailbox_by_id(&self, account: &str, mailbox_id: MailboxId)
        -> StoreResult<Mailbox>;

    /// Lists all mailboxes for an account.
    async fn list_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>>;

    /// Updates the IMAP subscription flag of a mailbox.
    async fn set_subscribed(&self, account: &str, name: &str, subscribed: bool) -> StoreResult<()>;

    /// Returns message/recent/unseen/UID/MODSEQ counters for a mailbox.
    async fn mailbox_status(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<MailboxStatus>;

    /// Appends a message to a mailbox, enforcing account quota and advancing UID & MODSEQ.
    async fn append_message(&self, req: AppendRequest) -> StoreResult<MessageMeta>;

    /// Lists all message metadata records in a mailbox ordered by UID ascending.
    async fn list_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Vec<MessageMeta>>;

    /// Lists message metadata records whose MODSEQ is strictly greater than `since_modseq`.
    async fn list_messages_since_modseq(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        since_modseq: u64,
    ) -> StoreResult<Vec<MessageMeta>>;

    /// Fetches a single message metadata record by UID.
    async fn get_message_meta(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<MessageMeta>;

    /// Fetches raw RFC 5322 bytes for a message by UID.
    async fn get_message_body(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<Bytes>;

    /// Fetches both metadata and raw body bytes for a message by UID.
    async fn get_message(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<StoredMessage>;

    /// Fetches both metadata and raw body bytes for a message by its UUID.
    async fn get_message_by_id(
        &self,
        account: &str,
        message_id: MessageId,
    ) -> StoreResult<StoredMessage>;

    /// Updates flags on one or more UIDs and returns the updated metadata records.
    async fn update_flags(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
        update: FlagUpdate,
    ) -> StoreResult<Vec<MessageMeta>>;

    /// Copies messages by UID into `dest_mailbox`, returning newly assigned UIDs.
    async fn copy_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>>;

    /// Moves messages by UID into `dest_mailbox`, returning newly assigned UIDs.
    async fn move_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>>;

    /// Permanently removes all messages marked with \Deleted and returns their UIDs.
    async fn expunge(&self, account: &str, mailbox_id: MailboxId) -> StoreResult<Vec<u32>>;

    /// Permanently removes only the specified UIDs if marked with \Deleted (UIDPLUS UID EXPUNGE).
    async fn expunge_uids(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
    ) -> StoreResult<Vec<u32>>;

    /// Searches messages in a mailbox matching query, returning matching UIDs.
    async fn search_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        query: &SearchQuery,
    ) -> StoreResult<Vec<u32>>;

    /// Returns current quota usage and limit for an account.
    async fn get_quota(&self, account: &str) -> StoreResult<QuotaUsage>;

    /// Updates the quota limit (in bytes) for an account.
    async fn set_quota(&self, account: &str, limit_bytes: u64) -> StoreResult<()>;

    /// Returns the currently active Sieve script for an account, if any.
    async fn get_active_sieve_script(
        &self,
        account: &str,
    ) -> StoreResult<Option<SieveScriptRecord>>;

    /// Stores or replaces a named Sieve script for an account.
    async fn put_sieve_script(&self, account: &str, name: &str, source: &str) -> StoreResult<()>;

    /// Lists all Sieve scripts for an account.
    async fn list_sieve_scripts(&self, account: &str) -> StoreResult<Vec<SieveScriptRecord>>;

    /// Sets the active Sieve script (or deactivates all if name is None).
    async fn set_active_sieve_script(&self, account: &str, name: Option<&str>) -> StoreResult<()>;

    /// Deletes a named Sieve script.
    async fn delete_sieve_script(&self, account: &str, name: &str) -> StoreResult<()>;
}
