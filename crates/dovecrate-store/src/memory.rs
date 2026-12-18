use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::blob::{BlobStore, MemoryBlobStore};
use crate::error::{StoreError, StoreResult};
use crate::headers::{extract_body_text, parse_headers};
use crate::store::MailStore;
use crate::types::{
    AppendRequest, Flag, FlagOperation, FlagUpdate, Mailbox, MailboxId, MailboxStatus, MessageMeta,
    QuotaUsage, SearchQuery, SieveScriptRecord, SpecialUse, StoredMessage,
};

/// Default mailbox quota: 1 GiB.
pub const DEFAULT_QUOTA_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug)]
struct AccountState {
    password: String,
    quota_limit_bytes: u64,
    used_bytes: u64,
    message_count: u64,
    mailboxes: HashMap<MailboxId, Mailbox>,
    mailbox_by_name: HashMap<String, MailboxId>,
    messages: HashMap<MailboxId, BTreeMap<u32, MessageMeta>>,
    sieve_scripts: BTreeMap<String, SieveScriptRecord>,
}

impl AccountState {
    fn new(email: &str, password: &str, quota_limit_bytes: u64) -> Self {
        let mut state = Self {
            password: password.to_string(),
            quota_limit_bytes,
            used_bytes: 0,
            message_count: 0,
            mailboxes: HashMap::new(),
            mailbox_by_name: HashMap::new(),
            messages: HashMap::new(),
            sieve_scripts: BTreeMap::new(),
        };

        let defaults = [
            ("INBOX", Some(SpecialUse::Inbox)),
            ("Sent", Some(SpecialUse::Sent)),
            ("Drafts", Some(SpecialUse::Drafts)),
            ("Trash", Some(SpecialUse::Trash)),
            ("Junk", Some(SpecialUse::Junk)),
            ("Archive", Some(SpecialUse::Archive)),
        ];

        for (idx, (name, special_use)) in defaults.into_iter().enumerate() {
            let id = Uuid::new_v4();
            let mailbox = Mailbox {
                id,
                account: email.to_string(),
                name: name.to_string(),
                special_use,
                uid_validity: 1000 + (idx as u32),
                next_uid: 1,
                highest_modseq: 1,
                subscribed: true,
                created_at: Utc::now(),
            };
            state
                .mailbox_by_name
                .insert(normalize_mailbox_name(name), id);
            state.mailboxes.insert(id, mailbox);
            state.messages.insert(id, BTreeMap::new());
        }

        state
    }
}

fn normalize_account(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

fn normalize_mailbox_name(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        name.trim().to_string()
    }
}

/// Thread-safe in-memory metadata store paired with any [`BlobStore`]
/// (e.g. [`MemoryBlobStore`] for tests or [`crate::FsBlobStore`] for persistent bodies).
#[derive(Debug, Clone)]
pub struct InMemoryMailStore<B: BlobStore = MemoryBlobStore> {
    accounts: Arc<RwLock<HashMap<String, AccountState>>>,
    blobs: Arc<B>,
}

impl InMemoryMailStore<MemoryBlobStore> {
    /// Creates an in-memory store backed by [`MemoryBlobStore`].
    pub fn new() -> Self {
        Self::with_blob_store(MemoryBlobStore::new())
    }
}

impl Default for InMemoryMailStore<MemoryBlobStore> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B: BlobStore> InMemoryMailStore<B> {
    /// Creates a store backed by the provided [`BlobStore`].
    pub fn with_blob_store(blobs: B) -> Self {
        Self {
            accounts: Arc::new(RwLock::new(HashMap::new())),
            blobs: Arc::new(blobs),
        }
    }

    /// Returns a reference to the underlying blob store.
    pub fn blob_store(&self) -> &B {
        &self.blobs
    }
}

#[async_trait]
impl<B: BlobStore + 'static> MailStore for InMemoryMailStore<B> {
    async fn ensure_account(
        &self,
        email: &str,
        password: &str,
        quota_bytes: u64,
    ) -> StoreResult<()> {
        let key = normalize_account(email);
        let mut accounts = self.accounts.write().await;
        accounts
            .entry(key.clone())
            .or_insert_with(|| AccountState::new(&key, password, quota_bytes));
        Ok(())
    }

    async fn authenticate(&self, email: &str, password: &str) -> StoreResult<bool> {
        let key = normalize_account(email);
        let accounts = self.accounts.read().await;
        Ok(accounts
            .get(&key)
            .is_some_and(|acc| acc.password == password))
    }

    async fn list_accounts(&self) -> StoreResult<Vec<String>> {
        let accounts = self.accounts.read().await;
        let mut list: Vec<String> = accounts.keys().cloned().collect();
        list.sort();
        Ok(list)
    }

    async fn create_mailbox(
        &self,
        account: &str,
        name: &str,
        special_use: Option<SpecialUse>,
    ) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        if norm_name.is_empty() {
            return Err(StoreError::InvalidArgument(
                "mailbox name cannot be empty".into(),
            ));
        }

        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        if acc.mailbox_by_name.contains_key(&norm_name) {
            return Err(StoreError::MailboxAlreadyExists(norm_name));
        }

        let id = Uuid::new_v4();
        let uid_validity =
            (Utc::now().timestamp().max(1) as u32) ^ (acc.mailboxes.len() as u32 + 1);
        let mailbox = Mailbox {
            id,
            account: key,
            name: norm_name.clone(),
            special_use,
            uid_validity,
            next_uid: 1,
            highest_modseq: 1,
            subscribed: true,
            created_at: Utc::now(),
        };

        acc.mailbox_by_name.insert(norm_name, id);
        acc.mailboxes.insert(id, mailbox.clone());
        acc.messages.insert(id, BTreeMap::new());
        Ok(mailbox)
    }

    async fn delete_mailbox(&self, account: &str, name: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        if norm_name == "INBOX" {
            return Err(StoreError::ProtectedMailbox("INBOX".into()));
        }

        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        let id = acc
            .mailbox_by_name
            .remove(&norm_name)
            .ok_or(StoreError::MailboxNotFound(norm_name))?;
        acc.mailboxes.remove(&id);
        if let Some(msgs) = acc.messages.remove(&id) {
            for msg in msgs.values() {
                acc.used_bytes = acc.used_bytes.saturating_sub(msg.size);
                acc.message_count = acc.message_count.saturating_sub(1);
            }
        }
        Ok(())
    }

    async fn rename_mailbox(
        &self,
        account: &str,
        old_name: &str,
        new_name: &str,
    ) -> StoreResult<()> {
        let key = normalize_account(account);
        let old_norm = normalize_mailbox_name(old_name);
        let new_norm = normalize_mailbox_name(new_name);
        if old_norm == "INBOX" {
            return Err(StoreError::ProtectedMailbox("INBOX".into()));
        }
        if new_norm.is_empty() {
            return Err(StoreError::InvalidArgument(
                "new mailbox name cannot be empty".into(),
            ));
        }

        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        if acc.mailbox_by_name.contains_key(&new_norm) {
            return Err(StoreError::MailboxAlreadyExists(new_norm));
        }

        let id = acc
            .mailbox_by_name
            .remove(&old_norm)
            .ok_or(StoreError::MailboxNotFound(old_norm))?;
        acc.mailbox_by_name.insert(new_norm.clone(), id);
        if let Some(mb) = acc.mailboxes.get_mut(&id) {
            mb.name = new_norm;
        }
        Ok(())
    }

    async fn get_mailbox(&self, account: &str, name: &str) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let id = acc
            .mailbox_by_name
            .get(&norm_name)
            .ok_or(StoreError::MailboxNotFound(norm_name))?;
        acc.mailboxes
            .get(id)
            .cloned()
            .ok_or_else(|| StoreError::MailboxNotFound(id.to_string()))
    }

    async fn get_mailbox_by_id(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Mailbox> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        acc.mailboxes
            .get(&mailbox_id)
            .cloned()
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))
    }

    async fn list_mailboxes(&self, account: &str) -> StoreResult<Vec<Mailbox>> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let mut list: Vec<Mailbox> = acc.mailboxes.values().cloned().collect();
        list.sort_by(|a, b| {
            if a.name == "INBOX" {
                std::cmp::Ordering::Less
            } else if b.name == "INBOX" {
                std::cmp::Ordering::Greater
            } else {
                a.name.cmp(&b.name)
            }
        });
        Ok(list)
    }

    async fn set_subscribed(&self, account: &str, name: &str, subscribed: bool) -> StoreResult<()> {
        let key = normalize_account(account);
        let norm_name = normalize_mailbox_name(name);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let id = *acc
            .mailbox_by_name
            .get(&norm_name)
            .ok_or(StoreError::MailboxNotFound(norm_name))?;
        if let Some(mb) = acc.mailboxes.get_mut(&id) {
            mb.subscribed = subscribed;
        }
        Ok(())
    }

    async fn mailbox_status(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<MailboxStatus> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let mb = acc
            .mailboxes
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let messages = msgs.len() as u32;
        let recent = msgs
            .values()
            .filter(|m| m.flags.contains(&Flag::Recent))
            .count() as u32;
        let unseen = msgs
            .values()
            .filter(|m| !m.flags.contains(&Flag::Seen))
            .count() as u32;

        Ok(MailboxStatus {
            messages,
            recent,
            unseen,
            uid_validity: mb.uid_validity,
            uid_next: mb.next_uid,
            highest_modseq: mb.highest_modseq,
        })
    }

    async fn append_message(&self, req: AppendRequest) -> StoreResult<MessageMeta> {
        let key = normalize_account(&req.account);
        let norm_mb = normalize_mailbox_name(&req.mailbox);
        let size = req.raw.len() as u64;

        {
            let accounts = self.accounts.read().await;
            let acc = accounts
                .get(&key)
                .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
            if !acc.mailbox_by_name.contains_key(&norm_mb) {
                return Err(StoreError::MailboxNotFound(norm_mb));
            }
            if acc.used_bytes.saturating_add(size) > acc.quota_limit_bytes {
                return Err(StoreError::QuotaExceeded {
                    used: acc.used_bytes,
                    incoming: size,
                    limit: acc.quota_limit_bytes,
                });
            }
        }

        let headers = parse_headers(&req.raw);
        let blob_id = self.blobs.put(req.raw).await?;

        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        if acc.used_bytes.saturating_add(size) > acc.quota_limit_bytes {
            return Err(StoreError::QuotaExceeded {
                used: acc.used_bytes,
                incoming: size,
                limit: acc.quota_limit_bytes,
            });
        }

        let mb_id = *acc
            .mailbox_by_name
            .get(&norm_mb)
            .ok_or(StoreError::MailboxNotFound(norm_mb))?;
        let mb = acc
            .mailboxes
            .get_mut(&mb_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mb_id.to_string()))?;

        let uid = mb.next_uid;
        mb.next_uid = mb.next_uid.saturating_add(1);
        mb.highest_modseq = mb.highest_modseq.saturating_add(1);
        let modseq = mb.highest_modseq;

        let meta = MessageMeta {
            id: Uuid::new_v4(),
            account: key,
            mailbox_id: mb_id,
            uid,
            modseq,
            blob_id,
            size,
            internal_date: req.internal_date.unwrap_or_else(Utc::now),
            flags: req.flags,
            headers,
        };

        acc.messages
            .entry(mb_id)
            .or_default()
            .insert(uid, meta.clone());
        acc.used_bytes = acc.used_bytes.saturating_add(size);
        acc.message_count = acc.message_count.saturating_add(1);

        Ok(meta)
    }

    async fn list_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        Ok(msgs.values().cloned().collect())
    }

    async fn get_message_meta(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<MessageMeta> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let msgs = acc
            .messages
            .get(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        msgs.get(&uid)
            .cloned()
            .ok_or(StoreError::MessageNotFound(uid))
    }

    async fn get_message_body(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<Bytes> {
        let meta = self.get_message_meta(account, mailbox_id, uid).await?;
        self.blobs.get(&meta.blob_id).await
    }

    async fn get_message(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
    ) -> StoreResult<StoredMessage> {
        let meta = self.get_message_meta(account, mailbox_id, uid).await?;
        let body = self.blobs.get(&meta.blob_id).await?;
        Ok(StoredMessage { meta, body })
    }

    async fn update_flags(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uids: &[u32],
        update: FlagUpdate,
    ) -> StoreResult<Vec<MessageMeta>> {
        let key = normalize_account(account);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let mb = acc
            .mailboxes
            .get_mut(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;
        let msgs = acc
            .messages
            .get_mut(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let mut updated = Vec::new();
        for &uid in uids {
            if let Some(msg) = msgs.get_mut(&uid) {
                match update.operation {
                    FlagOperation::Set => msg.flags.clone_from(&update.flags),
                    FlagOperation::Add => {
                        for flag in &update.flags {
                            msg.flags.insert(flag.clone());
                        }
                    }
                    FlagOperation::Remove => {
                        for flag in &update.flags {
                            msg.flags.remove(flag);
                        }
                    }
                }
                mb.highest_modseq = mb.highest_modseq.saturating_add(1);
                msg.modseq = mb.highest_modseq;
                updated.push(msg.clone());
            }
        }
        Ok(updated)
    }

    async fn copy_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let dest_norm = normalize_mailbox_name(dest_mailbox);

        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let dest_id = *acc
            .mailbox_by_name
            .get(&dest_norm)
            .ok_or(StoreError::MailboxNotFound(dest_norm))?;

        let sources: Vec<MessageMeta> = {
            let src_msgs = acc
                .messages
                .get(&src_mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(src_mailbox_id.to_string()))?;
            uids.iter()
                .filter_map(|uid| src_msgs.get(uid).cloned())
                .collect()
        };

        let incoming_bytes: u64 = sources.iter().map(|m| m.size).sum();
        if acc.used_bytes.saturating_add(incoming_bytes) > acc.quota_limit_bytes {
            return Err(StoreError::QuotaExceeded {
                used: acc.used_bytes,
                incoming: incoming_bytes,
                limit: acc.quota_limit_bytes,
            });
        }

        let mut new_uids = Vec::with_capacity(sources.len());
        for mut meta in sources {
            let dest_mb = acc
                .mailboxes
                .get_mut(&dest_id)
                .ok_or_else(|| StoreError::MailboxNotFound(dest_id.to_string()))?;
            let uid = dest_mb.next_uid;
            dest_mb.next_uid = dest_mb.next_uid.saturating_add(1);
            dest_mb.highest_modseq = dest_mb.highest_modseq.saturating_add(1);
            meta.id = Uuid::new_v4();
            meta.mailbox_id = dest_id;
            meta.uid = uid;
            meta.modseq = dest_mb.highest_modseq;

            acc.used_bytes = acc.used_bytes.saturating_add(meta.size);
            acc.message_count = acc.message_count.saturating_add(1);
            acc.messages.entry(dest_id).or_default().insert(uid, meta);
            new_uids.push(uid);
        }

        Ok(new_uids)
    }

    async fn move_messages(
        &self,
        account: &str,
        src_mailbox_id: MailboxId,
        uids: &[u32],
        dest_mailbox: &str,
    ) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let dest_norm = normalize_mailbox_name(dest_mailbox);

        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let dest_id = *acc
            .mailbox_by_name
            .get(&dest_norm)
            .ok_or(StoreError::MailboxNotFound(dest_norm))?;

        let mut moved = Vec::new();
        {
            let src_msgs = acc
                .messages
                .get_mut(&src_mailbox_id)
                .ok_or_else(|| StoreError::MailboxNotFound(src_mailbox_id.to_string()))?;
            for &uid in uids {
                if let Some(meta) = src_msgs.remove(&uid) {
                    moved.push(meta);
                }
            }
        }

        let mut new_uids = Vec::with_capacity(moved.len());
        for mut meta in moved {
            let dest_mb = acc
                .mailboxes
                .get_mut(&dest_id)
                .ok_or_else(|| StoreError::MailboxNotFound(dest_id.to_string()))?;
            let uid = dest_mb.next_uid;
            dest_mb.next_uid = dest_mb.next_uid.saturating_add(1);
            dest_mb.highest_modseq = dest_mb.highest_modseq.saturating_add(1);
            meta.mailbox_id = dest_id;
            meta.uid = uid;
            meta.modseq = dest_mb.highest_modseq;
            acc.messages.entry(dest_id).or_default().insert(uid, meta);
            new_uids.push(uid);
        }

        Ok(new_uids)
    }

    async fn expunge(&self, account: &str, mailbox_id: MailboxId) -> StoreResult<Vec<u32>> {
        let key = normalize_account(account);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let msgs = acc
            .messages
            .get_mut(&mailbox_id)
            .ok_or_else(|| StoreError::MailboxNotFound(mailbox_id.to_string()))?;

        let to_delete: Vec<u32> = msgs
            .iter()
            .filter(|(_, m)| m.flags.contains(&Flag::Deleted))
            .map(|(&uid, _)| uid)
            .collect();

        for &uid in &to_delete {
            if let Some(removed) = msgs.remove(&uid) {
                acc.used_bytes = acc.used_bytes.saturating_sub(removed.size);
                acc.message_count = acc.message_count.saturating_sub(1);
            }
        }

        if !to_delete.is_empty() {
            if let Some(mb) = acc.mailboxes.get_mut(&mailbox_id) {
                mb.highest_modseq = mb.highest_modseq.saturating_add(1);
            }
        }

        Ok(to_delete)
    }

    async fn search_messages(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        query: &SearchQuery,
    ) -> StoreResult<Vec<u32>> {
        let metas = self.list_messages(account, mailbox_id).await?;
        let mut matched = Vec::new();

        for meta in metas {
            if let Some(seen) = query.seen {
                if meta.flags.contains(&Flag::Seen) != seen {
                    continue;
                }
            }
            if let Some(flagged) = query.flagged {
                if meta.flags.contains(&Flag::Flagged) != flagged {
                    continue;
                }
            }
            if let Some(deleted) = query.deleted {
                if meta.flags.contains(&Flag::Deleted) != deleted {
                    continue;
                }
            }
            if let Some(ref from_q) = query.from_contains {
                if !meta
                    .headers
                    .from
                    .to_ascii_lowercase()
                    .contains(&from_q.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if let Some(ref to_q) = query.to_contains {
                let needle = to_q.to_ascii_lowercase();
                if !meta
                    .headers
                    .to
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(&needle))
                {
                    continue;
                }
            }
            if let Some(ref subj_q) = query.subject_contains {
                if !meta
                    .headers
                    .subject
                    .to_ascii_lowercase()
                    .contains(&subj_q.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if query.body_contains.is_some() || query.text_contains.is_some() {
                let raw = self.blobs.get(&meta.blob_id).await?;
                if let Some(ref body_q) = query.body_contains {
                    let body = extract_body_text(&raw).to_ascii_lowercase();
                    if !body.contains(&body_q.to_ascii_lowercase()) {
                        continue;
                    }
                }
                if let Some(ref text_q) = query.text_contains {
                    let all_text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
                    if !all_text.contains(&text_q.to_ascii_lowercase()) {
                        continue;
                    }
                }
            }

            matched.push(meta.uid);
        }

        Ok(matched)
    }

    async fn get_quota(&self, account: &str) -> StoreResult<QuotaUsage> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        Ok(QuotaUsage {
            used_bytes: acc.used_bytes,
            limit_bytes: acc.quota_limit_bytes,
            message_count: acc.message_count,
        })
    }

    async fn set_quota(&self, account: &str, limit_bytes: u64) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        acc.quota_limit_bytes = limit_bytes;
        Ok(())
    }

    async fn get_active_sieve_script(
        &self,
        account: &str,
    ) -> StoreResult<Option<SieveScriptRecord>> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        Ok(acc.sieve_scripts.values().find(|s| s.active).cloned())
    }

    async fn put_sieve_script(&self, account: &str, name: &str, source: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        let was_active = acc
            .sieve_scripts
            .get(name)
            .is_some_and(|existing| existing.active);
        acc.sieve_scripts.insert(
            name.to_string(),
            SieveScriptRecord {
                name: name.to_string(),
                source: source.to_string(),
                active: was_active,
                updated_at: Utc::now(),
            },
        );
        Ok(())
    }

    async fn list_sieve_scripts(&self, account: &str) -> StoreResult<Vec<SieveScriptRecord>> {
        let key = normalize_account(account);
        let accounts = self.accounts.read().await;
        let acc = accounts
            .get(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        Ok(acc.sieve_scripts.values().cloned().collect())
    }

    async fn set_active_sieve_script(&self, account: &str, name: Option<&str>) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;

        if let Some(target) = name {
            if !acc.sieve_scripts.contains_key(target) {
                return Err(StoreError::SieveScriptNotFound(target.to_string()));
            }
        }

        for script in acc.sieve_scripts.values_mut() {
            script.active = name.is_some_and(|target| script.name == target);
        }
        Ok(())
    }

    async fn delete_sieve_script(&self, account: &str, name: &str) -> StoreResult<()> {
        let key = normalize_account(account);
        let mut accounts = self.accounts.write().await;
        let acc = accounts
            .get_mut(&key)
            .ok_or_else(|| StoreError::AccountNotFound(key.clone()))?;
        acc.sieve_scripts
            .remove(name)
            .ok_or_else(|| StoreError::SieveScriptNotFound(name.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::blob::FsBlobStore;

    #[tokio::test]
    async fn fs_blob_store_roundtrip_and_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::open(dir.path()).await.unwrap();

        let payload = Bytes::from_static(b"From: a@example.com\r\nSubject: Hi\r\n\r\nHello!");
        let id1 = store.put(payload.clone()).await.unwrap();
        let id2 = store.put(payload.clone()).await.unwrap();
        assert_eq!(id1, id2);
        assert!(store.exists(&id1).await.unwrap());
        assert_eq!(store.get(&id1).await.unwrap(), payload);

        store.delete(&id1).await.unwrap();
        assert!(!store.exists(&id1).await.unwrap());
    }

    #[tokio::test]
    async fn mail_store_lifecycle_uid_modseq_quota_and_expunge() {
        let store = InMemoryMailStore::new();
        store
            .ensure_account("alice@example.com", "secret", 1024)
            .await
            .unwrap();
        assert!(store
            .authenticate("alice@example.com", "secret")
            .await
            .unwrap());
        assert!(!store
            .authenticate("alice@example.com", "wrong")
            .await
            .unwrap());

        let inbox = store
            .get_mailbox("alice@example.com", "INBOX")
            .await
            .unwrap();
        let raw = Bytes::from_static(
            b"From: bob@example.com\r\nTo: alice@example.com\r\nSubject: Quarterly Report\r\n\r\nNumbers look great.",
        );

        let m1 = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: raw.clone(),
                flags: BTreeSet::from([Flag::Recent]),
                internal_date: None,
            })
            .await
            .unwrap();
        assert_eq!(m1.uid, 1);
        assert_eq!(m1.headers.subject, "Quarterly Report");

        let huge = Bytes::from(vec![b'x'; 2048]);
        let err = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: huge,
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::QuotaExceeded { .. }));

        let updated = store
            .update_flags(
                "alice@example.com",
                inbox.id,
                &[m1.uid],
                FlagUpdate {
                    operation: FlagOperation::Add,
                    flags: BTreeSet::from([Flag::Seen, Flag::Deleted]),
                },
            )
            .await
            .unwrap();
        assert!(updated[0].modseq > m1.modseq);
        assert!(updated[0].flags.contains(&Flag::Seen));

        let copied = store
            .copy_messages("alice@example.com", inbox.id, &[m1.uid], "Archive")
            .await
            .unwrap();
        assert_eq!(copied, vec![1]);

        let expunged = store.expunge("alice@example.com", inbox.id).await.unwrap();
        assert_eq!(expunged, vec![1]);
        assert!(store
            .list_messages("alice@example.com", inbox.id)
            .await
            .unwrap()
            .is_empty());
    }
}
