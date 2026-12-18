#![forbid(unsafe_code)]
//! Built-in full-text email search engine powered by [`tantivy`].
//!
//! Modern Rust replacement for Dovecot Flatcurve / Apache Solr in Mailcow.
//! Indexes email headers, subject, sender, recipients, and body text per account & mailbox.

use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use dovecrate_store::{parse_headers, MailboxId, ParsedMime};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::{BooleanQuery, Occur, Query, QueryParser, TermQuery};
use tantivy::schema::{Field, IndexRecordOption, Schema, Value, INDEXED, STORED, STRING, TEXT};
use tantivy::{doc, Index, IndexReader, IndexWriter, ReloadPolicy, TantivyDocument, Term};
use thiserror::Error;
use uuid::Uuid;

/// Result alias for FTS operations.
pub type FtsResult<T> = Result<T, FtsError>;

/// Errors returned by [`FtsIndex`].
#[derive(Debug, Error)]
pub enum FtsError {
    #[error("tantivy error: {0}")]
    Tantivy(#[from] tantivy::TantivyError),

    #[error("tantivy directory error: {0}")]
    Directory(#[from] tantivy::directory::error::OpenDirectoryError),

    #[error("invalid query: {0}")]
    QueryParse(#[from] tantivy::query::QueryParserError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("index writer lock poisoned")]
    LockPoisoned,
}

/// Document payload to index into [`FtsIndex`].
#[derive(Debug, Clone)]
pub struct IndexedDocument {
    pub account: String,
    pub mailbox_id: MailboxId,
    pub uid: u32,
    pub message_id: String,
    pub subject: String,
    pub from: String,
    pub to: String,
    pub headers: String,
    pub body: String,
    pub attachments: String,
}

/// Full-text search query parameters.
#[derive(Debug, Clone)]
pub struct FtsQuery {
    pub account: String,
    pub mailbox_id: Option<MailboxId>,
    pub text: String,
    pub limit: usize,
}

impl FtsQuery {
    /// Creates a new scoped query with a default limit of 100 hits.
    pub fn new(account: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            account: account.into(),
            mailbox_id: None,
            text: text.into(),
            limit: 100,
        }
    }

    /// Restricts search results to a single mailbox.
    #[must_use]
    pub fn in_mailbox(mut self, mailbox_id: MailboxId) -> Self {
        self.mailbox_id = Some(mailbox_id);
        self
    }

    /// Sets the maximum number of hits returned.
    #[must_use]
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

/// Single search hit returned by [`FtsIndex::search`].
#[derive(Debug, Clone)]
pub struct FtsHit {
    pub account: String,
    pub mailbox_id: MailboxId,
    pub uid: u32,
    pub subject: String,
    pub from: String,
    pub score: f32,
}

#[derive(Debug, Clone, Copy)]
struct FtsFields {
    doc_key: Field,
    account: Field,
    mailbox_id: Field,
    uid: Field,
    message_id: Field,
    subject: Field,
    from: Field,
    to: Field,
    headers: Field,
    body: Field,
    attachments: Field,
}

fn build_schema() -> (Schema, FtsFields) {
    let mut builder = Schema::builder();
    let doc_key = builder.add_text_field("doc_key", STRING | STORED);
    let account = builder.add_text_field("account", STRING | STORED);
    let mailbox_id = builder.add_text_field("mailbox_id", STRING | STORED);
    let uid = builder.add_u64_field("uid", INDEXED | STORED);
    let message_id = builder.add_text_field("message_id", STRING | STORED);
    let subject = builder.add_text_field("subject", TEXT | STORED);
    let from = builder.add_text_field("from", TEXT | STORED);
    let to = builder.add_text_field("to", TEXT | STORED);
    let headers = builder.add_text_field("headers", TEXT);
    let body = builder.add_text_field("body", TEXT);
    let attachments = builder.add_text_field("attachments", TEXT);
    let schema = builder.build();
    let fields = FtsFields {
        doc_key,
        account,
        mailbox_id,
        uid,
        message_id,
        subject,
        from,
        to,
        headers,
        body,
        attachments,
    };
    (schema, fields)
}

fn make_doc_key(account: &str, mailbox_id: MailboxId, uid: u32) -> String {
    format!("{}:{}:{}", account.to_ascii_lowercase(), mailbox_id, uid)
}

/// Thread-safe Tantivy full-text search index for emails.
pub struct FtsIndex {
    index: Index,
    reader: IndexReader,
    writer: Mutex<IndexWriter>,
    fields: FtsFields,
}

impl fmt::Debug for FtsIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FtsIndex").finish_non_exhaustive()
    }
}

impl FtsIndex {
    /// Opens an in-memory Tantivy index (ideal for tests and ephemeral instances).
    pub fn open_in_ram() -> FtsResult<Self> {
        let (schema, fields) = build_schema();
        let index = Index::create_in_ram(schema);
        Self::from_index(index, fields)
    }

    /// Opens or creates a persistent Tantivy index on disk at `dir`.
    pub fn open_in_dir(dir: impl AsRef<Path>) -> FtsResult<Self> {
        std::fs::create_dir_all(dir.as_ref())?;
        let (schema, fields) = build_schema();
        let directory = MmapDirectory::open(dir.as_ref())?;
        let index = Index::open_or_create(directory, schema)?;
        Self::from_index(index, fields)
    }

    fn from_index(index: Index, fields: FtsFields) -> FtsResult<Self> {
        let writer = index.writer(50_000_000)?;
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        Ok(Self {
            index,
            reader,
            writer: Mutex::new(writer),
            fields,
        })
    }

    /// Indexes or replaces a structured [`IndexedDocument`] and commits.
    pub fn index_document(&self, document: &IndexedDocument) -> FtsResult<()> {
        let account_norm = document.account.trim().to_ascii_lowercase();
        let key = make_doc_key(&account_norm, document.mailbox_id, document.uid);

        let mut writer = self.writer.lock().map_err(|_| FtsError::LockPoisoned)?;
        writer.delete_term(Term::from_field_text(self.fields.doc_key, &key));
        writer.add_document(doc!(
            self.fields.doc_key => key,
            self.fields.account => account_norm,
            self.fields.mailbox_id => document.mailbox_id.to_string(),
            self.fields.uid => u64::from(document.uid),
            self.fields.message_id => document.message_id.clone(),
            self.fields.subject => document.subject.clone(),
            self.fields.from => document.from.clone(),
            self.fields.to => document.to.clone(),
            self.fields.headers => document.headers.clone(),
            self.fields.body => document.body.clone(),
            self.fields.attachments => document.attachments.clone(),
        ))?;
        writer.commit()?;
        drop(writer);
        self.reader.reload()?;
        Ok(())
    }

    /// Parses raw RFC 5322 message bytes and indexes them.
    pub fn index_raw_message(
        &self,
        account: &str,
        mailbox_id: MailboxId,
        uid: u32,
        raw: &[u8],
    ) -> FtsResult<()> {
        let parsed = parse_headers(raw);
        let mime = ParsedMime::parse(raw);
        let body = mime.searchable_text();
        let headers_flat = parsed
            .all
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n");

        let attachments = extract_searchable_attachments(raw);
        let doc = IndexedDocument {
            account: account.to_string(),
            mailbox_id,
            uid,
            message_id: parsed.message_id.unwrap_or_default(),
            subject: parsed.subject,
            from: parsed.from,
            to: parsed.to.join(", "),
            headers: headers_flat,
            body,
            attachments,
        };
        self.index_document(&doc)
    }

    /// Removes a single message from the index.
    pub fn delete_message(&self, account: &str, mailbox_id: MailboxId, uid: u32) -> FtsResult<()> {
        let key = make_doc_key(account, mailbox_id, uid);
        let mut writer = self.writer.lock().map_err(|_| FtsError::LockPoisoned)?;
        writer.delete_term(Term::from_field_text(self.fields.doc_key, &key));
        writer.commit()?;
        drop(writer);
        self.reader.reload()?;
        Ok(())
    }

    /// Returns the total number of searchable documents currently in the Tantivy index.
    #[must_use]
    pub fn num_docs(&self) -> u64 {
        self.reader.searcher().num_docs()
    }

    /// Removes all indexed documents for a mailbox.
    pub fn delete_mailbox(&self, mailbox_id: MailboxId) -> FtsResult<()> {
        let mut writer = self.writer.lock().map_err(|_| FtsError::LockPoisoned)?;
        writer.delete_term(Term::from_field_text(
            self.fields.mailbox_id,
            &mailbox_id.to_string(),
        ));
        writer.commit()?;
        drop(writer);
        self.reader.reload()?;
        Ok(())
    }

    /// Executes a scoped full-text search query across subject, from, to, headers, and body.
    pub fn search(&self, query: &FtsQuery) -> FtsResult<Vec<FtsHit>> {
        if query.text.trim().is_empty() || query.limit == 0 {
            return Ok(Vec::new());
        }

        let searcher = self.reader.searcher();
        let parser = QueryParser::for_index(
            &self.index,
            vec![
                self.fields.subject,
                self.fields.from,
                self.fields.to,
                self.fields.headers,
                self.fields.body,
                self.fields.attachments,
            ],
        );

        let text_query = parser.parse_query(query.text.trim())?;
        let account_norm = query.account.trim().to_ascii_lowercase();
        let account_filter = TermQuery::new(
            Term::from_field_text(self.fields.account, &account_norm),
            IndexRecordOption::Basic,
        );

        let mut clauses: Vec<(Occur, Box<dyn Query>)> = vec![
            (Occur::Must, Box::new(account_filter)),
            (Occur::Must, text_query),
        ];

        if let Some(mb_id) = query.mailbox_id {
            let mb_filter = TermQuery::new(
                Term::from_field_text(self.fields.mailbox_id, &mb_id.to_string()),
                IndexRecordOption::Basic,
            );
            clauses.push((Occur::Must, Box::new(mb_filter)));
        }

        let combined = BooleanQuery::new(clauses);
        let top_docs = searcher.search(&combined, &TopDocs::with_limit(query.limit))?;

        let mut hits = Vec::with_capacity(top_docs.len());
        for (score, doc_addr) in top_docs {
            let doc: TantivyDocument = searcher.doc(doc_addr)?;
            let account = doc
                .get_first(self.fields.account)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let mailbox_id = doc
                .get_first(self.fields.mailbox_id)
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
                .unwrap_or_else(Uuid::nil);
            let uid = doc
                .get_first(self.fields.uid)
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let subject = doc
                .get_first(self.fields.subject)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let from = doc
                .get_first(self.fields.from)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            hits.push(FtsHit {
                account,
                mailbox_id,
                uid,
                subject,
                from,
                score,
            });
        }

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts_index_search_scope_and_delete() {
        let fts = FtsIndex::open_in_ram().unwrap();
        let inbox_id = Uuid::new_v4();
        let archive_id = Uuid::new_v4();

        fts.index_raw_message(
            "alice@example.com",
            inbox_id,
            1,
            b"From: billing@acme.test\r\nTo: alice@example.com\r\nSubject: Invoice #402\r\n\r\nPlease pay your Rust hosting invoice.",
        )
        .unwrap();

        fts.index_raw_message(
            "alice@example.com",
            archive_id,
            2,
            b"From: team@mailox.dev\r\nTo: alice@example.com\r\nSubject: Release Notes\r\n\r\nTantivy full-text search is live.",
        )
        .unwrap();

        fts.index_raw_message(
            "bob@example.com",
            inbox_id,
            1,
            b"From: billing@acme.test\r\nTo: bob@example.com\r\nSubject: Invoice #999\r\n\r\nBob private invoice.",
        )
        .unwrap();

        // Account isolation: Alice only sees her own invoice
        let hits = fts
            .search(&FtsQuery::new("alice@example.com", "invoice"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].uid, 1);
        assert_eq!(hits[0].mailbox_id, inbox_id);

        // Mailbox filter
        let hits = fts
            .search(&FtsQuery::new("alice@example.com", "tantivy").in_mailbox(archive_id))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].uid, 2);

        // Delete removes message from search results
        fts.delete_message("alice@example.com", inbox_id, 1)
            .unwrap();
        let hits = fts
            .search(&FtsQuery::new("alice@example.com", "invoice"))
            .unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn fts_persistent_directory_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mb = Uuid::new_v4();
        {
            let fts = FtsIndex::open_in_dir(dir.path()).unwrap();
            fts.index_raw_message(
                "alice@example.com",
                mb,
                42,
                b"From: ops@example.com\r\nSubject: Persistent Index\r\n\r\nSurvives restart cleanly.",
            )
            .unwrap();
        }
        let reopened = FtsIndex::open_in_dir(dir.path()).unwrap();
        let hits = reopened
            .search(&FtsQuery::new("alice@example.com", "survives"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].uid, 42);
    }
}

/// Extracts searchable attachment filenames and UTF-8 text from MIME attachments
/// (text/*, application/json, application/xml, message/rfc822, .csv/.md/.txt/.html).
fn extract_searchable_attachments(raw: &[u8]) -> String {
    use mail_parser::{MessageParser, MimeHeaders};

    let Some(msg) = MessageParser::default().parse(raw) else {
        return String::new();
    };
    let mut chunks = Vec::new();
    for att in msg.attachments() {
        let filename = att.attachment_name().unwrap_or_default();
        if !filename.is_empty() {
            chunks.push(filename.to_string());
        }
        let ctype = att
            .content_type()
            .map(|ct| {
                let sub = ct.subtype().unwrap_or_default();
                format!("{}/{}", ct.ctype(), sub).to_ascii_lowercase()
            })
            .unwrap_or_default();
        let is_text_like = ctype.starts_with("text/")
            || matches!(
                ctype.as_str(),
                "application/json" | "application/xml" | "application/csv" | "message/rfc822"
            )
            || Path::new(filename).extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("txt")
                    || ext.eq_ignore_ascii_case("csv")
                    || ext.eq_ignore_ascii_case("md")
                    || ext.eq_ignore_ascii_case("json")
                    || ext.eq_ignore_ascii_case("xml")
            });
        if is_text_like {
            let bytes = att.contents();
            // Cap indexed attachment text at 256 KiB per attachment for bounded memory.
            let slice = &bytes[..bytes.len().min(256 * 1024)];
            if let Ok(text) = std::str::from_utf8(slice) {
                chunks.push(text.to_string());
            }
        }
    }
    chunks.join("\n")
}

#[cfg(test)]
mod phase3_fts_tests {
    use super::*;

    #[test]
    fn fts_indexes_attachment_filenames_and_text_content() {
        let idx = FtsIndex::open_in_ram().unwrap();
        let mb = Uuid::new_v4();
        let raw = concat!(
            "From: finance@example.com\r\n",
            "To: alice@example.com\r\n",
            "Subject: Monthly Report\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n",
            "--B1\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "Please see attached.\r\n",
            "--B1\r\n",
            "Content-Type: text/csv; name=\"q4_revenue.csv\"\r\n",
            "Content-Disposition: attachment; filename=\"q4_revenue.csv\"\r\n\r\n",
            "region,amount\r\n",
            "dhaka,987654\r\n",
            "--B1--\r\n"
        );
        idx.index_raw_message("alice@example.com", mb, 7, raw.as_bytes())
            .unwrap();

        let by_name = idx
            .search(&FtsQuery::new("alice@example.com", "q4_revenue"))
            .unwrap();
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].uid, 7);

        let by_content = idx
            .search(&FtsQuery::new("alice@example.com", "987654"))
            .unwrap();
        assert_eq!(by_content.len(), 1);
        assert_eq!(by_content[0].uid, 7);
    }
}
