//! Async RFC 2033 LMTP (Local Mail Transfer Protocol) delivery server.
//!
//! Receives locally-destined messages from `mxwire` or Postfix, evaluates each
//! recipient's active Sieve script, enforces storage quotas, persists messages in
//! [`MailStore`], and indexes them into [`FtsIndex`].

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use dovecrate_fts::FtsIndex;
use dovecrate_sieve::{evaluate, parse_script, SieveAction, SieveMessage};
use dovecrate_store::{AppendRequest, Flag, MailStore, StoreError};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

/// Configuration for [`LmtpServer`].
#[derive(Debug, Clone)]
pub struct LmtpConfig {
    pub bind_addr: SocketAddr,
    pub hostname: String,
    pub max_message_size: usize,
}

impl Default for LmtpConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 2424)),
            hostname: "localhost".into(),
            max_message_size: 50 * 1024 * 1024, // 50 MiB
        }
    }
}

/// Async RFC 2033 LMTP delivery server.
#[derive(Debug)]
pub struct LmtpServer<S: MailStore> {
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    config: LmtpConfig,
}

impl<S: MailStore + 'static> LmtpServer<S> {
    pub fn new(store: Arc<S>, fts: Option<Arc<FtsIndex>>, config: LmtpConfig) -> Self {
        Self { store, fts, config }
    }

    /// Runs the LMTP accept loop on the bound listener.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        info!(addr = %listener.local_addr()?, "LMTP server listening");
        loop {
            let (stream, peer) = listener.accept().await?;
            let store = Arc::clone(&self.store);
            let fts = self.fts.clone();
            let config = self.config.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_lmtp_session(stream, store, fts, &config).await {
                    warn!(%peer, error = %err, "LMTP session error");
                }
            });
        }
    }
}

/// Outcome of delivering a single message to a single recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientDeliveryResult {
    pub recipient: String,
    pub smtp_code: u16,
    pub enhanced_code: &'static str,
    pub message: String,
}

/// Delivers a raw RFC 5322 message to a single recipient through the Sieve -> Store -> FTS pipeline.
pub async fn deliver_to_recipient<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    recipient: &str,
    raw: Bytes,
) -> RecipientDeliveryResult {
    // Determine target actions via active Sieve script (if any)
    let actions = match store.get_active_sieve_script(recipient).await {
        Ok(Some(record)) => match parse_script(&record.source) {
            Ok(script) => {
                let sieve_msg = SieveMessage::from_raw(&raw);
                evaluate(&script, &sieve_msg)
            }
            Err(err) => {
                warn!(recipient, error = %err, "Invalid active Sieve script; falling back to INBOX");
                vec![SieveAction::Keep]
            }
        },
        Ok(None) => vec![SieveAction::Keep],
        Err(StoreError::AccountNotFound(_)) => {
            return RecipientDeliveryResult {
                recipient: recipient.to_string(),
                smtp_code: 550,
                enhanced_code: "5.1.1",
                message: format!("User unknown: {recipient}"),
            };
        }
        Err(err) => {
            return RecipientDeliveryResult {
                recipient: recipient.to_string(),
                smtp_code: 451,
                enhanced_code: "4.3.0",
                message: format!("Temporary storage error: {err}"),
            };
        }
    };

    let mut delivered_folders: Vec<String> = Vec::new();
    for action in actions {
        match action {
            SieveAction::Discard => {
                return RecipientDeliveryResult {
                    recipient: recipient.to_string(),
                    smtp_code: 250,
                    enhanced_code: "2.1.5",
                    message: "Discarded by Sieve rule".into(),
                };
            }
            SieveAction::Reject(reason) => {
                return RecipientDeliveryResult {
                    recipient: recipient.to_string(),
                    smtp_code: 550,
                    enhanced_code: "5.7.1",
                    message: format!("Rejected by Sieve: {reason}"),
                };
            }
            SieveAction::Keep => {
                if !delivered_folders.iter().any(|f| f == "INBOX") {
                    delivered_folders.push("INBOX".into());
                }
            }
            SieveAction::FileInto(folder) => {
                // Auto-create folder if Sieve targets a new mailbox
                if store.get_mailbox(recipient, &folder).await.is_err() {
                    let _ = store.create_mailbox(recipient, &folder, None).await;
                }
                if !delivered_folders.contains(&folder) {
                    delivered_folders.push(folder);
                }
            }
            SieveAction::Redirect(target) => {
                debug!(
                    recipient,
                    target, "Sieve redirect recorded (handled by MTA relay)"
                );
            }
            SieveAction::Vacation(params) => {
                debug!(recipient, subject = ?params.subject, "Sieve vacation auto-reply recorded");
            }
        }
    }

    if delivered_folders.is_empty() {
        return RecipientDeliveryResult {
            recipient: recipient.to_string(),
            smtp_code: 250,
            enhanced_code: "2.1.5",
            message: "Processed by Sieve".into(),
        };
    }

    for folder in &delivered_folders {
        let append = AppendRequest {
            account: recipient.to_string(),
            mailbox: folder.clone(),
            raw: raw.clone(),
            flags: BTreeSet::from([Flag::Recent]),
            internal_date: None,
        };
        match store.append_message(append).await {
            Ok(meta) => {
                if let Some(index) = fts {
                    if let Err(err) =
                        index.index_raw_message(recipient, meta.mailbox_id, meta.uid, &raw)
                    {
                        warn!(recipient, uid = meta.uid, error = %err, "FTS indexing failed");
                    }
                }
            }
            Err(StoreError::QuotaExceeded { .. }) => {
                return RecipientDeliveryResult {
                    recipient: recipient.to_string(),
                    smtp_code: 552,
                    enhanced_code: "5.2.2",
                    message: "Mailbox quota exceeded".into(),
                };
            }
            Err(StoreError::AccountNotFound(_)) => {
                return RecipientDeliveryResult {
                    recipient: recipient.to_string(),
                    smtp_code: 550,
                    enhanced_code: "5.1.1",
                    message: format!("User unknown: {recipient}"),
                };
            }
            Err(err) => {
                return RecipientDeliveryResult {
                    recipient: recipient.to_string(),
                    smtp_code: 451,
                    enhanced_code: "4.3.0",
                    message: format!("Temporary delivery error: {err}"),
                };
            }
        }
    }

    RecipientDeliveryResult {
        recipient: recipient.to_string(),
        smtp_code: 250,
        enhanced_code: "2.0.0",
        message: format!("Delivered to {}", delivered_folders.join(", ")),
    }
}

/// Handles a single RFC 2033 LMTP TCP session.
pub async fn handle_lmtp_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    config: &LmtpConfig,
) -> std::io::Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    writer
        .write_all(format!("220 {} dovecrate LMTP ready\r\n", config.hostname).as_bytes())
        .await?;

    let mut greeted = false;
    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }

        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("LHLO ") || upper == "LHLO" {
            greeted = true;
            mail_from = None;
            rcpt_to.clear();
            let resp = format!(
                "250-{}\r\n250-PIPELINING\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 SIZE {}\r\n",
                config.hostname, config.max_message_size
            );
            writer.write_all(resp.as_bytes()).await?;
        } else if upper.starts_with("MAIL FROM:") {
            if !greeted {
                writer.write_all(b"503 5.5.1 Send LHLO first\r\n").await?;
                continue;
            }
            let addr = extract_address(&trimmed[10..]);
            mail_from = Some(addr);
            rcpt_to.clear();
            writer.write_all(b"250 2.1.0 OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            if mail_from.is_none() {
                writer
                    .write_all(b"503 5.5.1 Need MAIL FROM before RCPT TO\r\n")
                    .await?;
                continue;
            }
            let addr = extract_address(&trimmed[8..]);
            // Verify account exists at RCPT stage
            if store.get_quota(&addr).await.is_ok() {
                rcpt_to.push(addr);
                writer.write_all(b"250 2.1.5 OK\r\n").await?;
            } else {
                writer
                    .write_all(format!("550 5.1.1 User unknown: {addr}\r\n").as_bytes())
                    .await?;
            }
        } else if upper == "DATA" {
            if rcpt_to.is_empty() {
                writer
                    .write_all(b"503 5.5.1 Need at least one valid RCPT TO\r\n")
                    .await?;
                continue;
            }
            writer
                .write_all(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                .await?;

            let mut raw = Vec::new();
            let mut oversized = false;
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await?;
                if n == 0 {
                    return Ok(());
                }
                let stripped = line.trim_end_matches(['\r', '\n']);
                if stripped == "." {
                    break;
                }
                let unstuffed = stripped.strip_prefix("..").unwrap_or(stripped);
                if raw.len() + unstuffed.len() + 2 <= config.max_message_size {
                    raw.extend_from_slice(unstuffed.as_bytes());
                    raw.extend_from_slice(b"\r\n");
                } else {
                    oversized = true;
                }
            }

            let raw_bytes = Bytes::from(raw);
            // RFC 2033: return one status line per accepted RCPT TO in order!
            for recipient in &rcpt_to {
                if oversized {
                    writer
                        .write_all(b"552 5.3.4 Message size exceeds fixed maximum\r\n")
                        .await?;
                    continue;
                }
                let res = deliver_to_recipient(
                    store.as_ref(),
                    fts.as_deref(),
                    recipient,
                    raw_bytes.clone(),
                )
                .await;
                let resp = format!(
                    "{} {} <{}> {}\r\n",
                    res.smtp_code, res.enhanced_code, res.recipient, res.message
                );
                writer.write_all(resp.as_bytes()).await?;
            }

            mail_from = None;
            rcpt_to.clear();
        } else if upper == "RSET" {
            mail_from = None;
            rcpt_to.clear();
            writer.write_all(b"250 2.0.0 Reset OK\r\n").await?;
        } else if upper == "NOOP" {
            writer.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper == "QUIT" {
            writer.write_all(b"221 2.0.0 Bye\r\n").await?;
            break;
        } else {
            writer
                .write_all(b"500 5.5.2 Command not recognized\r\n")
                .await?;
        }
    }

    Ok(())
}

fn extract_address(raw: &str) -> String {
    let trimmed = raw.trim();
    if let (Some(start), Some(end)) = (trimmed.find('<'), trimmed.find('>')) {
        if end > start {
            return trimmed[start + 1..end].trim().to_ascii_lowercase();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches(['<', '>'])
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dovecrate_fts::{FtsIndex, FtsQuery};
    use dovecrate_store::{InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn lmtp_multi_recipient_sieve_quota_and_fts() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());

        store
            .ensure_account("alice@example.com", "pw", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        // Bob has a tiny quota to verify per-recipient 552 rejection
        store
            .ensure_account("bob@example.com", "pw", 32)
            .await
            .unwrap();

        // Install active Sieve rule for Alice
        store
            .put_sieve_script(
                "alice@example.com",
                "main",
                r#"require ["fileinto"]; if header :contains "Subject" "Deploy" { fileinto "Ops"; }"#,
            )
            .await
            .unwrap();
        store
            .set_active_sieve_script("alice@example.com", Some("main"))
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = LmtpServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            LmtpConfig::default(),
        );
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        // Greeting
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 "));

        // LHLO
        w.write_all(b"LHLO mxwire.local\r\n").await.unwrap();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }

        // MAIL FROM + 2 RCPT TO
        w.write_all(b"MAIL FROM:<ci@example.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        w.write_all(b"RCPT TO:<alice@example.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        w.write_all(b"RCPT TO:<bob@example.com>\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        // DATA
        w.write_all(b"DATA\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("354 "));

        w.write_all(
            b"From: ci@example.com\r\nTo: alice@example.com, bob@example.com\r\nSubject: Deploy v1.2\r\n\r\nKubernetes rollout succeeded.\r\n.\r\n",
        )
        .await
        .unwrap();

        // Per-recipient response 1: Alice -> 250 Delivered to Ops
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 2.0.0"), "unexpected line: {line}");
        assert!(line.contains("Ops"));

        // Per-recipient response 2: Bob -> 552 Quota exceeded
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("552 5.2.2"), "unexpected line: {line}");

        // Verify Alice's message is in Ops and searchable in Tantivy FTS
        let ops = store.get_mailbox("alice@example.com", "Ops").await.unwrap();
        let msgs = store
            .list_messages("alice@example.com", ops.id)
            .await
            .unwrap();
        assert_eq!(msgs.len(), 1);

        let hits = fts
            .search(&FtsQuery::new("alice@example.com", "kubernetes"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mailbox_id, ops.id);

        w.write_all(b"QUIT\r\n").await.unwrap();
        handle.abort();
    }
}
