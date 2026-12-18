#![forbid(unsafe_code)]
//! Async RFC 2033 LMTP (Local Mail Transfer Protocol) delivery server.
//!
//! Receives locally-destined messages from mxwire or Postfix, evaluates each
//! recipient's active Sieve script (including fileinto, keep, discard, reject,
//! redirect, addflag/setflag, and vacation tracking), enforces storage quotas,
//! persists messages in `MailStore` (publishing live events for IMAP IDLE),
//! and indexes them into Tantivy FTS.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dovecrate_fts::FtsIndex;
use dovecrate_sieve::{evaluate, parse_script, SieveAction, SieveMessage, VacationTracker};
use dovecrate_store::{
    AppendRequest, Flag, MailStore, MetricProtocol, MetricsRegistry, StoreError,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, info_span, warn, Instrument};

/// Configuration for `LmtpServer`.
#[derive(Debug, Clone)]
pub struct LmtpConfig {
    pub bind_addr: SocketAddr,
    pub hostname: String,
    pub max_message_size: usize,
    pub max_line_bytes: usize,
    pub io_timeout: Duration,
    pub metrics: Option<Arc<MetricsRegistry>>,
}

impl Default for LmtpConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 2424)),
            hostname: "localhost".into(),
            max_message_size: 50 * 1024 * 1024,
            max_line_bytes: 16 * 1024,
            io_timeout: Duration::from_secs(300),
            metrics: None,
        }
    }
}

/// Async RFC 2033 LMTP delivery server.
#[derive(Debug)]
pub struct LmtpServer<S: MailStore> {
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    vacation: Arc<VacationTracker>,
    config: LmtpConfig,
}

impl<S: MailStore + 'static> LmtpServer<S> {
    /// Creates a new LMTP server.
    pub fn new(store: Arc<S>, fts: Option<Arc<FtsIndex>>, config: LmtpConfig) -> Self {
        Self {
            store,
            fts,
            vacation: Arc::new(VacationTracker::new()),
            config,
        }
    }

    /// Runs the LMTP accept loop indefinitely.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_with_shutdown(listener, CancellationToken::new())
            .await
    }

    /// Runs the LMTP accept loop until shutdown is cancelled, draining active connections.
    pub async fn serve_with_shutdown(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        info!(addr = %listener.local_addr()?, "LMTP server listening");
        let mut tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    info!("LMTP server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer) = accept_res?;
                    let store = Arc::clone(&self.store);
                    let fts = self.fts.clone();
                    let vacation = Arc::clone(&self.vacation);
                    let config = self.config.clone();
                    let span = info_span!("lmtp_session", %peer);
                    tasks.spawn(async move {
                        let _session_guard = config
                            .metrics
                            .as_ref()
                            .map(|m| m.track_session(MetricProtocol::Lmtp));
                        if let Err(err) = handle_lmtp_session(stream, store, fts, vacation, config).await {
                            warn!(error = %err, "LMTP session ended with error");
                        }
                    }.instrument(span));
                }
            }
        }

        let _ = timeout(Duration::from_secs(5), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }
}

async fn write_bytes<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> std::io::Result<()> {
    timeout(io_timeout, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "LMTP write timeout"))?
}

async fn handle_lmtp_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    vacation: Arc<VacationTracker>,
    config: LmtpConfig,
) -> std::io::Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let banner = format!("220 {} dovecrate LMTP ready\r\n", config.hostname);
    write_bytes(&mut writer, banner.as_bytes(), config.io_timeout).await?;

    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = match timeout(config.io_timeout, reader.read_line(&mut line)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = write_bytes(
                    &mut writer,
                    b"421 4.4.2 Session timed out\r\n",
                    config.io_timeout,
                )
                .await;
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(());
        }
        if line.len() > config.max_line_bytes {
            write_bytes(
                &mut writer,
                b"500 5.5.2 Line too long\r\n",
                config.io_timeout,
            )
            .await?;
            continue;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();
        debug!(cmd = %trimmed, "LMTP command");

        if upper.starts_with("LHLO ") || upper == "LHLO" {
            let resp = format!(
                "250-{}\r\n250-PIPELINING\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 SIZE {}\r\n",
                config.hostname, config.max_message_size
            );
            write_bytes(&mut writer, resp.as_bytes(), config.io_timeout).await?;
        } else if upper.starts_with("MAIL FROM:") {
            let addr = extract_angle_addr(&trimmed[10..]);
            mail_from = Some(addr);
            rcpt_to.clear();
            write_bytes(
                &mut writer,
                b"250 2.1.0 Originator ok\r\n",
                config.io_timeout,
            )
            .await?;
        } else if upper.starts_with("RCPT TO:") {
            if mail_from.is_none() {
                write_bytes(
                    &mut writer,
                    b"503 5.5.1 Need MAIL FROM first\r\n",
                    config.io_timeout,
                )
                .await?;
                continue;
            }
            let addr = extract_angle_addr(&trimmed[8..]).to_ascii_lowercase();
            if resolve_recipient_account(&store, &addr).await.is_some() {
                rcpt_to.push(addr);
                write_bytes(
                    &mut writer,
                    b"250 2.1.5 Recipient ok\r\n",
                    config.io_timeout,
                )
                .await?;
            } else {
                write_bytes(
                    &mut writer,
                    b"550 5.1.1 User unknown\r\n",
                    config.io_timeout,
                )
                .await?;
            }
        } else if upper == "DATA" {
            if rcpt_to.is_empty() {
                write_bytes(
                    &mut writer,
                    b"503 5.5.1 Need RCPT TO before DATA\r\n",
                    config.io_timeout,
                )
                .await?;
                continue;
            }
            write_bytes(
                &mut writer,
                b"354 Start mail input; end with <CRLF>.<CRLF>\r\n",
                config.io_timeout,
            )
            .await?;

            let mut data = Vec::new();
            let mut oversized = false;
            loop {
                let mut dline = String::new();
                let dn = match timeout(config.io_timeout, reader.read_line(&mut dline)).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(()),
                };
                if dn == 0 {
                    return Ok(());
                }
                if dline == ".\r\n" || dline == ".\n" {
                    break;
                }
                let unstuffed = dline.strip_prefix("..").unwrap_or(&dline);
                if data.len().saturating_add(unstuffed.len()) <= config.max_message_size {
                    data.extend_from_slice(unstuffed.as_bytes());
                } else {
                    oversized = true;
                }
            }

            let raw = Bytes::from(data);
            for rcpt in &rcpt_to {
                let status = if oversized {
                    "552 5.3.4 Message size exceeds fixed maximum\r\n".to_string()
                } else {
                    deliver_to_recipient(
                        &store,
                        fts.as_deref(),
                        &vacation,
                        config.metrics.as_deref(),
                        mail_from.as_deref().unwrap_or(""),
                        rcpt,
                        raw.clone(),
                    )
                    .await
                };
                write_bytes(&mut writer, status.as_bytes(), config.io_timeout).await?;
            }

            mail_from = None;
            rcpt_to.clear();
        } else if upper == "RSET" {
            mail_from = None;
            rcpt_to.clear();
            write_bytes(&mut writer, b"250 2.0.0 Reset ok\r\n", config.io_timeout).await?;
        } else if upper == "NOOP" {
            write_bytes(&mut writer, b"250 2.0.0 Ok\r\n", config.io_timeout).await?;
        } else if upper == "QUIT" {
            write_bytes(&mut writer, b"221 2.0.0 Bye\r\n", config.io_timeout).await?;
            return Ok(());
        } else {
            write_bytes(
                &mut writer,
                b"500 5.5.2 Command not recognized\r\n",
                config.io_timeout,
            )
            .await?;
        }
    }
}

async fn deliver_to_recipient<S: MailStore>(
    store: &Arc<S>,
    fts: Option<&FtsIndex>,
    vacation: &VacationTracker,
    metrics: Option<&MetricsRegistry>,
    envelope_sender: &str,
    raw_recipient: &str,
    raw: Bytes,
) -> String {
    let Some((resolved_account, subaddress_detail)) =
        resolve_recipient_account(store, raw_recipient).await
    else {
        return format!("550 5.1.1 <{raw_recipient}> User unknown\r\n");
    };
    let recipient = resolved_account.as_str();
    let mut target_mailbox = subaddress_detail
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "INBOX".to_string());
    let mut flags = BTreeSet::from([Flag::Recent]);

    if let Ok(Some(script_rec)) = store.get_active_sieve_script(recipient).await {
        if let Ok(script) = parse_script(&script_rec.source) {
            let sieve_msg =
                SieveMessage::from_raw(&raw).with_envelope(envelope_sender, raw_recipient);
            if let Some(m) = metrics {
                m.record_sieve_execution();
            }
            let actions = evaluate(&script, &sieve_msg);
            let mut explicit_folder = None;
            let mut discarded = false;

            for action in actions {
                match action {
                    SieveAction::Reject(reason) => {
                        return format!("550 5.7.1 Rejected by Sieve: {reason}\r\n");
                    }
                    SieveAction::Discard => {
                        discarded = true;
                    }
                    SieveAction::FileInto(folder) => {
                        explicit_folder = Some(folder);
                    }
                    SieveAction::Keep => {
                        if explicit_folder.is_none() {
                            explicit_folder = Some("INBOX".to_string());
                        }
                    }
                    SieveAction::Redirect(target) => {
                        info!(%recipient, %target, "Sieve redirect triggered");
                    }
                    SieveAction::AddFlags(new_flags) => {
                        for f in new_flags {
                            flags.insert(Flag::parse_imap(&f));
                        }
                    }
                    SieveAction::SetFlags(new_flags) => {
                        flags.clear();
                        flags.insert(Flag::Recent);
                        for f in new_flags {
                            flags.insert(Flag::parse_imap(&f));
                        }
                    }
                    SieveAction::RemoveFlags(rem_flags) => {
                        for f in rem_flags {
                            flags.remove(&Flag::parse_imap(&f));
                        }
                    }
                    SieveAction::Vacation(params) => {
                        let sender = if envelope_sender.is_empty() {
                            sieve_msg.sender_address().unwrap_or_default()
                        } else {
                            envelope_sender.to_string()
                        };
                        if vacation.should_respond(recipient, &sender, &params) {
                            info!(
                                %recipient,
                                %sender,
                                subject = ?params.subject,
                                "Sieve vacation auto-reply scheduled"
                            );
                        }
                    }
                }
            }

            if discarded && explicit_folder.is_none() {
                return format!("250 2.0.0 <{recipient}> Discarded by Sieve\r\n");
            }
            if let Some(folder) = explicit_folder {
                target_mailbox = folder;
            }
        }
    }

    if store.get_mailbox(recipient, &target_mailbox).await.is_err() {
        let _ = store.create_mailbox(recipient, &target_mailbox, None).await;
    }

    match store
        .append_message(AppendRequest {
            account: recipient.to_string(),
            mailbox: target_mailbox.clone(),
            raw: raw.clone(),
            flags,
            internal_date: None,
        })
        .await
    {
        Ok(meta) => {
            if let Some(m) = metrics {
                m.record_message_delivered();
            }
            if let Some(index) = fts {
                if let Err(err) =
                    index.index_raw_message(recipient, meta.mailbox_id, meta.uid, &raw)
                {
                    warn!(error = %err, %recipient, uid = meta.uid, "FTS indexing failed");
                }
            }
            format!("250 2.0.0 <{recipient}> Delivered to {target_mailbox}\r\n")
        }
        Err(StoreError::QuotaExceeded { .. }) => {
            format!("552 5.2.2 <{recipient}> Quota exceeded (OVERQUOTA)\r\n")
        }
        Err(err) => {
            format!("451 4.3.0 <{recipient}> Temporary local error: {err}\r\n")
        }
    }
}

fn extract_angle_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if let (Some(start), Some(end)) = (trimmed.find('<'), trimmed.find('>')) {
        if end > start {
            return trimmed[start + 1..end].trim().to_string();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['<', '>'])
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dovecrate_fts::{FtsIndex, FtsQuery};
    use dovecrate_store::{InMemoryMailStore, MailStore};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn lmtp_multi_recipient_sieve_flags_quota_and_fts() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", 100_000)
            .await
            .unwrap();
        store
            .ensure_account("bob@example.com", "secret", 10)
            .await
            .unwrap();

        store
            .put_sieve_script(
                "alice@example.com",
                "ops",
                r#"require ["fileinto", "imap4flags"]; if header :contains "Subject" "Deploy" { addflag "\\Flagged"; fileinto "Ops"; }"#,
            )
            .await
            .unwrap();
        store
            .set_active_sieve_script("alice@example.com", Some("ops"))
            .await
            .unwrap();

        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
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

        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 "));

        w.write_all(b"LHLO mx.example.com\r\n").await.unwrap();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }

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

        w.write_all(b"DATA\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("354 "));

        w.write_all(
            b"From: ci@example.com\r\nTo: alice@example.com, bob@example.com\r\nSubject: Deploy v1.2\r\n\r\nKubernetes rollout succeeded.\r\n.\r\n",
        )
        .await
        .unwrap();

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 2.0.0"), "unexpected line: {line}");
        assert!(line.contains("Ops"));

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("552 5.2.2"), "unexpected line: {line}");

        let ops = store.get_mailbox("alice@example.com", "Ops").await.unwrap();
        let msgs = store
            .list_messages("alice@example.com", ops.id)
            .await
            .unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].flags.contains(&Flag::Flagged));

        let hits = fts
            .search(&FtsQuery::new("alice@example.com", "kubernetes"))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mailbox_id, ops.id);

        w.write_all(b"QUIT\r\n").await.unwrap();
        handle.abort();
    }
}

/// Splits RFC 5233 plus-addressed recipient (local+detail@domain) into (`base_account`, Some(detail)).
/// If the exact address exists as an account, it takes precedence over subaddress fallback.
async fn resolve_recipient_account<S: MailStore>(
    store: &Arc<S>,
    raw_recipient: &str,
) -> Option<(String, Option<String>)> {
    let trimmed = raw_recipient.trim().to_ascii_lowercase();
    if store.get_mailbox(&trimmed, "INBOX").await.is_ok() {
        return Some((trimmed, None));
    }
    let (local, domain) = trimmed.split_once('@')?;
    let (user, detail) = local.split_once('+')?;
    if user.is_empty() || domain.is_empty() {
        return None;
    }
    let base = format!("{user}@{domain}");
    if store.get_mailbox(&base, "INBOX").await.is_ok() {
        let clean_detail = detail
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect::<String>();
        let detail_opt = if clean_detail.is_empty() {
            None
        } else {
            Some(clean_detail)
        };
        return Some((base, detail_opt));
    }
    None
}

#[cfg(test)]
mod phase3_lmtp_tests {
    use std::sync::Arc;

    use dovecrate_store::{InMemoryMailStore, MailStore};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn lmtp_plus_addressing_subaddress_delivery_and_sieve_detail() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "pw", 1024 * 1024)
            .await
            .unwrap();
        store
            .ensure_account("bob@example.com", "pw", 1024 * 1024)
            .await
            .unwrap();

        // Bob uses a Sieve :detail script to route bob+alerts@example.com -> "Monitoring/alerts".
        store
            .put_sieve_script(
                "bob@example.com",
                "subaddr",
                r#"
                    require ["fileinto", "subaddress", "envelope"];
                    if envelope :detail :is "to" "alerts" {
                        fileinto "Monitoring/alerts";
                    }
                "#,
            )
            .await
            .unwrap();
        store
            .set_active_sieve_script("bob@example.com", Some("subaddr"))
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = LmtpServer::new(store.clone(), None, LmtpConfig::default());
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220"));

        for cmd in [
            "LHLO test.local\r\n",
            "MAIL FROM:<sender@remote.test>\r\n",
            "RCPT TO:<alice+receipts@example.com>\r\n",
            "RCPT TO:<bob+alerts@example.com>\r\n",
            "DATA\r\n",
        ] {
            reader.get_mut().write_all(cmd.as_bytes()).await.unwrap();
            loop {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if line.len() >= 4 && line.as_bytes()[3] == b' ' {
                    break;
                }
            }
        }

        reader
            .get_mut()
            .write_all(b"Subject: Plus Test\r\n\r\nHello subaddress\r\n.\r\n")
            .await
            .unwrap();
        // Per-recipient LMTP responses (2 recipients)
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250"), "alice resp: {line}");
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250"), "bob resp: {line}");

        let alice_box = store
            .get_mailbox("alice@example.com", "receipts")
            .await
            .unwrap();
        assert_eq!(
            store
                .list_messages("alice@example.com", alice_box.id)
                .await
                .unwrap()
                .len(),
            1
        );

        let bob_box = store
            .get_mailbox("bob@example.com", "Monitoring/alerts")
            .await
            .unwrap();
        assert_eq!(
            store
                .list_messages("bob@example.com", bob_box.id)
                .await
                .unwrap()
                .len(),
            1
        );

        reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
        handle.abort();
    }
}
