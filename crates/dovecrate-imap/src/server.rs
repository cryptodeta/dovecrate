use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use dovecrate_fts::{FtsIndex, FtsQuery};
use dovecrate_store::{
    split_headers_and_body, AppendRequest, Flag, FlagOperation, FlagUpdate, MailStore, MailboxId,
    MessageMeta, SearchQuery,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::parser::{
    mailbox_matches_pattern, parse_literal_marker, parse_paren_list, resolve_sequence_set,
    split_imap_args,
};

const CAPABILITIES: &str =
    "IMAP4rev1 IMAP4rev2 AUTH=PLAIN UIDPLUS MOVE NAMESPACE CONDSTORE LITERAL+ SPECIAL-USE";

/// Configuration for [`ImapServer`].
#[derive(Debug, Clone)]
pub struct ImapConfig {
    pub bind_addr: SocketAddr,
    pub greeting: String,
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 1143)),
            greeting: "dovecrate IMAP4rev2 ready".into(),
        }
    }
}

/// Async Tokio IMAP4rev1/rev2 server.
#[derive(Debug)]
pub struct ImapServer<S: MailStore> {
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    config: ImapConfig,
}

impl<S: MailStore + 'static> ImapServer<S> {
    pub fn new(store: Arc<S>, fts: Option<Arc<FtsIndex>>, config: ImapConfig) -> Self {
        Self { store, fts, config }
    }

    /// Runs the IMAP accept loop on the bound listener.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        info!(addr = %listener.local_addr()?, "IMAP server listening");
        loop {
            let (stream, peer) = listener.accept().await?;
            let store = Arc::clone(&self.store);
            let fts = self.fts.clone();
            let config = self.config.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_imap_session(stream, store, fts, &config).await {
                    warn!(%peer, error = %err, "IMAP session error");
                }
            });
        }
    }
}

#[derive(Debug)]
enum SessionState {
    NotAuthenticated,
    Authenticated {
        account: String,
    },
    Selected {
        account: String,
        mailbox_id: MailboxId,
        read_only: bool,
    },
}

impl SessionState {
    fn account(&self) -> Option<&str> {
        match self {
            Self::NotAuthenticated => None,
            Self::Authenticated { account } | Self::Selected { account, .. } => Some(account),
        }
    }

    fn selected(&self) -> Option<(&str, MailboxId, bool)> {
        match self {
            Self::Selected {
                account,
                mailbox_id,
                read_only,
            } => Some((account, *mailbox_id, *read_only)),
            _ => None,
        }
    }
}

/// Handles a single IMAP TCP connection.
pub async fn handle_imap_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    config: &ImapConfig,
) -> std::io::Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    writer
        .write_all(format!("* OK [CAPABILITY {CAPABILITIES}] {}\r\n", config.greeting).as_bytes())
        .await?;

    let mut state = SessionState::NotAuthenticated;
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
        debug!(line = trimmed, "IMAP command");

        let tokens = split_imap_args(trimmed);
        if tokens.len() < 2 {
            writer
                .write_all(b"* BAD Empty or malformed command\r\n")
                .await?;
            continue;
        }

        let tag = &tokens[0];
        let mut cmd_idx = 1usize;
        let is_uid = tokens[cmd_idx].eq_ignore_ascii_case("UID");
        if is_uid {
            cmd_idx += 1;
            if cmd_idx >= tokens.len() {
                write_tagged(&mut writer, tag, "BAD", "Missing UID subcommand").await?;
                continue;
            }
        }
        let cmd = tokens[cmd_idx].to_ascii_uppercase();
        let args = &tokens[cmd_idx + 1..];

        match cmd.as_str() {
            "CAPABILITY" => {
                writer
                    .write_all(format!("* CAPABILITY {CAPABILITIES}\r\n").as_bytes())
                    .await?;
                write_tagged(&mut writer, tag, "OK", "CAPABILITY completed").await?;
            }
            "NOOP" => {
                write_tagged(&mut writer, tag, "OK", "NOOP completed").await?;
            }
            "LOGOUT" => {
                writer
                    .write_all(b"* BYE dovecrate IMAP server logging out\r\n")
                    .await?;
                write_tagged(&mut writer, tag, "OK", "LOGOUT completed").await?;
                break;
            }
            "LOGIN" => {
                if args.len() < 2 {
                    write_tagged(
                        &mut writer,
                        tag,
                        "BAD",
                        "LOGIN requires username and password",
                    )
                    .await?;
                    continue;
                }
                let user = &args[0];
                let pass = &args[1];
                if store.authenticate(user, pass).await.unwrap_or(false) {
                    state = SessionState::Authenticated {
                        account: user.to_ascii_lowercase(),
                    };
                    write_tagged(&mut writer, tag, "OK", "LOGIN completed").await?;
                } else {
                    write_tagged(&mut writer, tag, "NO", "Invalid credentials").await?;
                }
            }
            "NAMESPACE" => {
                if state.account().is_none() {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                }
                writer
                    .write_all(b"* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n")
                    .await?;
                write_tagged(&mut writer, tag, "OK", "NAMESPACE completed").await?;
            }
            "LIST" | "LSUB" => {
                let Some(account) = state.account() else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                let pattern = args.get(1).map_or("*", String::as_str);
                let only_sub = cmd == "LSUB";
                match store.list_mailboxes(account).await {
                    Ok(mailboxes) => {
                        for mb in mailboxes {
                            if only_sub && !mb.subscribed {
                                continue;
                            }
                            if !mailbox_matches_pattern(&mb.name, pattern) {
                                continue;
                            }
                            let mut attrs = Vec::new();
                            if let Some(su) = mb.special_use {
                                if let Some(attr) = su.imap_attribute() {
                                    attrs.push(attr);
                                }
                            }
                            let attr_str = attrs.join(" ");
                            let resp = format!("* {cmd} ({attr_str}) \"/\" \"{}\"\r\n", mb.name);
                            writer.write_all(resp.as_bytes()).await?;
                        }
                        write_tagged(&mut writer, tag, "OK", &format!("{cmd} completed")).await?;
                    }
                    Err(err) => {
                        write_tagged(&mut writer, tag, "NO", &err.to_string()).await?;
                    }
                }
            }
            "CREATE" => {
                let Some(account) = state.account() else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                let Some(name) = args.first() else {
                    write_tagged(&mut writer, tag, "BAD", "CREATE requires mailbox name").await?;
                    continue;
                };
                match store.create_mailbox(account, name, None).await {
                    Ok(_) => write_tagged(&mut writer, tag, "OK", "CREATE completed").await?,
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "DELETE" => {
                let Some(account) = state.account() else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                let Some(name) = args.first() else {
                    write_tagged(&mut writer, tag, "BAD", "DELETE requires mailbox name").await?;
                    continue;
                };
                match store.delete_mailbox(account, name).await {
                    Ok(()) => write_tagged(&mut writer, tag, "OK", "DELETE completed").await?,
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "RENAME" => {
                let Some(account) = state.account() else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                if args.len() < 2 {
                    write_tagged(&mut writer, tag, "BAD", "RENAME requires old and new name")
                        .await?;
                    continue;
                }
                match store.rename_mailbox(account, &args[0], &args[1]).await {
                    Ok(()) => write_tagged(&mut writer, tag, "OK", "RENAME completed").await?,
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "SUBSCRIBE" | "UNSUBSCRIBE" => {
                let Some(account) = state.account() else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                let Some(name) = args.first() else {
                    write_tagged(&mut writer, tag, "BAD", "Missing mailbox name").await?;
                    continue;
                };
                let sub = cmd == "SUBSCRIBE";
                match store.set_subscribed(account, name, sub).await {
                    Ok(()) => {
                        write_tagged(&mut writer, tag, "OK", &format!("{cmd} completed")).await?;
                    }
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "SELECT" | "EXAMINE" => {
                let Some(account) = state.account().map(ToString::to_string) else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                let Some(mb_name) = args.first() else {
                    write_tagged(&mut writer, tag, "BAD", "Missing mailbox name").await?;
                    continue;
                };
                let read_only = cmd == "EXAMINE";
                match store.get_mailbox(&account, mb_name).await {
                    Ok(mb) => {
                        let status = store
                            .mailbox_status(&account, mb.id)
                            .await
                            .unwrap_or_default();
                        let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
                        let resp = format!(
                            concat!(
                                "* {} EXISTS\r\n",
                                "* {} RECENT\r\n",
                                "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n",
                                "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Flags permitted\r\n",
                                "* OK [UIDVALIDITY {}] UIDs valid\r\n",
                                "* OK [UIDNEXT {}] Predicted next UID\r\n",
                                "* OK [HIGHESTMODSEQ {}] Highest modseq\r\n",
                                "{} OK [{}] {} completed\r\n"
                            ),
                            status.messages,
                            status.recent,
                            status.uid_validity,
                            status.uid_next,
                            status.highest_modseq,
                            tag,
                            mode,
                            cmd
                        );
                        writer.write_all(resp.as_bytes()).await?;
                        state = SessionState::Selected {
                            account,
                            mailbox_id: mb.id,
                            read_only,
                        };
                    }
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "STATUS" => {
                let Some(account) = state.account() else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                if args.len() < 2 {
                    write_tagged(&mut writer, tag, "BAD", "STATUS requires mailbox and items")
                        .await?;
                    continue;
                }
                match store.get_mailbox(account, &args[0]).await {
                    Ok(mb) => {
                        let st = store
                            .mailbox_status(account, mb.id)
                            .await
                            .unwrap_or_default();
                        let items = parse_paren_list(&args[1]);
                        let mut out = Vec::new();
                        for item in items {
                            match item.to_ascii_uppercase().as_str() {
                                "MESSAGES" => out.push(format!("MESSAGES {}", st.messages)),
                                "RECENT" => out.push(format!("RECENT {}", st.recent)),
                                "UNSEEN" => out.push(format!("UNSEEN {}", st.unseen)),
                                "UIDNEXT" => out.push(format!("UIDNEXT {}", st.uid_next)),
                                "UIDVALIDITY" => {
                                    out.push(format!("UIDVALIDITY {}", st.uid_validity));
                                }
                                "HIGHESTMODSEQ" => {
                                    out.push(format!("HIGHESTMODSEQ {}", st.highest_modseq));
                                }
                                _ => {}
                            }
                        }
                        let resp = format!("* STATUS \"{}\" ({})\r\n", mb.name, out.join(" "));
                        writer.write_all(resp.as_bytes()).await?;
                        write_tagged(&mut writer, tag, "OK", "STATUS completed").await?;
                    }
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "APPEND" => {
                let Some(account) = state.account().map(ToString::to_string) else {
                    write_tagged(&mut writer, tag, "NO", "Not authenticated").await?;
                    continue;
                };
                if args.len() < 2 {
                    write_tagged(
                        &mut writer,
                        tag,
                        "BAD",
                        "APPEND requires mailbox and literal",
                    )
                    .await?;
                    continue;
                }
                let mb_name = &args[0];
                let literal_tok = args.last().unwrap();
                let Some((size, non_sync)) = parse_literal_marker(literal_tok) else {
                    write_tagged(&mut writer, tag, "BAD", "APPEND expects {size} literal").await?;
                    continue;
                };
                let mut flags = BTreeSet::new();
                if args.len() >= 3 && args[1].starts_with('(') {
                    for f in parse_paren_list(&args[1]) {
                        flags.insert(Flag::parse_imap(&f));
                    }
                }
                if !non_sync {
                    writer.write_all(b"+ Ready for literal data\r\n").await?;
                }
                let mut buf = vec![0u8; size];
                reader.read_exact(&mut buf).await?;
                // Consume trailing CRLF after literal
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await?;

                let raw = Bytes::from(buf);
                match store
                    .append_message(AppendRequest {
                        account: account.clone(),
                        mailbox: mb_name.clone(),
                        raw: raw.clone(),
                        flags,
                        internal_date: None,
                    })
                    .await
                {
                    Ok(meta) => {
                        if let Some(ref index) = fts {
                            let _ =
                                index.index_raw_message(&account, meta.mailbox_id, meta.uid, &raw);
                        }
                        let mb = store
                            .get_mailbox_by_id(&account, meta.mailbox_id)
                            .await
                            .ok();
                        let uv = mb.map_or(1, |m| m.uid_validity);
                        writer
                            .write_all(
                                format!(
                                    "{tag} OK [APPENDUID {uv} {}] APPEND completed\r\n",
                                    meta.uid
                                )
                                .as_bytes(),
                            )
                            .await?;
                    }
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "FETCH" => {
                let Some((account, mailbox_id, _)) = state.selected() else {
                    write_tagged(&mut writer, tag, "NO", "No mailbox selected").await?;
                    continue;
                };
                if args.len() < 2 {
                    write_tagged(
                        &mut writer,
                        tag,
                        "BAD",
                        "FETCH requires sequence set and items",
                    )
                    .await?;
                    continue;
                }
                let all_msgs = store
                    .list_messages(account, mailbox_id)
                    .await
                    .unwrap_or_default();
                let selected = select_messages(&all_msgs, &args[0], is_uid);
                let items = expand_fetch_items(&args[1]);

                for (seq_num, meta) in selected {
                    let mut parts = Vec::new();
                    let mut need_uid = is_uid;
                    let mut cached_body: Option<Bytes> = None;

                    for item in &items {
                        let up = item.to_ascii_uppercase();
                        match up.as_str() {
                            "UID" => {
                                need_uid = false;
                                parts.push(format!("UID {}", meta.uid));
                            }
                            "FLAGS" => {
                                parts.push(format!("FLAGS ({})", format_flags(&meta.flags)));
                            }
                            "RFC822.SIZE" => {
                                parts.push(format!("RFC822.SIZE {}", meta.size));
                            }
                            "INTERNALDATE" => {
                                let dt = meta.internal_date.format("%d-%b-%Y %H:%M:%S +0000");
                                parts.push(format!("INTERNALDATE \"{dt}\""));
                            }
                            "MODSEQ" => {
                                parts.push(format!("MODSEQ ({})", meta.modseq));
                            }
                            "ENVELOPE" => {
                                parts.push(format!("ENVELOPE {}", format_envelope(&meta)));
                            }
                            "RFC822" | "BODY[]" | "BODY.PEEK[]" => {
                                let body = if let Some(ref b) = cached_body {
                                    b.clone()
                                } else {
                                    let b = store
                                        .get_message_body(account, mailbox_id, meta.uid)
                                        .await
                                        .unwrap_or_default();
                                    cached_body = Some(b.clone());
                                    b
                                };
                                let label = if up == "RFC822" { "RFC822" } else { "BODY[]" };
                                parts.push(format!(
                                    "{label} {{{}}}\r\n{}",
                                    body.len(),
                                    String::from_utf8_lossy(&body)
                                ));
                            }
                            "BODY[HEADER]" | "BODY.PEEK[HEADER]" => {
                                let body = if let Some(ref b) = cached_body {
                                    b.clone()
                                } else {
                                    let b = store
                                        .get_message_body(account, mailbox_id, meta.uid)
                                        .await
                                        .unwrap_or_default();
                                    cached_body = Some(b.clone());
                                    b
                                };
                                let (hdr, _) = split_headers_and_body(&body);
                                parts.push(format!(
                                    "BODY[HEADER] {{{}}}\r\n{}",
                                    hdr.len(),
                                    String::from_utf8_lossy(hdr)
                                ));
                            }
                            "BODY[TEXT]" | "BODY.PEEK[TEXT]" => {
                                let body = if let Some(ref b) = cached_body {
                                    b.clone()
                                } else {
                                    let b = store
                                        .get_message_body(account, mailbox_id, meta.uid)
                                        .await
                                        .unwrap_or_default();
                                    cached_body = Some(b.clone());
                                    b
                                };
                                let (_, txt) = split_headers_and_body(&body);
                                parts.push(format!(
                                    "BODY[TEXT] {{{}}}\r\n{}",
                                    txt.len(),
                                    String::from_utf8_lossy(txt)
                                ));
                            }
                            _ => {}
                        }
                    }

                    if need_uid {
                        parts.push(format!("UID {}", meta.uid));
                    }

                    let resp = format!("* {seq_num} FETCH ({})\r\n", parts.join(" "));
                    writer.write_all(resp.as_bytes()).await?;
                }
                write_tagged(&mut writer, tag, "OK", "FETCH completed").await?;
            }
            "SEARCH" => {
                let Some((account, mailbox_id, _)) = state.selected() else {
                    write_tagged(&mut writer, tag, "NO", "No mailbox selected").await?;
                    continue;
                };
                let query = parse_search_args(args);
                let matched_uids: Vec<u32> =
                    if let (Some(ref text_q), Some(ref index)) = (&query.text_contains, &fts) {
                        let fts_hits = index
                            .search(&FtsQuery::new(account, text_q).in_mailbox(mailbox_id))
                            .unwrap_or_default();
                        let mut uids: Vec<u32> = fts_hits.into_iter().map(|h| h.uid).collect();
                        uids.sort_unstable();
                        uids.dedup();
                        uids
                    } else {
                        store
                            .search_messages(account, mailbox_id, &query)
                            .await
                            .unwrap_or_default()
                    };

                let all_msgs = store
                    .list_messages(account, mailbox_id)
                    .await
                    .unwrap_or_default();
                let nums: Vec<String> = if is_uid {
                    matched_uids.iter().map(ToString::to_string).collect()
                } else {
                    all_msgs
                        .iter()
                        .enumerate()
                        .filter(|(_, m)| matched_uids.contains(&m.uid))
                        .map(|(idx, _)| (idx + 1).to_string())
                        .collect()
                };

                let resp = if nums.is_empty() {
                    "* SEARCH\r\n".to_string()
                } else {
                    format!("* SEARCH {}\r\n", nums.join(" "))
                };
                writer.write_all(resp.as_bytes()).await?;
                write_tagged(&mut writer, tag, "OK", "SEARCH completed").await?;
            }
            "STORE" => {
                let Some((account, mailbox_id, read_only)) = state.selected() else {
                    write_tagged(&mut writer, tag, "NO", "No mailbox selected").await?;
                    continue;
                };
                if read_only {
                    write_tagged(&mut writer, tag, "NO", "Mailbox is read-only").await?;
                    continue;
                }
                if args.len() < 3 {
                    write_tagged(
                        &mut writer,
                        tag,
                        "BAD",
                        "STORE requires set, item, and flags",
                    )
                    .await?;
                    continue;
                }
                let all_msgs = store
                    .list_messages(account, mailbox_id)
                    .await
                    .unwrap_or_default();
                let selected = select_messages(&all_msgs, &args[0], is_uid);
                let uids: Vec<u32> = selected.iter().map(|(_, m)| m.uid).collect();

                let mode_str = args[1].to_ascii_uppercase();
                let silent = mode_str.ends_with(".SILENT");
                let operation = if mode_str.starts_with("+FLAGS") {
                    FlagOperation::Add
                } else if mode_str.starts_with("-FLAGS") {
                    FlagOperation::Remove
                } else {
                    FlagOperation::Set
                };
                let flags: BTreeSet<Flag> = parse_paren_list(&args[2])
                    .into_iter()
                    .map(|f| Flag::parse_imap(&f))
                    .collect();

                match store
                    .update_flags(account, mailbox_id, &uids, FlagUpdate { operation, flags })
                    .await
                {
                    Ok(updated) => {
                        if !silent {
                            for meta in updated {
                                let seq = all_msgs
                                    .iter()
                                    .position(|m| m.uid == meta.uid)
                                    .map_or(0, |p| p + 1);
                                let resp = format!(
                                    "* {seq} FETCH (UID {} FLAGS ({}))\r\n",
                                    meta.uid,
                                    format_flags(&meta.flags)
                                );
                                writer.write_all(resp.as_bytes()).await?;
                            }
                        }
                        write_tagged(&mut writer, tag, "OK", "STORE completed").await?;
                    }
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "COPY" | "MOVE" => {
                let Some((account, mailbox_id, read_only)) = state.selected() else {
                    write_tagged(&mut writer, tag, "NO", "No mailbox selected").await?;
                    continue;
                };
                if cmd == "MOVE" && read_only {
                    write_tagged(&mut writer, tag, "NO", "Mailbox is read-only").await?;
                    continue;
                }
                if args.len() < 2 {
                    write_tagged(
                        &mut writer,
                        tag,
                        "BAD",
                        "Requires sequence set and destination",
                    )
                    .await?;
                    continue;
                }
                let all_msgs = store
                    .list_messages(account, mailbox_id)
                    .await
                    .unwrap_or_default();
                let selected = select_messages(&all_msgs, &args[0], is_uid);
                let uids: Vec<u32> = selected.iter().map(|(_, m)| m.uid).collect();
                let dest = &args[1];

                let res = if cmd == "MOVE" {
                    store.move_messages(account, mailbox_id, &uids, dest).await
                } else {
                    store.copy_messages(account, mailbox_id, &uids, dest).await
                };

                match res {
                    Ok(_) => {
                        write_tagged(&mut writer, tag, "OK", &format!("{cmd} completed")).await?;
                    }
                    Err(err) => write_tagged(&mut writer, tag, "NO", &err.to_string()).await?,
                }
            }
            "EXPUNGE" | "CLOSE" => {
                let Some((account, mailbox_id, read_only)) = state.selected() else {
                    write_tagged(&mut writer, tag, "NO", "No mailbox selected").await?;
                    continue;
                };
                let account_owned = account.to_string();
                if !read_only {
                    let all_before = store
                        .list_messages(&account_owned, mailbox_id)
                        .await
                        .unwrap_or_default();
                    let expunged = store
                        .expunge(&account_owned, mailbox_id)
                        .await
                        .unwrap_or_default();
                    if let Some(ref index) = fts {
                        for &uid in &expunged {
                            let _ = index.delete_message(&account_owned, mailbox_id, uid);
                        }
                    }
                    if cmd == "EXPUNGE" {
                        // Emit untagged EXPUNGE sequence numbers (adjusting as earlier ones vanish)
                        let mut removed_so_far = 0usize;
                        for (idx, m) in all_before.iter().enumerate() {
                            if expunged.contains(&m.uid) {
                                let seq = idx + 1 - removed_so_far;
                                writer
                                    .write_all(format!("* {seq} EXPUNGE\r\n").as_bytes())
                                    .await?;
                                removed_so_far += 1;
                            }
                        }
                    }
                }
                if cmd == "CLOSE" {
                    state = SessionState::Authenticated {
                        account: account_owned,
                    };
                }
                write_tagged(&mut writer, tag, "OK", &format!("{cmd} completed")).await?;
            }
            _ => {
                write_tagged(&mut writer, tag, "BAD", &format!("Unknown command: {cmd}")).await?;
            }
        }
    }

    Ok(())
}

async fn write_tagged<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    tag: &str,
    status: &str,
    msg: &str,
) -> std::io::Result<()> {
    writer
        .write_all(format!("{tag} {status} {msg}\r\n").as_bytes())
        .await
}

fn select_messages(all: &[MessageMeta], spec: &str, is_uid: bool) -> Vec<(usize, MessageMeta)> {
    if is_uid {
        let uids: Vec<u32> = all.iter().map(|m| m.uid).collect();
        let wanted = resolve_sequence_set(spec, &uids);
        all.iter()
            .enumerate()
            .filter(|(_, m)| wanted.contains(&m.uid))
            .map(|(idx, m)| (idx + 1, m.clone()))
            .collect()
    } else {
        let seqs: Vec<u32> = (1..=(all.len() as u32)).collect();
        let wanted = resolve_sequence_set(spec, &seqs);
        wanted
            .into_iter()
            .filter_map(|s| {
                let idx = (s as usize).checked_sub(1)?;
                all.get(idx).map(|m| (s as usize, m.clone()))
            })
            .collect()
    }
}

fn expand_fetch_items(raw: &str) -> Vec<String> {
    let mut items = Vec::new();
    for tok in parse_paren_list(raw) {
        match tok.to_ascii_uppercase().as_str() {
            "FAST" => {
                items.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE"].map(String::from));
            }
            "ALL" => {
                items
                    .extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"].map(String::from));
            }
            "FULL" => {
                items.extend(
                    ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY[]"]
                        .map(String::from),
                );
            }
            _ => items.push(tok),
        }
    }
    items
}

fn format_flags(flags: &BTreeSet<Flag>) -> String {
    flags
        .iter()
        .map(Flag::as_imap_str)
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_envelope(meta: &MessageMeta) -> String {
    let date = meta
        .headers
        .date
        .as_deref()
        .map_or_else(|| "NIL".to_string(), quote_imap);
    let subject = quote_imap(&meta.headers.subject);
    let from = if meta.headers.from.is_empty() {
        "NIL".to_string()
    } else {
        format!("((NIL NIL {} NIL))", quote_imap(&meta.headers.from))
    };
    let msg_id = meta
        .headers
        .message_id
        .as_deref()
        .map_or_else(|| "NIL".to_string(), quote_imap);
    format!("({date} {subject} {from} {from} {from} NIL NIL NIL NIL {msg_id})")
}

fn quote_imap(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn parse_search_args(args: &[String]) -> SearchQuery {
    let mut query = SearchQuery::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].to_ascii_uppercase().as_str() {
            "SEEN" => query.seen = Some(true),
            "UNSEEN" => query.seen = Some(false),
            "FLAGGED" => query.flagged = Some(true),
            "UNFLAGGED" => query.flagged = Some(false),
            "DELETED" => query.deleted = Some(true),
            "UNDELETED" => query.deleted = Some(false),
            "FROM" if i + 1 < args.len() => {
                i += 1;
                query.from_contains = Some(args[i].clone());
            }
            "TO" if i + 1 < args.len() => {
                i += 1;
                query.to_contains = Some(args[i].clone());
            }
            "SUBJECT" if i + 1 < args.len() => {
                i += 1;
                query.subject_contains = Some(args[i].clone());
            }
            "BODY" if i + 1 < args.len() => {
                i += 1;
                query.body_contains = Some(args[i].clone());
            }
            "TEXT" if i + 1 < args.len() => {
                i += 1;
                query.text_contains = Some(args[i].clone());
            }
            _ => {}
        }
        i += 1;
    }
    query
}
