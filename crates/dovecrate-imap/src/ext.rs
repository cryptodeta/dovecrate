//! IMAP Phase 3 protocol extensions:
//! - AUTHENTICATE XOAUTH2 verifier & SASL payload parser (RFC 7628)
//! - RFC 9051 / RFC 4731 ESEARCH criteria parser & evaluator
//! - RFC 5256 SORT and THREAD (REFERENCES & ORDEREDSUBJECT)
//! - Compact RFC 3501 / RFC 7162 UID sequence set formatter
//! - Shared mailbox namespace path parser (Shared/<owner>/<mailbox>)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use dovecrate_fts::{FtsIndex, FtsQuery};
use dovecrate_store::{Flag, MailboxId, MessageMeta};

use crate::parser::{parse_paren_list, resolve_sequence_set};

/// Async verifier for SASL AUTHENTICATE XOAUTH2 bearer tokens.
#[async_trait]
pub trait OAuth2Verifier: Send + Sync + std::fmt::Debug {
    /// Returns true if `bearer_token` is valid for account.
    async fn verify(&self, account: &str, bearer_token: &str) -> bool;
}

/// Simple static token map verifier for XOAUTH2 (useful for tests & static service tokens).
#[derive(Debug, Default)]
pub struct StaticOAuth2Verifier {
    tokens: HashMap<String, String>,
}

impl StaticOAuth2Verifier {
    /// Creates a new empty verifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an allowed (account, `bearer_token`) pair.
    #[must_use]
    pub fn with_token(mut self, account: impl Into<String>, token: impl Into<String>) -> Self {
        self.tokens
            .insert(account.into().to_ascii_lowercase(), token.into());
        self
    }
}

#[async_trait]
impl OAuth2Verifier for StaticOAuth2Verifier {
    async fn verify(&self, account: &str, bearer_token: &str) -> bool {
        self.tokens
            .get(&account.trim().to_ascii_lowercase())
            .is_some_and(|expected| expected == bearer_token)
    }
}

/// Parses an XOAUTH2 SASL initial response: "user=<email>\x01auth=Bearer <token>\x01\x01".
pub fn parse_xoauth2_payload(raw: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut user = None;
    let mut token = None;
    for part in text.split('\x01') {
        if let Some(u) = part.strip_prefix("user=") {
            user = Some(u.trim().to_string());
        } else if let Some(auth) = part.strip_prefix("auth=") {
            if let Some(t) = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
            {
                token = Some(t.trim().to_string());
            }
        }
    }
    match (user, token) {
        (Some(u), Some(t)) if !u.is_empty() && !t.is_empty() => Some((u, t)),
        _ => None,
    }
}

/// Formats a sorted/unsorted list of UIDs into a compact RFC 3501/7162 UID set (e.g. "1,3:5,9").
pub fn format_uid_set(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &u in &sorted[1..] {
        if u == prev.saturating_add(1) {
            prev = u;
        } else {
            if start == prev {
                ranges.push(start.to_string());
            } else {
                ranges.push(format!("{start}:{prev}"));
            }
            start = u;
            prev = u;
        }
    }
    if start == prev {
        ranges.push(start.to_string());
    } else {
        ranges.push(format!("{start}:{prev}"));
    }
    ranges.join(",")
}

/// Parses a shared namespace path "Shared/<owner>/<mailbox>" into (owner, mailbox).
pub fn parse_shared_mailbox_path(name: &str) -> Option<(String, String)> {
    let rest = name
        .strip_prefix("Shared/")
        .or_else(|| name.strip_prefix("shared/"))?;
    let (owner, mb) = rest.split_once('/')?;
    if owner.is_empty() || mb.is_empty() {
        return None;
    }
    Some((owner.to_ascii_lowercase(), mb.to_string()))
}

/// RFC 4731 ESEARCH return options.
#[derive(Debug, Clone, Default)]
pub struct EsearchOptions {
    pub enabled: bool,
    pub min: bool,
    pub max: bool,
    pub count: bool,
    pub all: bool,
}

/// Parses optional RETURN (...) prefix from SEARCH tokens, returning (options, `remaining_tokens`).
pub fn split_esearch_return(tokens: &[String]) -> (EsearchOptions, &[String]) {
    if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("RETURN") {
        let items = parse_paren_list(&tokens[1]);
        let mut opts = EsearchOptions {
            enabled: true,
            ..EsearchOptions::default()
        };
        if items.is_empty() {
            opts.all = true;
        } else {
            for item in items {
                match item.to_ascii_uppercase().as_str() {
                    "MIN" => opts.min = true,
                    "MAX" => opts.max = true,
                    "COUNT" => opts.count = true,
                    "ALL" => opts.all = true,
                    _ => {}
                }
            }
        }
        return (opts, &tokens[2..]);
    }
    (EsearchOptions::default(), tokens)
}

/// Evaluates full RFC 9051 IMAP SEARCH criteria against messages, using Tantivy FTS for TEXT/BODY when available.
pub fn eval_imap_search<S: std::hash::BuildHasher>(
    account: &str,
    mailbox_id: MailboxId,
    messages: &[MessageMeta],
    bodies: &HashMap<u32, String, S>,
    fts: Option<&FtsIndex>,
    tokens: &[String],
) -> Vec<u32> {
    let mut start = 0;
    if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("CHARSET") {
        start = 2;
    }
    let criteria = &tokens[start..];
    if criteria.is_empty() {
        return messages.iter().map(|m| m.uid).collect();
    }

    let ctx = SearchCtx {
        account,
        mailbox_id,
        messages,
        bodies,
        fts,
    };
    let mut pos = 0;
    let mut current: HashSet<u32> = messages.iter().map(|m| m.uid).collect();
    while pos < criteria.len() {
        let matched = eval_one_criterion(&ctx, criteria, &mut pos);
        current.retain(|uid| matched.contains(uid));
    }
    messages
        .iter()
        .filter(|m| current.contains(&m.uid))
        .map(|m| m.uid)
        .collect()
}

struct SearchCtx<'a, S: std::hash::BuildHasher> {
    account: &'a str,
    mailbox_id: MailboxId,
    messages: &'a [MessageMeta],
    bodies: &'a HashMap<u32, String, S>,
    fts: Option<&'a FtsIndex>,
}

fn eval_one_criterion<S: std::hash::BuildHasher>(
    ctx: &SearchCtx<'_, S>,
    tokens: &[String],
    pos: &mut usize,
) -> HashSet<u32> {
    let all_uids: HashSet<u32> = ctx.messages.iter().map(|m| m.uid).collect();
    let Some(tok) = tokens.get(*pos) else {
        return all_uids;
    };
    *pos += 1;

    if tok.starts_with('(') && tok.ends_with(')') {
        let inner = parse_paren_list(tok);
        let mut inner_pos = 0;
        let mut acc = all_uids;
        while inner_pos < inner.len() {
            let sub = eval_one_criterion(ctx, &inner, &mut inner_pos);
            acc.retain(|u| sub.contains(u));
        }
        return acc;
    }

    let upper = tok.to_ascii_uppercase();
    match upper.as_str() {
        "ALL" => all_uids,
        "SEEN" => filter_flag(ctx.messages, &Flag::Seen, true),
        "UNSEEN" => filter_flag(ctx.messages, &Flag::Seen, false),
        "FLAGGED" => filter_flag(ctx.messages, &Flag::Flagged, true),
        "UNFLAGGED" => filter_flag(ctx.messages, &Flag::Flagged, false),
        "ANSWERED" => filter_flag(ctx.messages, &Flag::Answered, true),
        "UNANSWERED" => filter_flag(ctx.messages, &Flag::Answered, false),
        "DELETED" => filter_flag(ctx.messages, &Flag::Deleted, true),
        "UNDELETED" => filter_flag(ctx.messages, &Flag::Deleted, false),
        "DRAFT" => filter_flag(ctx.messages, &Flag::Draft, true),
        "UNDRAFT" => filter_flag(ctx.messages, &Flag::Draft, false),
        "RECENT" | "NEW" => filter_flag(ctx.messages, &Flag::Recent, true),
        "OLD" => filter_flag(ctx.messages, &Flag::Recent, false),
        "NOT" => {
            let sub = eval_one_criterion(ctx, tokens, pos);
            all_uids.difference(&sub).copied().collect()
        }
        "OR" => {
            let left = eval_one_criterion(ctx, tokens, pos);
            let right = eval_one_criterion(ctx, tokens, pos);
            left.union(&right).copied().collect()
        }
        "KEYWORD" => {
            let kw = next_tok(tokens, pos);
            filter_flag(ctx.messages, &Flag::parse_imap(&kw), true)
        }
        "UNKEYWORD" => {
            let kw = next_tok(tokens, pos);
            filter_flag(ctx.messages, &Flag::parse_imap(&kw), false)
        }
        "FROM" => {
            let needle = next_tok(tokens, pos).to_ascii_lowercase();
            ctx.messages
                .iter()
                .filter(|m| m.headers.from.to_ascii_lowercase().contains(&needle))
                .map(|m| m.uid)
                .collect()
        }
        "TO" => {
            let needle = next_tok(tokens, pos).to_ascii_lowercase();
            ctx.messages
                .iter()
                .filter(|m| {
                    m.headers
                        .to
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(&needle))
                })
                .map(|m| m.uid)
                .collect()
        }
        "CC" => {
            let needle = next_tok(tokens, pos).to_ascii_lowercase();
            ctx.messages
                .iter()
                .filter(|m| {
                    m.headers
                        .cc
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(&needle))
                })
                .map(|m| m.uid)
                .collect()
        }
        "SUBJECT" => {
            let needle = next_tok(tokens, pos).to_ascii_lowercase();
            ctx.messages
                .iter()
                .filter(|m| m.headers.subject.to_ascii_lowercase().contains(&needle))
                .map(|m| m.uid)
                .collect()
        }
        "HEADER" => {
            let hname = next_tok(tokens, pos).to_ascii_lowercase();
            let hval = next_tok(tokens, pos).to_ascii_lowercase();
            ctx.messages
                .iter()
                .filter(|m| {
                    m.headers
                        .all
                        .iter()
                        .any(|(k, v)| k == &hname && v.to_ascii_lowercase().contains(&hval))
                })
                .map(|m| m.uid)
                .collect()
        }
        "BODY" | "TEXT" => {
            let needle = next_tok(tokens, pos);
            if let Some(index) = ctx.fts {
                if let Ok(hits) =
                    index.search(&FtsQuery::new(ctx.account, &needle).in_mailbox(ctx.mailbox_id))
                {
                    if !hits.is_empty() {
                        return hits.into_iter().map(|h| h.uid).collect();
                    }
                }
            }
            let lower = needle.to_ascii_lowercase();
            ctx.messages
                .iter()
                .filter(|m| {
                    let in_body = ctx
                        .bodies
                        .get(&m.uid)
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&lower));
                    if upper == "TEXT" {
                        in_body
                            || m.headers.subject.to_ascii_lowercase().contains(&lower)
                            || m.headers.from.to_ascii_lowercase().contains(&lower)
                    } else {
                        in_body
                    }
                })
                .map(|m| m.uid)
                .collect()
        }
        "LARGER" => {
            let n: u64 = next_tok(tokens, pos).parse().unwrap_or(0);
            ctx.messages
                .iter()
                .filter(|m| m.size > n)
                .map(|m| m.uid)
                .collect()
        }
        "SMALLER" => {
            let n: u64 = next_tok(tokens, pos).parse().unwrap_or(u64::MAX);
            ctx.messages
                .iter()
                .filter(|m| m.size < n)
                .map(|m| m.uid)
                .collect()
        }
        "MODSEQ" => {
            // Optional entry-name & entry-type-req before modseq integer (RFC 7162)
            let first = next_tok(tokens, pos);
            let min_modseq: u64 = if let Ok(v) = first.parse() {
                v
            } else {
                let _ = next_tok(tokens, pos);
                next_tok(tokens, pos).parse().unwrap_or(0)
            };
            ctx.messages
                .iter()
                .filter(|m| m.modseq >= min_modseq)
                .map(|m| m.uid)
                .collect()
        }
        "UID" => {
            let set_spec = next_tok(tokens, pos);
            let avail: Vec<u32> = ctx.messages.iter().map(|m| m.uid).collect();
            let wanted: HashSet<u32> = resolve_sequence_set(&set_spec, &avail)
                .into_iter()
                .collect();
            ctx.messages
                .iter()
                .filter(|m| wanted.contains(&m.uid))
                .map(|m| m.uid)
                .collect()
        }
        "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" => {
            let date_str = next_tok(tokens, pos);
            let Some(target) = parse_imap_date(&date_str) else {
                return HashSet::new();
            };
            ctx.messages
                .iter()
                .filter(|m| {
                    let msg_date = m.internal_date.date_naive();
                    match upper.as_str() {
                        "BEFORE" | "SENTBEFORE" => msg_date < target,
                        "ON" | "SENTON" => msg_date == target,
                        "SINCE" | "SENTSINCE" => msg_date >= target,
                        _ => false,
                    }
                })
                .map(|m| m.uid)
                .collect()
        }
        _ => {
            // Sequence set fallback (e.g. "1:5")
            if tok
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, ':' | ',' | '*'))
            {
                let avail_seqs: Vec<u32> = (1..=(ctx.messages.len() as u32)).collect();
                let seqs: HashSet<u32> =
                    resolve_sequence_set(tok, &avail_seqs).into_iter().collect();
                ctx.messages
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| seqs.contains(&((*idx as u32) + 1)))
                    .map(|(_, m)| m.uid)
                    .collect()
            } else {
                all_uids
            }
        }
    }
}

fn next_tok(tokens: &[String], pos: &mut usize) -> String {
    if let Some(t) = tokens.get(*pos) {
        *pos += 1;
        t.clone()
    } else {
        String::new()
    }
}

fn filter_flag(messages: &[MessageMeta], flag: &Flag, present: bool) -> HashSet<u32> {
    messages
        .iter()
        .filter(|m| m.flags.contains(flag) == present)
        .map(|m| m.uid)
        .collect()
}

fn parse_imap_date(raw: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(raw.trim(), "%d-%b-%Y").ok()
}

/// Evaluates RFC 5256 SORT criteria against matched messages, returning ordered UIDs.
pub fn eval_imap_sort(
    messages: &[MessageMeta],
    matched_uids: &[u32],
    criteria_raw: &str,
) -> Vec<u32> {
    let wanted: HashSet<u32> = matched_uids.iter().copied().collect();
    let mut items: Vec<&MessageMeta> = messages
        .iter()
        .filter(|m| wanted.contains(&m.uid))
        .collect();

    let raw_keys = parse_paren_list(criteria_raw);
    let mut sort_keys: Vec<(bool, String)> = Vec::new();
    let mut reverse_next = false;
    for k in raw_keys {
        let up = k.to_ascii_uppercase();
        if up == "REVERSE" {
            reverse_next = true;
        } else {
            sort_keys.push((reverse_next, up));
            reverse_next = false;
        }
    }

    items.sort_by(|a, b| {
        for (rev, key) in &sort_keys {
            let ord = match key.as_str() {
                "ARRIVAL" | "DATE" => {
                    let da: DateTime<Utc> = a.internal_date;
                    let db: DateTime<Utc> = b.internal_date;
                    da.cmp(&db)
                }
                "SIZE" => a.size.cmp(&b.size),
                "SUBJECT" => normalize_subject(&a.headers.subject)
                    .cmp(&normalize_subject(&b.headers.subject)),
                "FROM" => a
                    .headers
                    .from
                    .to_ascii_lowercase()
                    .cmp(&b.headers.from.to_ascii_lowercase()),
                "TO" => a
                    .headers
                    .to
                    .first()
                    .map(|s| s.to_ascii_lowercase())
                    .cmp(&b.headers.to.first().map(|s| s.to_ascii_lowercase())),
                _ => a.uid.cmp(&b.uid),
            };
            let ord = if *rev { ord.reverse() } else { ord };
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        a.uid.cmp(&b.uid)
    });

    items.into_iter().map(|m| m.uid).collect()
}

/// Evaluates RFC 5256 THREAD (ORDEREDSUBJECT or REFERENCES) and formats the IMAP thread tree string.
pub fn eval_imap_thread(
    messages: &[MessageMeta],
    matched_uids: &[u32],
    algorithm: &str,
    is_uid: bool,
) -> String {
    let wanted: HashSet<u32> = matched_uids.iter().copied().collect();
    let seq_by_uid: HashMap<u32, u32> = messages
        .iter()
        .enumerate()
        .map(|(i, m)| (m.uid, (i as u32) + 1))
        .collect();
    let id_of = |uid: u32| {
        if is_uid {
            uid
        } else {
            *seq_by_uid.get(&uid).unwrap_or(&uid)
        }
    };

    let matched: Vec<&MessageMeta> = messages
        .iter()
        .filter(|m| wanted.contains(&m.uid))
        .collect();

    if algorithm.eq_ignore_ascii_case("ORDEREDSUBJECT") {
        let mut groups: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for m in matched {
            let key = normalize_subject(&m.headers.subject);
            groups.entry(key).or_default().push(id_of(m.uid));
        }
        return groups.into_values().fold(String::new(), |mut acc, ids| {
            let joined = ids
                .into_iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let _ = write!(acc, "({joined})");
            acc
        });
    }

    // REFERENCES threading (RFC 5256 section 3): group by root Message-ID / In-Reply-To chain
    let mut id_to_root: HashMap<String, String> = HashMap::new();
    let mut threads: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for m in matched {
        let msg_id = m
            .headers
            .message_id
            .clone()
            .unwrap_or_else(|| format!("uid-{}", m.uid));
        let root = m
            .headers
            .in_reply_to
            .as_ref()
            .and_then(|parent| {
                id_to_root
                    .get(parent)
                    .cloned()
                    .or_else(|| Some(parent.clone()))
            })
            .unwrap_or_else(|| msg_id.clone());
        id_to_root.insert(msg_id, root.clone());
        threads.entry(root).or_default().push(id_of(m.uid));
    }

    threads.into_values().fold(String::new(), |mut acc, ids| {
        let joined = ids
            .into_iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let _ = write!(acc, "({joined})");
        acc
    })
}

fn normalize_subject(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    loop {
        if let Some(rest) = s.strip_prefix("re:") {
            s = rest.trim().to_string();
        } else if let Some(rest) = s.strip_prefix("fwd:") {
            s = rest.trim().to_string();
        } else if let Some(rest) = s.strip_prefix("fw:") {
            s = rest.trim().to_string();
        } else {
            break;
        }
    }
    s
}
