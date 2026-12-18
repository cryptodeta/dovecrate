use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use dovecrate_store::parse_headers;

use crate::ast::{AddressPart, Command, MatchType, Script, SizeComparator, Test, VacationParams};

/// Message context evaluated against a Sieve Script.
#[derive(Debug, Clone)]
pub struct SieveMessage {
    pub headers: Vec<(String, String)>,
    pub size: u64,
}

impl SieveMessage {
    /// Builds a `SieveMessage` from raw RFC 5322 bytes.
    pub fn from_raw(raw: &[u8]) -> Self {
        let parsed = parse_headers(raw);
        Self {
            headers: parsed.all,
            size: raw.len() as u64,
        }
    }

    fn header_values(&self, name: &str) -> Vec<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| k == &lower)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns the first From address extracted from headers, if present.
    pub fn sender_address(&self) -> Option<String> {
        self.header_values("from")
            .into_iter()
            .flat_map(extract_emails_from_header)
            .next()
    }
}

/// Resulting action produced by evaluating a Sieve script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveAction {
    Keep,
    Discard,
    FileInto(String),
    Redirect(String),
    Reject(String),
    AddFlags(Vec<String>),
    SetFlags(Vec<String>),
    Vacation(VacationParams),
}

/// Thread-safe RFC 5230 vacation auto-responder deduplication tracker.
///
/// Ensures an account only sends one vacation reply per (sender, handle/subject)
/// within the configured :days window (default 7 days).
#[derive(Debug, Default)]
pub struct VacationTracker {
    sent: Mutex<HashMap<(String, String, String), DateTime<Utc>>>,
}

impl VacationTracker {
    /// Creates an empty vacation tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if a vacation auto-reply should be sent and records the send timestamp.
    /// Returns false if a reply was already sent within the configured days window.
    pub fn should_respond(&self, account: &str, sender: &str, params: &VacationParams) -> bool {
        let sender_norm = sender.trim().to_ascii_lowercase();
        if sender_norm.is_empty()
            || sender_norm.starts_with("mailer-daemon@")
            || sender_norm.starts_with("postmaster@")
        {
            return false;
        }
        let handle = params
            .handle
            .clone()
            .or_else(|| params.subject.clone())
            .unwrap_or_else(|| params.reason.clone());
        let key = (account.to_ascii_lowercase(), sender_norm, handle);
        let window = Duration::days(i64::from(params.days.unwrap_or(7).max(1)));
        let now = Utc::now();

        let Ok(mut guard) = self.sent.lock() else {
            return false;
        };
        if let Some(&last_sent) = guard.get(&key) {
            if now.signed_duration_since(last_sent) < window {
                return false;
            }
        }
        guard.insert(key, now);
        true
    }
}

/// Evaluates a parsed Sieve Script against msg, returning the ordered list of actions.
///
/// If no explicit delivery action (keep, discard, fileinto, reject, redirect) is triggered,
/// RFC 5228 mandates an implicit Keep.
pub fn evaluate(script: &Script, msg: &SieveMessage) -> Vec<SieveAction> {
    let mut actions = Vec::new();
    let mut stopped = false;
    eval_block(&script.commands, msg, &mut actions, &mut stopped);

    let has_explicit_delivery = actions.iter().any(|a| {
        matches!(
            a,
            SieveAction::Keep
                | SieveAction::Discard
                | SieveAction::FileInto(_)
                | SieveAction::Reject(_)
                | SieveAction::Redirect(_)
        )
    });

    if !has_explicit_delivery {
        actions.push(SieveAction::Keep);
    }

    actions
}

fn eval_block(
    commands: &[Command],
    msg: &SieveMessage,
    actions: &mut Vec<SieveAction>,
    stopped: &mut bool,
) {
    for cmd in commands {
        if *stopped {
            return;
        }
        match cmd {
            Command::Require(_) => {}
            Command::Keep => actions.push(SieveAction::Keep),
            Command::Discard => actions.push(SieveAction::Discard),
            Command::Stop => {
                *stopped = true;
                return;
            }
            Command::FileInto(mb) => actions.push(SieveAction::FileInto(mb.clone())),
            Command::Redirect(addr) => actions.push(SieveAction::Redirect(addr.clone())),
            Command::Reject(reason) => actions.push(SieveAction::Reject(reason.clone())),
            Command::AddFlag(flags) => actions.push(SieveAction::AddFlags(flags.clone())),
            Command::SetFlag(flags) => actions.push(SieveAction::SetFlags(flags.clone())),
            Command::Vacation(params) => actions.push(SieveAction::Vacation(params.clone())),
            Command::If {
                branches,
                else_branch,
            } => {
                let mut matched = false;
                for (test, block) in branches {
                    if eval_test(test, msg) {
                        eval_block(block, msg, actions, stopped);
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    if let Some(block) = else_branch {
                        eval_block(block, msg, actions, stopped);
                    }
                }
            }
        }
    }
}

fn eval_test(test: &Test, msg: &SieveMessage) -> bool {
    match test {
        Test::True => true,
        Test::False => false,
        Test::Not(inner) => !eval_test(inner, msg),
        Test::AllOf(tests) => tests.iter().all(|t| eval_test(t, msg)),
        Test::AnyOf(tests) => tests.iter().any(|t| eval_test(t, msg)),
        Test::Exists(headers) => headers.iter().all(|h| !msg.header_values(h).is_empty()),
        Test::Header {
            match_type,
            headers,
            keys,
        } => {
            for h in headers {
                for val in msg.header_values(h) {
                    for key in keys {
                        if match_string(*match_type, val, key) {
                            return true;
                        }
                    }
                }
            }
            false
        }
        Test::Address {
            part,
            match_type,
            headers,
            keys,
        } => {
            for h in headers {
                for val in msg.header_values(h) {
                    for addr in extract_emails_from_header(val) {
                        let candidate = match part {
                            AddressPart::All => addr.as_str(),
                            AddressPart::LocalPart => {
                                addr.split_once('@').map_or(addr.as_str(), |(l, _)| l)
                            }
                            AddressPart::Domain => addr.split_once('@').map_or("", |(_, d)| d),
                        };
                        for key in keys {
                            if match_string(*match_type, candidate, key) {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        }
        Test::Size { comparator, limit } => match comparator {
            SizeComparator::Over => msg.size > *limit,
            SizeComparator::Under => msg.size < *limit,
        },
    }
}

fn extract_emails_from_header(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if let (Some(start), Some(end)) = (trimmed.find('<'), trimmed.rfind('>')) {
            if end > start + 1 {
                out.push(trimmed[start + 1..end].trim().to_string());
                continue;
            }
        }
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn match_string(match_type: MatchType, haystack: &str, needle: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    match match_type {
        MatchType::Is => h == n,
        MatchType::Contains => h.contains(&n),
        MatchType::Matches => wildcard_match(n.as_bytes(), h.as_bytes()),
    }
}

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let (mut star_idx, mut match_idx) = (None, 0);

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }

    pi == pattern.len()
}
