use dovecrate_store::parse_headers;

use crate::ast::{Command, MatchType, Script, SizeComparator, Test, VacationParams};

/// Message context evaluated against a Sieve [`Script`].
#[derive(Debug, Clone)]
pub struct SieveMessage {
    pub headers: Vec<(String, String)>,
    pub size: u64,
}

impl SieveMessage {
    /// Builds a [`SieveMessage`] from raw RFC 5322 bytes.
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
}

/// Resulting action produced by Sieve evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveAction {
    Keep,
    Discard,
    FileInto(String),
    Redirect(String),
    Reject(String),
    Vacation(VacationParams),
}

/// Evaluates a parsed [`Script`] against a [`SieveMessage`], returning the ordered actions.
///
/// Follows RFC 5228 implicit-keep semantics: if no action cancels implicit keep,
/// [`SieveAction::Keep`] is appended automatically.
pub fn evaluate(script: &Script, message: &SieveMessage) -> Vec<SieveAction> {
    let mut actions = Vec::new();
    let mut implicit_keep = true;
    let _stopped = exec_block(&script.commands, message, &mut actions, &mut implicit_keep);
    if implicit_keep && !actions.contains(&SieveAction::Keep) {
        actions.push(SieveAction::Keep);
    }
    actions
}

fn exec_block(
    commands: &[Command],
    message: &SieveMessage,
    actions: &mut Vec<SieveAction>,
    implicit_keep: &mut bool,
) -> bool {
    for cmd in commands {
        match cmd {
            Command::Require(_) => {}
            Command::Stop => return true,
            Command::Keep => {
                *implicit_keep = false;
                if !actions.contains(&SieveAction::Keep) {
                    actions.push(SieveAction::Keep);
                }
            }
            Command::Discard => {
                *implicit_keep = false;
                actions.push(SieveAction::Discard);
            }
            Command::FileInto(mailbox) => {
                *implicit_keep = false;
                actions.push(SieveAction::FileInto(mailbox.clone()));
            }
            Command::Redirect(target) => {
                *implicit_keep = false;
                actions.push(SieveAction::Redirect(target.clone()));
            }
            Command::Reject(reason) => {
                *implicit_keep = false;
                actions.push(SieveAction::Reject(reason.clone()));
            }
            Command::Vacation(params) => {
                // RFC 5230: vacation does NOT cancel implicit keep
                actions.push(SieveAction::Vacation(params.clone()));
            }
            Command::If {
                branches,
                else_branch,
            } => {
                let mut matched = false;
                for (test, block) in branches {
                    if eval_test(test, message) {
                        matched = true;
                        if exec_block(block, message, actions, implicit_keep) {
                            return true;
                        }
                        break;
                    }
                }
                if !matched {
                    if let Some(block) = else_branch {
                        if exec_block(block, message, actions, implicit_keep) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn eval_test(test: &Test, message: &SieveMessage) -> bool {
    match test {
        Test::True => true,
        Test::False => false,
        Test::Not(inner) => !eval_test(inner, message),
        Test::AllOf(list) => list.iter().all(|t| eval_test(t, message)),
        Test::AnyOf(list) => list.iter().any(|t| eval_test(t, message)),
        Test::Exists(names) => names
            .iter()
            .all(|name| !message.header_values(name).is_empty()),
        Test::Size { comparator, limit } => match comparator {
            SizeComparator::Over => message.size > *limit,
            SizeComparator::Under => message.size < *limit,
        },
        Test::Header {
            match_type,
            headers,
            keys,
        } => headers.iter().any(|h| {
            message
                .header_values(h)
                .iter()
                .any(|val| keys.iter().any(|key| match_string(*match_type, val, key)))
        }),
    }
}

fn match_string(match_type: MatchType, value: &str, pattern: &str) -> bool {
    let v = value.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    match match_type {
        MatchType::Is => v == p,
        MatchType::Contains => v.contains(&p),
        MatchType::Matches => wildcard_match(p.as_bytes(), v.as_bytes()),
    }
}

/// RFC 5228 wildcard match supporting `*` (0+ chars) and `?` (1 char).
fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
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
