/// Splits an IMAP argument string into top-level tokens, preserving
/// quoted strings and parenthesized groups as single items.
pub fn split_imap_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && chars[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        match chars[i] {
            '"' => {
                i += 1;
                let mut s = String::new();
                while i < chars.len() {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                        s.push(chars[i]);
                        i += 1;
                    } else if chars[i] == '"' {
                        i += 1;
                        break;
                    } else {
                        s.push(chars[i]);
                        i += 1;
                    }
                }
                tokens.push(s);
            }
            '(' => {
                let mut depth = 0usize;
                let start = i;
                while i < chars.len() {
                    if chars[i] == '(' {
                        depth += 1;
                    } else if chars[i] == ')' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    i += 1;
                }
                let group: String = chars[start..i].iter().collect();
                tokens.push(group);
            }
            _ => {
                let start = i;
                let mut bracket_depth = 0usize;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '[' {
                        bracket_depth += 1;
                    } else if c == ']' {
                        bracket_depth = bracket_depth.saturating_sub(1);
                    } else if c.is_ascii_whitespace() && bracket_depth == 0 {
                        break;
                    }
                    i += 1;
                }
                let atom: String = chars[start..i].iter().collect();
                tokens.push(atom);
            }
        }
    }

    tokens
}

/// Parses an IMAP literal header like `{123}` or `{123+}` -> `(size, is_non_sync)`.
pub fn parse_literal_marker(token: &str) -> Option<(usize, bool)> {
    let inner = token.strip_prefix('{')?.strip_suffix('}')?;
    if let Some(digits) = inner.strip_suffix('+') {
        Some((digits.parse().ok()?, true))
    } else {
        Some((inner.parse().ok()?, false))
    }
}

/// Parses a parenthesized IMAP list like `(\Seen \Flagged)` into items.
pub fn parse_paren_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed);
    split_imap_args(inner)
}

/// Resolves an IMAP sequence set (e.g. `1:3,5,*`) against a sorted list of available
/// numbers (either 1-based sequence numbers or UIDs).
pub fn resolve_sequence_set(spec: &str, available: &[u32]) -> Vec<u32> {
    if available.is_empty() {
        return Vec::new();
    }
    let max_val = *available.last().unwrap_or(&0);
    let mut result = Vec::new();

    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a_str, b_str)) = part.split_once(':') {
            let a = parse_seq_num(a_str, max_val);
            let b = parse_seq_num(b_str, max_val);
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            for &val in available {
                if val >= lo && val <= hi && !result.contains(&val) {
                    result.push(val);
                }
            }
        } else {
            let target = parse_seq_num(part, max_val);
            if available.contains(&target) && !result.contains(&target) {
                result.push(target);
            }
        }
    }

    result
}

fn parse_seq_num(s: &str, max_val: u32) -> u32 {
    if s.trim() == "*" {
        max_val
    } else {
        s.trim().parse().unwrap_or(0)
    }
}

/// Matches a mailbox name against an IMAP LIST wildcard pattern (`*` and `%`).
pub fn mailbox_matches_pattern(name: &str, pattern: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    wildcard_match(pattern.as_bytes(), name.as_bytes())
}

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && (pattern[pi] == b'*' || pattern[pi] == b'%') {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            if pattern[si] == b'%' && text[match_idx] == b'/' {
                return false;
            }
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && (pattern[pi] == b'*' || pattern[pi] == b'%') {
        pi += 1;
    }
    pi == pattern.len()
}
