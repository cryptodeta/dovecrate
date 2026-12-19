use std::collections::BTreeMap;

use crate::store::types::ParsedHeaders;

/// Strict `DoS` bounds enforced while parsing untrusted RFC 5322 headers and MIME trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MimeLimits {
    /// Maximum MIME multipart nesting depth before recursing stops.
    pub max_nesting_depth: usize,
    /// Maximum MIME parts extracted per message.
    pub max_parts: usize,
    /// Maximum number of top-level headers parsed.
    pub max_headers: usize,
    /// Maximum byte length of a single unfolded header line.
    pub max_header_line_bytes: usize,
    /// Maximum raw message size accepted by the MIME parser (slices beyond this are bounded).
    pub max_raw_bytes: usize,
}

impl Default for MimeLimits {
    fn default() -> Self {
        Self {
            max_nesting_depth: 16,
            max_parts: 128,
            max_headers: 512,
            max_header_line_bytes: 65_536,
            max_raw_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Windows-1252 code points for bytes 0x80..=0x9F.
const WINDOWS_1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Decodes raw bytes using the declared charset with graceful fallback for UTF-8, ISO-8859-1,
/// Windows-1252, and unknown/legacy encodings. Never panics.
#[must_use]
pub fn decode_charset_bytes(bytes: &[u8], charset: Option<&str>) -> String {
    let normalized = charset
        .map(|c| {
            c.split('*')
                .next()
                .unwrap_or(c)
                .trim()
                .trim_matches('"')
                .to_ascii_lowercase()
        })
        .unwrap_or_default();

    match normalized.as_str() {
        "" | "utf-8" | "utf8" | "us-ascii" | "ascii" => match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => {
                // If no explicit UTF-8 charset was requested and bytes contain 0x80..=0x9F
                // Windows-1252 punctuation or Latin-1 bytes, decode cleanly via Windows-1252.
                if normalized.is_empty() {
                    decode_windows_1252(bytes)
                } else {
                    String::from_utf8_lossy(bytes).into_owned()
                }
            }
        },
        "iso-8859-1" | "iso_8859-1" | "latin1" | "latin-1" | "l1" | "csisolatin1" => {
            decode_latin1(bytes)
        }
        "windows-1252" | "cp1252" | "win-1252" | "win1252" | "x-cp1252" | "ansi_x3.4-1968" => {
            decode_windows_1252(bytes)
        }
        _ => {
            // Unknown charset: prefer valid UTF-8 if it happens to be UTF-8, otherwise Windows-1252/Latin-1.
            match std::str::from_utf8(bytes) {
                Ok(s) => s.to_string(),
                Err(_) => decode_windows_1252(bytes),
            }
        }
    }
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn decode_windows_1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x80..=0x9F).contains(&b) {
            out.push(WINDOWS_1252_HIGH[usize::from(b - 0x80)]);
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Decodes RFC 2047 encoded-words (`=?charset?B?...?=` and `=?charset?Q?...?=`) in a header value.
///
/// Adjacent encoded words separated solely by linear whitespace have that intervening whitespace
/// collapsed per RFC 2047 §6.2. Malformed tokens and unknown charsets degrade gracefully.
#[must_use]
pub fn decode_rfc2047(input: &str) -> String {
    if !input.contains("=?") {
        return input.to_string();
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut out = String::with_capacity(len);
    let mut prev_was_encoded = false;

    while pos < len {
        // Peek for optional linear whitespace followed by an encoded-word.
        let ws_start = pos;
        while pos < len && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        let ws_slice = &input[ws_start..pos];

        if let Some((decoded, next_pos)) = parse_encoded_word(input, pos) {
            // Per RFC 2047 §6.2, ignore linear whitespace between adjacent encoded words.
            if !prev_was_encoded {
                out.push_str(ws_slice);
            }
            out.push_str(&decoded);
            pos = next_pos;
            prev_was_encoded = true;
            continue;
        }

        // Not an encoded word: emit whitespace and advance to next potential `=?`.
        out.push_str(ws_slice);
        prev_was_encoded = false;

        if pos >= len {
            break;
        }

        // Advance one char (or up to next whitespace / '=?' boundary).
        let rest = &input[pos..];
        let mut chars = rest.chars();
        if let Some(ch) = chars.next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn parse_encoded_word(input: &str, start: usize) -> Option<(String, usize)> {
    let rest = input.get(start..)?;
    if !rest.starts_with("=?") {
        return None;
    }
    let after_prefix = rest.get(2..)?;
    let q1 = after_prefix.find('?')?;
    let charset = &after_prefix[..q1];
    if charset.is_empty() || charset.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let after_q1 = after_prefix.get(q1 + 1..)?;
    let q2 = after_q1.find('?')?;
    let encoding = &after_q1[..q2];
    if encoding.len() != 1 {
        return None;
    }

    let after_q2 = after_q1.get(q2 + 1..)?;
    let end_rel = after_q2.find("?=")?;
    let encoded_text = &after_q2[..end_rel];
    // RFC 2047 §2 forbids raw spaces inside encoded-text.
    if encoded_text.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let raw_bytes = match encoding.as_bytes()[0].to_ascii_uppercase() {
        b'B' => decode_base64_lenient(encoded_text)?,
        b'Q' => decode_q_encoding(encoded_text),
        _ => return None,
    };

    let decoded = decode_charset_bytes(&raw_bytes, Some(charset));
    let total_consumed = 2 + q1 + 1 + q2 + 1 + end_rel + 2;
    Some((decoded, start + total_consumed))
}

fn decode_base64_lenient(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((s.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn decode_q_encoding(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'=');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Parses MIME header parameters with full RFC 2231 continuation and charset/percent decoding
/// (e.g. `filename*0*=utf-8''%E2%9C%93_; filename*1*=report%20final.pdf`).
///
/// Returned keys are lowercased parameter names without `*` or section suffixes.
#[must_use]
pub fn decode_rfc2231_params(header_value: &str) -> BTreeMap<String, String> {
    let mut plain: BTreeMap<String, String> = BTreeMap::new();
    let mut single_ext: BTreeMap<String, String> = BTreeMap::new();
    // base_name -> (section_index -> (is_extended, raw_value))
    let mut continuations: BTreeMap<String, BTreeMap<usize, (bool, String)>> = BTreeMap::new();

    for segment in split_header_params(header_value).into_iter().skip(1) {
        let Some((raw_key, raw_val)) = segment.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = unquote_param_value(raw_val.trim());
        if key.is_empty() {
            continue;
        }

        if let Some((base, rest)) = key.split_once('*') {
            if rest.is_empty() {
                // Single extended parameter: `filename*=UTF-8''hello%20world.pdf`
                single_ext.insert(base.to_string(), decode_rfc2231_ext_value(&val));
            } else {
                let (idx_str, is_ext) = match rest.strip_suffix('*') {
                    Some(stripped) => (stripped, true),
                    None => (rest, false),
                };
                if let Ok(idx) = idx_str.parse::<usize>() {
                    continuations
                        .entry(base.to_string())
                        .or_default()
                        .insert(idx, (is_ext, val));
                }
            }
        } else {
            plain.insert(key, decode_rfc2047(&val));
        }
    }

    let mut result = plain;

    // Reassemble multi-section continuations.
    for (base, sections) in continuations {
        let mut charset: Option<String> = None;
        let mut raw_bytes: Vec<u8> = Vec::new();
        let mut any_ext = false;

        for (pos, (_idx, (is_ext, val))) in sections.into_iter().enumerate() {
            if is_ext {
                any_ext = true;
                let value_part = if pos == 0 {
                    if let Some((cs, rest)) = split_rfc2231_charset_lang(&val) {
                        charset = Some(cs);
                        rest
                    } else {
                        val.as_str()
                    }
                } else {
                    val.as_str()
                };
                raw_bytes.extend_from_slice(&percent_decode(value_part));
            } else {
                raw_bytes.extend_from_slice(val.as_bytes());
            }
        }

        let assembled = if any_ext {
            decode_charset_bytes(&raw_bytes, charset.as_deref())
        } else {
            decode_rfc2047(&String::from_utf8_lossy(&raw_bytes))
        };
        result.insert(base, assembled);
    }

    // Single extended parameters (`name*=`) override plain `name=`.
    for (base, val) in single_ext {
        result.insert(base, val);
    }

    result
}

fn split_rfc2231_charset_lang(val: &str) -> Option<(String, &str)> {
    let q1 = val.find('\'')?;
    let rest1 = val.get(q1 + 1..)?;
    let q2 = rest1.find('\'')?;
    let charset = val[..q1].trim().to_string();
    let encoded = rest1.get(q2 + 1..)?;
    Some((charset, encoded))
}

fn decode_rfc2231_ext_value(val: &str) -> String {
    if let Some((charset, encoded)) = split_rfc2231_charset_lang(val) {
        let decoded_bytes = percent_decode(encoded);
        decode_charset_bytes(
            &decoded_bytes,
            (!charset.is_empty()).then_some(charset.as_str()),
        )
    } else {
        decode_charset_bytes(&percent_decode(val), Some("utf-8"))
    }
}

fn split_header_params(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(input[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= input.len() {
        parts.push(input[start..].trim());
    }
    parts
}

fn unquote_param_value(val: &str) -> String {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = &val[1..val.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        val.to_string()
    }
}

/// Splits a raw RFC 5322 message into `(raw_headers, raw_body)`.
pub fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[])
    }
}

/// Parses RFC 5322 headers (handling folded continuation lines and RFC 2047 decoding)
/// from raw message bytes using default `DoS` limits.
pub fn parse_headers(raw: &[u8]) -> ParsedHeaders {
    parse_headers_with_limits(raw, &MimeLimits::default())
}

/// Parses RFC 5322 headers with explicit `DoS` limits (max header count & max unfolded line size).
pub fn parse_headers_with_limits(raw: &[u8], limits: &MimeLimits) -> ParsedHeaders {
    let bounded = &raw[..raw.len().min(limits.max_raw_bytes)];
    let (header_bytes, _) = split_headers_and_body(bounded);
    let header_str = String::from_utf8_lossy(header_bytes);

    let mut unfolded: Vec<(String, String)> = Vec::new();
    for line in header_str.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, val)) = unfolded.last_mut() {
                let trimmed = line.trim();
                if val.len() < limits.max_header_line_bytes {
                    let remaining = limits.max_header_line_bytes.saturating_sub(val.len());
                    if remaining > 1 {
                        val.push(' ');
                        let take = truncate_utf8_prefix(trimmed, remaining - 1);
                        val.push_str(take);
                    }
                }
            }
        } else if let Some((name, val)) = line.split_once(':') {
            if unfolded.len() >= limits.max_headers {
                break;
            }
            let key = name.trim().to_ascii_lowercase();
            let trimmed_val = val.trim();
            let bounded_val = truncate_utf8_prefix(trimmed_val, limits.max_header_line_bytes);
            unfolded.push((key, bounded_val.to_string()));
        }
    }

    let mut parsed = ParsedHeaders::default();
    for (name, value) in &unfolded {
        match name.as_str() {
            "message-id" => parsed.message_id = Some(value.clone()),
            "subject" => parsed.subject = decode_rfc2047(value),
            "from" => parsed.from = decode_rfc2047(value),
            "to" => {
                for addr in value.split(',') {
                    let trimmed = decode_rfc2047(addr.trim());
                    if !trimmed.is_empty() {
                        parsed.to.push(trimmed);
                    }
                }
            }
            "cc" => {
                for addr in value.split(',') {
                    let trimmed = decode_rfc2047(addr.trim());
                    if !trimmed.is_empty() {
                        parsed.cc.push(trimmed);
                    }
                }
            }
            "date" => parsed.date = Some(value.clone()),
            "in-reply-to" => parsed.in_reply_to = Some(value.clone()),
            "content-type" => parsed.content_type = Some(value.clone()),
            _ => {}
        }
    }
    parsed.all = unfolded;
    parsed
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Extracts a best-effort decoded body text from raw message bytes.
pub fn extract_body_text(raw: &[u8]) -> String {
    let headers = parse_headers(raw);
    let charset = headers
        .content_type
        .as_deref()
        .and_then(|ct| decode_rfc2231_params(ct).remove("charset"));
    let (_, body) = split_headers_and_body(raw);
    decode_charset_bytes(body, charset.as_deref())
}
