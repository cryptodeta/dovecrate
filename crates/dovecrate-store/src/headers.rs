use crate::types::ParsedHeaders;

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

/// Parses RFC 5322 headers (handling folded continuation lines) from raw message bytes.
pub fn parse_headers(raw: &[u8]) -> ParsedHeaders {
    let (header_bytes, _) = split_headers_and_body(raw);
    let header_str = String::from_utf8_lossy(header_bytes);

    let mut unfolded: Vec<(String, String)> = Vec::new();
    for line in header_str.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, val)) = unfolded.last_mut() {
                val.push(' ');
                val.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            unfolded.push((name.trim().to_ascii_lowercase(), val.trim().to_string()));
        }
    }

    let mut parsed = ParsedHeaders::default();
    for (name, value) in &unfolded {
        match name.as_str() {
            "message-id" => parsed.message_id = Some(value.clone()),
            "subject" => parsed.subject.clone_from(value),
            "from" => parsed.from.clone_from(value),
            "to" => {
                for addr in value.split(',') {
                    let trimmed = addr.trim();
                    if !trimmed.is_empty() {
                        parsed.to.push(trimmed.to_string());
                    }
                }
            }
            "cc" => {
                for addr in value.split(',') {
                    let trimmed = addr.trim();
                    if !trimmed.is_empty() {
                        parsed.cc.push(trimmed.to_string());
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

/// Extracts a best-effort UTF-8 body text from raw message bytes.
pub fn extract_body_text(raw: &[u8]) -> String {
    let (_, body) = split_headers_and_body(raw);
    String::from_utf8_lossy(body).into_owned()
}
