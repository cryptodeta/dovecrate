use std::fmt::Write as _;

use mail_parser::{Address, HeaderValue, MessageParser, MimeHeaders, PartType};
use serde::{Deserialize, Serialize};

use crate::headers::{parse_headers, split_headers_and_body};

/// Parsed RFC 5322 email address for IMAP ENVELOPE and JMAP Email/get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    pub name: Option<String>,
    pub mailbox: String,
    pub host: String,
    pub email: String,
}

impl EmailAddress {
    fn from_mail_parser(addr: &mail_parser::Addr<'_>) -> Option<Self> {
        let email = addr.address()?.trim().to_string();
        let (mailbox, host) = email.split_once('@').map_or_else(
            || (email.clone(), String::new()),
            |(m, h)| (m.to_string(), h.to_string()),
        );
        Some(Self {
            name: addr.name().map(str::to_string),
            mailbox,
            host,
            email,
        })
    }

    fn imap_tuple(&self) -> String {
        format!(
            "({} NIL {} {})",
            imap_nstring(self.name.as_deref()),
            imap_quote(&self.mailbox),
            imap_quote(&self.host)
        )
    }
}

/// Metadata for a MIME attachment part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub part_id: String,
    pub filename: Option<String>,
    pub content_type: String,
    pub size_bytes: usize,
    pub content_id: Option<String>,
    pub disposition: Option<String>,
}

/// Fully parsed RFC 5322 + MIME message structure for IMAP FETCH, JMAP Email/get, and FTS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedMime {
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub subject: String,
    pub date: Option<String>,
    pub from: Vec<EmailAddress>,
    pub sender: Vec<EmailAddress>,
    pub reply_to: Vec<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub attachments: Vec<AttachmentMeta>,
    pub all_headers: Vec<(String, String)>,
}

impl ParsedMime {
    /// Parses raw RFC 5322 / MIME bytes into structured headers, bodies, and attachments.
    pub fn parse(raw: &[u8]) -> Self {
        let fallback_headers = parse_headers(raw);
        let Some(msg) = MessageParser::default().parse(raw) else {
            return Self {
                message_id: fallback_headers.message_id,
                in_reply_to: fallback_headers.in_reply_to,
                subject: fallback_headers.subject,
                date: fallback_headers.date,
                text_body: Some(
                    String::from_utf8_lossy(split_headers_and_body(raw).1).into_owned(),
                ),
                all_headers: fallback_headers.all,
                ..Self::default()
            };
        };

        let from = extract_addresses(msg.from());
        let sender = extract_addresses(msg.sender());
        let reply_to = extract_addresses(msg.reply_to());
        let to = extract_addresses(msg.to());
        let cc = extract_addresses(msg.cc());
        let bcc = extract_addresses(msg.bcc());

        let message_id = msg
            .message_id()
            .map(|id| format!("<{id}>"))
            .or(fallback_headers.message_id);

        let in_reply_to = match msg.in_reply_to() {
            HeaderValue::Text(s) => Some(format!("<{s}>")),
            HeaderValue::TextList(list) => list.first().map(|s| format!("<{s}>")),
            _ => fallback_headers.in_reply_to,
        };

        let references = match msg.references() {
            HeaderValue::Text(s) => vec![format!("<{s}>")],
            HeaderValue::TextList(list) => list.iter().map(|s| format!("<{s}>")).collect(),
            _ => Vec::new(),
        };

        let date = msg
            .date()
            .map(mail_parser::DateTime::to_rfc822)
            .or(fallback_headers.date);

        let subject = msg
            .subject()
            .map(str::to_string)
            .unwrap_or(fallback_headers.subject);

        let text_body = msg.body_text(0).map(std::borrow::Cow::into_owned);
        let html_body = msg.body_html(0).map(std::borrow::Cow::into_owned);

        let mut attachments = Vec::new();
        for (idx, part) in msg.attachments().enumerate() {
            let content_type = part.content_type().map_or_else(
                || "application/octet-stream".to_string(),
                |ct| match ct.subtype() {
                    Some(sub) => format!("{}/{}", ct.ctype(), sub),
                    None => ct.ctype().to_string(),
                },
            );
            let filename = part.attachment_name().map(str::to_string);
            let content_id = part.content_id().map(str::to_string);
            let disposition = part.content_disposition().map(|d| d.ctype().to_string());
            attachments.push(AttachmentMeta {
                part_id: format!("att-{}", idx + 1),
                filename,
                content_type,
                size_bytes: part.contents().len(),
                content_id,
                disposition,
            });
        }

        Self {
            message_id,
            in_reply_to,
            references,
            subject,
            date,
            from,
            sender,
            reply_to,
            to,
            cc,
            bcc,
            text_body,
            html_body,
            attachments,
            all_headers: fallback_headers.all,
        }
    }

    /// Formats the RFC 3501 / RFC 9051 IMAP ENVELOPE S-expression.
    pub fn imap_envelope(&self) -> String {
        let sender = if self.sender.is_empty() {
            &self.from
        } else {
            &self.sender
        };
        let reply_to = if self.reply_to.is_empty() {
            &self.from
        } else {
            &self.reply_to
        };

        format!(
            "({} {} {} {} {} {} {} {} {} {})",
            imap_nstring(self.date.as_deref()),
            imap_nstring((!self.subject.is_empty()).then_some(self.subject.as_str())),
            imap_addr_list(&self.from),
            imap_addr_list(sender),
            imap_addr_list(reply_to),
            imap_addr_list(&self.to),
            imap_addr_list(&self.cc),
            imap_addr_list(&self.bcc),
            imap_nstring(self.in_reply_to.as_deref()),
            imap_nstring(self.message_id.as_deref()),
        )
    }

    /// Returns decoded plain text suitable for Tantivy full-text indexing.
    pub fn searchable_text(&self) -> String {
        let mut out = String::new();
        if let Some(text) = &self.text_body {
            out.push_str(text);
        }
        if let Some(html) = &self.html_body {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&strip_html_tags(html));
        }
        out
    }

    /// Returns a short JMAP-style preview snippet (up to 256 chars).
    pub fn preview(&self) -> String {
        let text = self.searchable_text();
        let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        collapsed.chars().take(256).collect()
    }

    /// Computes an RFC 3501 / RFC 9051 IMAP BODYSTRUCTURE S-expression directly from raw RFC 5322 bytes.
    pub fn imap_bodystructure(raw: &[u8]) -> String {
        let Some(msg) = MessageParser::default().parse(raw) else {
            let (_, body) = split_headers_and_body(raw);
            let lines = body.iter().filter(|&&b| b == b'\n').count();
            return format!(
                "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} {})",
                body.len(),
                lines
            );
        };

        if msg.parts.is_empty() {
            let (_, body) = split_headers_and_body(raw);
            let lines = body.iter().filter(|&&b| b == b'\n').count();
            return format!(
                "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} {})",
                body.len(),
                lines
            );
        }

        format_part_bodystructure(&msg, 0)
    }
}

fn format_part_bodystructure(msg: &mail_parser::Message<'_>, part_idx: usize) -> String {
    let Some(part) = msg.parts.get(part_idx) else {
        return "(\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 0 0)".to_string();
    };

    let (ctype, subtype) = part.content_type().map_or_else(
        || ("TEXT".to_string(), "PLAIN".to_string()),
        |ct| {
            (
                ct.ctype().to_ascii_uppercase(),
                ct.subtype().unwrap_or("plain").to_ascii_uppercase(),
            )
        },
    );

    if let PartType::Multipart(children) = &part.body {
        let mut s = String::from("(");
        for &child_idx in children {
            s.push_str(&format_part_bodystructure(msg, child_idx));
        }
        let _ = write!(s, " {})", imap_quote(&subtype));
        return s;
    }

    let params = part.content_type().and_then(|ct| {
        let attrs = ct.attributes()?;
        if attrs.is_empty() {
            return None;
        }
        let pairs: Vec<String> = attrs
            .iter()
            .map(|(k, v)| format!("{} {}", imap_quote(&k.to_ascii_uppercase()), imap_quote(v)))
            .collect();
        Some(format!("({})", pairs.join(" ")))
    });
    let params_str = params.unwrap_or_else(|| {
        if ctype == "TEXT" {
            "(\"CHARSET\" \"UTF-8\")".to_string()
        } else {
            "NIL".to_string()
        }
    });

    let content_id = imap_nstring(part.content_id());
    let description = imap_nstring(part.content_description());
    let encoding = part
        .content_transfer_encoding()
        .map_or_else(|| "7BIT".to_string(), str::to_ascii_uppercase);

    let raw_slice = part.contents();
    let size = raw_slice.len();
    let lines = raw_slice.iter().filter(|&&b| b == b'\n').count();

    let disposition = part.content_disposition().map_or_else(
        || "NIL".to_string(),
        |d| {
            let disp_params = d.attributes().and_then(|attrs| {
                if attrs.is_empty() {
                    return None;
                }
                let pairs: Vec<String> = attrs
                    .iter()
                    .map(|(k, v)| {
                        format!("{} {}", imap_quote(&k.to_ascii_uppercase()), imap_quote(v))
                    })
                    .collect();
                Some(format!("({})", pairs.join(" ")))
            });
            format!(
                "({} {})",
                imap_quote(&d.ctype().to_ascii_uppercase()),
                disp_params.unwrap_or_else(|| "NIL".to_string())
            )
        },
    );

    if ctype == "TEXT" {
        format!(
            "({} {} {} {} {} {} {} {} NIL {} NIL NIL)",
            imap_quote(&ctype),
            imap_quote(&subtype),
            params_str,
            content_id,
            description,
            imap_quote(&encoding),
            size,
            lines,
            disposition
        )
    } else {
        format!(
            "({} {} {} {} {} {} {} NIL {} NIL NIL)",
            imap_quote(&ctype),
            imap_quote(&subtype),
            params_str,
            content_id,
            description,
            imap_quote(&encoding),
            size,
            disposition
        )
    }
}

/// Extracts only the requested header lines (or all except them when negate is true),
/// terminated with CRLF CRLF per RFC 3501 BODY[HEADER.FIELDS (...)].
pub fn extract_header_fields(raw: &[u8], fields: &[String], negate: bool) -> Vec<u8> {
    let (header_bytes, _) = split_headers_and_body(raw);
    let header_str = String::from_utf8_lossy(header_bytes);
    let wanted: Vec<String> = fields.iter().map(|f| f.to_ascii_lowercase()).collect();

    let mut out = String::new();
    let mut keep_current = false;

    for line in header_str.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with(' ') || clean.starts_with('\t') {
            if keep_current {
                out.push_str(clean);
                out.push_str("\r\n");
            }
        } else if let Some((name, _)) = clean.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let matched = wanted.iter().any(|w| w == &lower);
            keep_current = if negate { !matched } else { matched };
            if keep_current {
                out.push_str(clean);
                out.push_str("\r\n");
            }
        } else {
            keep_current = false;
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Extracts a numbered IMAP MIME section such as "1", "2", or "1.2".
pub fn extract_mime_part(raw: &[u8], section: &str) -> Option<Vec<u8>> {
    let msg = MessageParser::default().parse(raw)?;
    let path: Vec<usize> = section
        .split('.')
        .map(|s| s.parse::<usize>().ok())
        .collect::<Option<Vec<_>>>()?;
    if path.is_empty() {
        return None;
    }

    let mut current_idx: usize = 0;
    for (depth, &one_based) in path.iter().enumerate() {
        if one_based == 0 {
            return None;
        }
        let part = msg.parts.get(current_idx)?;
        if let PartType::Multipart(children) = &part.body {
            let child = *children.get(one_based - 1)?;
            current_idx = child;
        } else {
            if depth == 0 && one_based == 1 && path.len() == 1 {
                return Some(part.contents().to_vec());
            }
            return None;
        }
    }

    msg.parts.get(current_idx).map(|p| p.contents().to_vec())
}

/// Strips HTML tags into plain whitespace-separated text for search indexing & previews.
pub fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => {
                in_tag = false;
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_addresses(addr: Option<&Address<'_>>) -> Vec<EmailAddress> {
    let Some(addr) = addr else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match addr {
        Address::List(list) => {
            for a in list {
                if let Some(parsed) = EmailAddress::from_mail_parser(a) {
                    out.push(parsed);
                }
            }
        }
        Address::Group(groups) => {
            for g in groups {
                for a in &g.addresses {
                    if let Some(parsed) = EmailAddress::from_mail_parser(a) {
                        out.push(parsed);
                    }
                }
            }
        }
    }
    out
}

fn imap_addr_list(addrs: &[EmailAddress]) -> String {
    if addrs.is_empty() {
        return "NIL".to_string();
    }
    let items: Vec<String> = addrs.iter().map(EmailAddress::imap_tuple).collect();
    format!("({})", items.join(" "))
}

fn imap_nstring(s: Option<&str>) -> String {
    s.map_or_else(|| "NIL".to_string(), imap_quote)
}

fn imap_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}
