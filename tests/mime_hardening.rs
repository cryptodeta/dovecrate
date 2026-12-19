#![forbid(unsafe_code)]

use dovecrate::store::{
    decode_charset_bytes, decode_rfc2047, decode_rfc2231_params, parse_headers_with_limits,
    MetricProtocol, MetricsRegistry, MimeLimits, ParsedMime,
};

#[test]
fn rfc2047_decodes_utf8_base64_iso8859_1_q_adjacent_words_and_unknown_charsets() {
    // UTF-8 Base64
    assert_eq!(
        decode_rfc2047("=?UTF-8?B?SGVsbG8g8J+MjeKAnQ==?="),
        "Hello \u{1F30D}\u{201D}"
    );

    // ISO-8859-1 Quoted-Printable with underscore-as-space
    assert_eq!(
        decode_rfc2047("=?ISO-8859-1?Q?Caf=E9_M=FCnchen?="),
        "Caf\u{00E9} M\u{00FC}nchen"
    );

    // Adjacent encoded words collapse intervening linear whitespace (RFC 2047 §6.2)
    assert_eq!(
        decode_rfc2047("=?UTF-8?Q?Hello_?=   =?UTF-8?B?V29ybGQ=?="),
        "Hello World"
    );

    // Non-encoded surrounding text preserved
    assert_eq!(
        decode_rfc2047("Re: =?UTF-8?B?U2VjdXJpdHk=?= [urgent]"),
        "Re: Security [urgent]"
    );

    // Language tag in charset (RFC 2231 §5)
    assert_eq!(decode_rfc2047("=?UTF-8*en?Q?Test_OK?="), "Test OK");

    // Unknown charset gracefully falls back without panicking
    let unknown = decode_rfc2047("=?X-UNKNOWN-999?Q?Caf=C3=A9?=");
    assert_eq!(unknown, "Caf\u{00E9}");

    // Malformed encoded-word stays intact without panicking
    let broken = decode_rfc2047("=?UTF-8?B?!!!not-base64!!!?= tail");
    assert!(broken.contains("tail"));
}

#[test]
fn rfc2231_decodes_continuations_and_extended_charset_parameters() {
    // Multi-section extended UTF-8 continuation
    let hdr = "attachment; filename*0*=utf-8'en'%E2%9C%93_; filename*1*=Q4%20Report; filename*2*=%202026.pdf";
    let params = decode_rfc2231_params(hdr);
    assert_eq!(
        params.get("filename").map(String::as_str),
        Some("\u{2713}_Q4 Report 2026.pdf")
    );

    // Single extended parameter overrides plain parameter
    let hdr2 = "attachment; filename=\"fallback.txt\"; filename*=ISO-8859-1''r%E9sum%E9.txt";
    let params2 = decode_rfc2231_params(hdr2);
    assert_eq!(
        params2.get("filename").map(String::as_str),
        Some("r\u{00E9}sum\u{00E9}.txt")
    );

    // Plain multi-section continuation
    let hdr3 = "attachment; filename*0=\"part_one_\"; filename*1=\"part_two.zip\"";
    let params3 = decode_rfc2231_params(hdr3);
    assert_eq!(
        params3.get("filename").map(String::as_str),
        Some("part_one_part_two.zip")
    );
}

#[test]
fn charset_fallback_decodes_windows_1252_and_latin1_bodies() {
    // Windows-1252 Euro sign (0x80) and smart quotes (0x93, 0x94)
    let win1252_bytes = b"Price: \x8050 \x93special\x94";
    assert_eq!(
        decode_charset_bytes(win1252_bytes, Some("windows-1252")),
        "Price: \u{20AC}50 \u{201C}special\u{201D}"
    );

    // Raw Latin-1 body in a full RFC 5322 message
    let mut raw_msg = Vec::new();
    raw_msg.extend_from_slice(
        b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: =?ISO-8859-1?Q?Facture_=E9t=E9?=\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nBonjour \xE9t\xE9 2026!",
    );
    let parsed = ParsedMime::parse(&raw_msg);
    assert_eq!(parsed.subject, "Facture \u{00E9}t\u{00E9}");
    assert!(
        parsed
            .text_body
            .as_deref()
            .unwrap_or_default()
            .contains("\u{00E9}t\u{00E9}"),
        "expected decoded Latin-1 body, got {:?}",
        parsed.text_body
    );
}

#[test]
fn malformed_boundary_recovery_and_dos_bounds_adversarial_corpus() {
    // 1. Missing closing MIME boundary still recovers text and attachment
    let truncated_multipart = b"From: sender@example.com\r\n\
To: rcpt@example.com\r\n\
Subject: Truncated MIME\r\n\
Content-Type: multipart/mixed; boundary=\"cut-here\"\r\n\
\r\n\
--cut-here\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Recovered plain body even without closing boundary.\r\n\
--cut-here\r\n\
Content-Type: application/pdf\r\n\
Content-Disposition: attachment; filename*0*=utf-8''invoice_; filename*1*=42.pdf\r\n\
\r\n\
%PDF-1.7 truncated...";
    let recovered = ParsedMime::parse(truncated_multipart);
    assert!(recovered
        .text_body
        .as_deref()
        .unwrap_or_default()
        .contains("Recovered plain body"));

    // 2. Deeply nested multipart bomb (64 levels) must respect max_nesting_depth with zero panics
    let mut nested = String::from("From: bomb@example.com\r\nSubject: Deep Nest\r\n");
    for depth in 0..64 {
        nested.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"b{depth}\"\r\n\r\n--b{depth}\r\n"
        ));
    }
    nested.push_str("Content-Type: text/plain\r\n\r\nDeep leaf\r\n");
    for depth in (0..64).rev() {
        nested.push_str(&format!("--b{depth}--\r\n"));
    }
    let limits = MimeLimits {
        max_nesting_depth: 12,
        max_parts: 32,
        max_headers: 64,
        max_header_line_bytes: 1024,
        max_raw_bytes: 2 * 1024 * 1024,
    };
    let nested_parsed = ParsedMime::parse_with_limits(nested.as_bytes(), &limits);
    assert!(nested_parsed.attachments.len() <= limits.max_parts);
    let bs = ParsedMime::imap_bodystructure(nested.as_bytes());
    assert!(!bs.is_empty());

    // 3. Part-count bomb (300 attachment parts) capped at max_parts
    let mut many_parts = String::from(
        "From: flood@example.com\r\nSubject: Parts Flood\r\nContent-Type: multipart/mixed; boundary=\"p\"\r\n\r\n",
    );
    for i in 0..300 {
        many_parts.push_str(&format!(
            "--p\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"f{i}.bin\"\r\n\r\nDATA{i}\r\n"
        ));
    }
    many_parts.push_str("--p--\r\n");
    let capped = ParsedMime::parse_with_limits(many_parts.as_bytes(), &limits);
    assert!(capped.attachments.len() <= limits.max_parts);

    // 4. Header flood (1000 headers) and giant header line (100 KB) capped by MimeLimits
    let mut header_bomb = String::new();
    for i in 0..1000 {
        header_bomb.push_str(&format!("X-Flood-{i}: {}\r\n", "A".repeat(200)));
    }
    header_bomb.push_str(&format!("X-Giant: {}\r\n\r\nBody", "B".repeat(100_000)));
    let parsed_hdrs = parse_headers_with_limits(header_bomb.as_bytes(), &limits);
    assert!(parsed_hdrs.all.len() <= limits.max_headers);
    for (_, v) in &parsed_hdrs.all {
        assert!(v.len() <= limits.max_header_line_bytes);
    }

    // 5. Adversarial binary / null-byte / empty corpus: zero panics
    let adversarial_samples: &[&[u8]] = &[
        b"",
        b"\r\n\r\n",
        b"\x00\x01\x02\xFF\xFE\xFD\x80\x93\x94",
        b"Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n----\r\n",
        b"Subject: =?UTF-8?Q?=FF=FE?=\r\n\r\n\xFF\xFE\xFD",
        b"From: <><><>\r\nTo: ::::;;;\r\nContent-Type: ;;;===***\r\n\r\n",
    ];
    for sample in adversarial_samples {
        let p = ParsedMime::parse(sample);
        let _ = p.imap_envelope();
        let _ = p.preview();
        let _ = ParsedMime::imap_bodystructure(sample);
    }
}

#[test]
fn metrics_registry_tracks_sessions_auth_and_renders_prometheus() {
    let reg = MetricsRegistry::new();
    {
        let _imap_guard = reg.track_session(MetricProtocol::Imap);
        let _jmap_guard = reg.track_session(MetricProtocol::Jmap);
        reg.record_auth(MetricProtocol::Imap, true);
        reg.record_auth(MetricProtocol::Imap, false);
        reg.record_message_delivered();
        reg.record_message_appended();
        reg.record_sieve_execution();

        let text = reg.render_prometheus(Some(42));
        assert!(text.contains("dovecrate_active_sessions{protocol=\"imap\"} 1"));
        assert!(text.contains("dovecrate_active_sessions{protocol=\"jmap\"} 1"));
        assert!(text.contains("dovecrate_auth_total{protocol=\"imap\",result=\"success\"} 1"));
        assert!(text.contains("dovecrate_auth_total{protocol=\"imap\",result=\"failure\"} 1"));
        assert!(text.contains("dovecrate_messages_delivered_total 1"));
        assert!(text.contains("dovecrate_messages_appended_total 1"));
        assert!(text.contains("dovecrate_fts_indexed_docs 42"));
        assert!(text.contains("dovecrate_sieve_executions_total 1"));
    }

    // Drop guards must bring active sessions back to 0.
    let after = reg.render_prometheus(Some(42));
    assert!(after.contains("dovecrate_active_sessions{protocol=\"imap\"} 0"));
    assert!(after.contains("dovecrate_active_sessions{protocol=\"jmap\"} 0"));
}
