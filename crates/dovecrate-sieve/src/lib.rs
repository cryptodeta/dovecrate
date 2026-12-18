#![forbid(unsafe_code)]
//! RFC 5228 Sieve email filtering engine and RFC 5804 `ManageSieve` server for dovecrate.

mod ast;
mod eval;
mod imapsieve;
mod managesieve;
mod parser;

pub use ast::{
    AddressPart, Command, MatchType, Script, SetModifier, SizeComparator, Test, VacationParams,
};
pub use eval::{evaluate, SieveAction, SieveMessage, VacationTracker};
pub use imapsieve::{
    ImapSieveCause, ImapSieveEngine, ImapSieveEvent, ImapSieveOutcome, ImapSieveRule,
    SpamLearnHook, SpamLearnSignal,
};
pub use managesieve::{ManageSieveConfig, ManageSieveServer};
pub use parser::{parse_script, ParseError};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use dovecrate_store::{InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn sieve_parse_and_evaluate_fileinto_address_flags_and_size() {
        let src = r#"
            require ["fileinto", "imap4flags", "vacation"];
            if allof (address :domain :is "From" "github.com", header :contains "Subject" "PR") {
                addflag "\\Flagged";
                fileinto "GitHub";
                stop;
            } elsif size :over 10K {
                fileinto "Large";
            } else {
                keep;
            }
        "#;

        let script = parse_script(src).unwrap();
        let raw = b"From: Bot <notifications@github.com>\r\nSubject: PR #42 opened\r\n\r\nMerged!";
        let msg = SieveMessage::from_raw(raw);
        let actions = evaluate(&script, &msg);
        assert_eq!(
            actions,
            vec![
                SieveAction::AddFlags(vec!["\\Flagged".into()]),
                SieveAction::FileInto("GitHub".into())
            ]
        );
    }

    #[test]
    fn sieve_vacation_tracker_deduplicates_per_sender() {
        let tracker = VacationTracker::new();
        let params = VacationParams {
            days: Some(7),
            subject: Some("Out of office".into()),
            from: None,
            handle: Some("ooo-dec".into()),
            reason: "On vacation".into(),
        };
        assert!(tracker.should_respond("alice@example.com", "bob@example.com", &params));
        assert!(!tracker.should_respond("alice@example.com", "bob@example.com", &params));
        assert!(tracker.should_respond("alice@example.com", "carol@example.com", &params));
        assert!(!tracker.should_respond("alice@example.com", "mailer-daemon@example.com", &params));
    }

    #[test]
    fn sieve_allof_anyof_not_discard() {
        let src = r#"
            if allof (exists "X-Spam-Flag", anyof (header :is "X-Spam-Flag" "YES", not header :contains "From" "trusted.org")) {
                discard;
            }
        "#;
        let script = parse_script(src).unwrap();
        let msg = SieveMessage::from_raw(
            b"From: bad@spam.net\r\nX-Spam-Flag: YES\r\nSubject: Offer\r\n\r\nBuy now",
        );
        assert_eq!(evaluate(&script, &msg), vec![SieveAction::Discard]);
    }

    #[tokio::test]
    async fn managesieve_put_invalid_reject_activate_list_get() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "pass123", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = ManageSieveServer::new(Arc::clone(&store), ManageSieveConfig::default());
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        // Read capability banner until OK
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("OK") {
                break;
            }
        }

        // AUTHENTICATE PLAIN
        let auth_payload = BASE64.encode(b"\0alice@example.com\0pass123");
        w.write_all(format!("AUTHENTICATE \"PLAIN\" \"{auth_payload}\"\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "auth failed: {line}");

        // PUTSCRIPT with invalid syntax must be rejected
        let bad_script = "if header :contains \"Subject\" \"x\" { unknowncmd; }";
        w.write_all(
            format!(
                "PUTSCRIPT \"bad\" {{{}+}}\r\n{bad_script}\r\n",
                bad_script.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("NO"),
            "invalid script should be rejected: {line}"
        );

        // PUTSCRIPT valid
        let script = "require [\"fileinto\"];\nif header :contains \"Subject\" \"Invoice\" { fileinto \"Billing\"; }";
        w.write_all(
            format!(
                "PUTSCRIPT \"default\" {{{}+}}\r\n{script}\r\n",
                script.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "putscript failed: {line}");

        // SETACTIVE
        w.write_all(b"SETACTIVE \"default\"\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "setactive failed: {line}");

        // LISTSCRIPTS
        w.write_all(b"LISTSCRIPTS\r\n").await.unwrap();
        let mut list_out = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            list_out.push_str(&line);
            if line.starts_with("OK") {
                break;
            }
        }
        assert!(list_out.contains("\"default\" ACTIVE"));

        // GETSCRIPT
        w.write_all(b"GETSCRIPT \"default\"\r\n").await.unwrap();
        let mut get_out = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            get_out.push_str(&line);
            if line.starts_with("OK") {
                break;
            }
        }
        assert!(get_out.contains("fileinto \"Billing\""));

        w.write_all(b"LOGOUT\r\n").await.unwrap();
        handle.abort();
    }

    #[tokio::test]
    async fn managesieve_starttls_and_checkscript_havespace() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_cfg = dovecrate_store::load_tls_server_config_from_pem(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                cert.cert.der().to_vec(),
            ))
            .unwrap();
        #[allow(deprecated)]
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );

        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "pass123", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = ManageSieveServer::new(
            Arc::clone(&store),
            ManageSieveConfig {
                tls_config: Some(server_cfg),
                ..ManageSieveConfig::default()
            },
        );
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(tcp);
        let mut line = String::new();
        let mut banner = String::new();
        loop {
            line.clear();
            br.read_line(&mut line).await.unwrap();
            banner.push_str(&line);
            if line.starts_with("OK") {
                break;
            }
        }
        assert!(banner.contains("\"STARTTLS\""));

        br.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
        line.clear();
        br.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                br.into_inner(),
            )
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(tls);
        let mut reader = BufReader::new(r);
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("OK") {
                break;
            }
        }

        let auth = BASE64.encode(b"\0alice@example.com\0pass123");
        w.write_all(format!("AUTHENTICATE \"PLAIN\" \"{auth}\"\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        w.write_all(b"HAVESPACE \"s1\" 1024\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        let valid_sieve = "keep;";
        w.write_all(
            format!(
                "CHECKSCRIPT {{{}+}}\r\n{valid_sieve}\r\n",
                valid_sieve.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        w.write_all(b"LOGOUT\r\n").await.unwrap();
        handle.abort();
    }
}

#[cfg(test)]
mod phase3_sieve_tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use dovecrate_store::{InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn sieve_variables_regex_subaddress_and_envelope() {
        let src = r#"
            require ["fileinto", "variables", "regex", "subaddress", "envelope", "imap4flags"];
            if envelope :detail :regex "to" "^([a-z0-9_-]+)$" {
                set :upperfirst "folder" "${1}";
                addflag "\\Flagged";
                fileinto "Tags/${folder}";
                stop;
            }
            if header :regex "Subject" "INV-([0-9]{4})" {
                set "invoice_id" "${1}";
                if string :is "${invoice_id}" "2026" {
                    fileinto "Invoices/2026";
                }
            }
        "#;
        let script = parse_script(src).unwrap();

        let msg1 = SieveMessage::from_raw(b"From: a@b.com\r\nSubject: Hi\r\n\r\nBody")
            .with_envelope("a@b.com", "alice+billing@example.com");
        let actions1 = evaluate(&script, &msg1);
        assert_eq!(
            actions1,
            vec![
                SieveAction::AddFlags(vec!["\\Flagged".into()]),
                SieveAction::FileInto("Tags/Billing".into()),
            ]
        );

        let msg2 = SieveMessage::from_raw(b"From: a@b.com\r\nSubject: Payment INV-2026\r\n\r\nOk")
            .with_envelope("a@b.com", "alice@example.com");
        let actions2 = evaluate(&script, &msg2);
        assert_eq!(
            actions2,
            vec![SieveAction::FileInto("Invoices/2026".into())]
        );
    }

    #[derive(Debug, Default)]
    struct RecordingLearnHook {
        signals: Mutex<Vec<SpamLearnSignal>>,
    }

    #[async_trait]
    impl SpamLearnHook for RecordingLearnHook {
        async fn on_signal(&self, signal: SpamLearnSignal) {
            if let Ok(mut g) = self.signals.lock() {
                g.push(signal);
            }
        }
    }

    #[tokio::test]
    async fn imapsieve_triggers_spam_and_ham_learning_and_custom_rules() {
        let hook = Arc::new(RecordingLearnHook::default());
        let mut engine = ImapSieveEngine::new().with_spam_learn_hook(hook.clone());
        engine
            .add_rule(
                "Junk",
                vec![ImapSieveCause::Copy],
                r#"
                    require ["environment", "imap4flags"];
                    if environment :is "imap.mailbox" "Junk" {
                        addflag "$Junk";
                    }
                "#,
            )
            .unwrap();

        let spam_ev = ImapSieveEvent {
            account: "alice@example.com".into(),
            cause: ImapSieveCause::Copy,
            mailbox: "Junk".into(),
            source_mailbox: Some("INBOX".into()),
            changed_flags: Vec::new(),
            raw_message: b"Subject: Buy cheap stuff\r\n\r\nSpam".to_vec(),
        };
        let out_spam = engine.handle_event(&spam_ev).await;
        assert_eq!(out_spam.signals.len(), 1);
        assert!(matches!(
            out_spam.signals[0],
            SpamLearnSignal::LearnSpam { .. }
        ));
        assert!(out_spam
            .actions
            .contains(&SieveAction::AddFlags(vec!["$Junk".into()])));

        let ham_ev = ImapSieveEvent {
            account: "alice@example.com".into(),
            cause: ImapSieveCause::Copy,
            mailbox: "INBOX".into(),
            source_mailbox: Some("Junk".into()),
            changed_flags: Vec::new(),
            raw_message: b"Subject: Real invoice\r\n\r\nHam".to_vec(),
        };
        let out_ham = engine.handle_event(&ham_ev).await;
        assert_eq!(out_ham.signals.len(), 1);
        assert!(matches!(
            out_ham.signals[0],
            SpamLearnSignal::LearnHam { .. }
        ));
        assert_eq!(hook.signals.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn managesieve_renamescript_preserves_active_over_tcp() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = ManageSieveServer::new(store.clone(), ManageSieveConfig::default());
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("OK") {
                break;
            }
        }

        let auth = BASE64.encode(b"\0alice@example.com\0secret");
        reader
            .get_mut()
            .write_all(format!("AUTHENTICATE \"PLAIN\" \"{auth}\"\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "auth: {line}");

        let body = "keep;\r\n";
        reader
            .get_mut()
            .write_all(format!("PUTSCRIPT \"old\" {{{}+}}\r\n{body}\r\n", body.len()).as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "put: {line}");

        reader
            .get_mut()
            .write_all(b"SETACTIVE \"old\"\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "setactive: {line}");

        reader
            .get_mut()
            .write_all(b"RENAMESCRIPT \"old\" \"renamed\"\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"), "rename: {line}");

        let active = store
            .get_active_sieve_script("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.name, "renamed");

        reader.get_mut().write_all(b"LOGOUT\r\n").await.unwrap();
        handle.abort();
    }
}
