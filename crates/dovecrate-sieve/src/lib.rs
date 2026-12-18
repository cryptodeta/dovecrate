#![forbid(unsafe_code)]
//! RFC 5228 Sieve email filtering engine and RFC 5804 `ManageSieve` server for dovecrate.

mod ast;
mod eval;
mod managesieve;
mod parser;

pub use ast::{AddressPart, Command, MatchType, Script, SizeComparator, Test, VacationParams};
pub use eval::{evaluate, SieveAction, SieveMessage, VacationTracker};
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
