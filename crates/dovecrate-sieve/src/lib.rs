//! RFC 5228 Sieve email filtering parser & execution engine and RFC 5804 `ManageSieve` server.

pub mod ast;
pub mod eval;
pub mod managesieve;
pub mod parser;

pub use ast::{Command, MatchType, Script, SizeComparator, Test, VacationParams};
pub use eval::{evaluate, SieveAction, SieveMessage};
pub use managesieve::{handle_managesieve_session, ManageSieveConfig, ManageSieveServer};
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
    fn sieve_parse_and_evaluate_fileinto_and_size() {
        let source = r#"
            require ["fileinto", "reject", "vacation"];

            # Route newsletters to dedicated folder
            if header :contains "List-Id" "rust-lang" {
                fileinto "Lists/Rust";
                stop;
            } elsif size :over 10K {
                reject "Message too large";
            } elsif header :matches "Subject" "*URGENT*" {
                redirect "oncall@example.com";
                keep;
            } else {
                vacation :days 7 :subject "Out of office" "Back next Monday.";
            }
        "#;

        let script = parse_script(source).unwrap();

        // 1. Matches List-Id -> fileinto
        let msg1 = SieveMessage::from_raw(
            b"From: news@rust-lang.org\r\nList-Id: <rust-lang.org>\r\nSubject: Release\r\n\r\nHi",
        );
        assert_eq!(
            evaluate(&script, &msg1),
            vec![SieveAction::FileInto("Lists/Rust".into())]
        );

        // 2. Oversized message -> reject
        let mut big = b"From: a@b.com\r\nSubject: Big\r\n\r\n".to_vec();
        big.extend(vec![b'A'; 11_000]);
        let msg2 = SieveMessage::from_raw(&big);
        assert_eq!(
            evaluate(&script, &msg2),
            vec![SieveAction::Reject("Message too large".into())]
        );

        // 3. Wildcard subject -> redirect + explicit keep
        let msg3 = SieveMessage::from_raw(
            b"From: pager@example.com\r\nSubject: [URGENT] Disk full\r\n\r\nCheck host.",
        );
        assert_eq!(
            evaluate(&script, &msg3),
            vec![
                SieveAction::Redirect("oncall@example.com".into()),
                SieveAction::Keep,
            ]
        );

        // 4. Else branch -> vacation + implicit keep
        let msg4 = SieveMessage::from_raw(b"From: friend@example.com\r\nSubject: Hi\r\n\r\nHey");
        let actions4 = evaluate(&script, &msg4);
        assert_eq!(actions4.len(), 2);
        assert!(matches!(actions4[0], SieveAction::Vacation(_)));
        assert_eq!(actions4[1], SieveAction::Keep);
    }

    #[test]
    fn sieve_allof_anyof_not_discard() {
        let source = r#"
            if allof (
                header :is "X-Spam-Flag" "YES",
                not header :contains "From" "boss@example.com"
            ) {
                discard;
            }
        "#;
        let script = parse_script(source).unwrap();

        let spam =
            SieveMessage::from_raw(b"From: promo@spam.test\r\nX-Spam-Flag: YES\r\n\r\nBuy now");
        assert_eq!(evaluate(&script, &spam), vec![SieveAction::Discard]);

        let boss =
            SieveMessage::from_raw(b"From: boss@example.com\r\nX-Spam-Flag: YES\r\n\r\nImportant");
        assert_eq!(evaluate(&script, &boss), vec![SieveAction::Keep]);
    }

    #[tokio::test]
    async fn managesieve_put_and_activate_script() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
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

        // Read greeting capabilities until OK
        let mut line = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("OK") {
                break;
            }
        }

        // AUTHENTICATE PLAIN
        let payload = BASE64.encode(b"\0alice@example.com\0secret");
        w.write_all(format!("AUTHENTICATE \"PLAIN\" \"{payload}\"\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        // PUTSCRIPT
        let script =
            r#"require ["fileinto"]; if header :contains "Subject" "CI" { fileinto "Archive"; }"#;
        w.write_all(
            format!(
                "PUTSCRIPT \"default\" {{{}+}}\r\n{}\r\n",
                script.len(),
                script
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        // SETACTIVE
        w.write_all(b"SETACTIVE \"default\"\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("OK"));

        let active = store
            .get_active_sieve_script("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.name, "default");

        w.write_all(b"LOGOUT\r\n").await.unwrap();
        handle.abort();
    }
}
