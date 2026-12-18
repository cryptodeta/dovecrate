#![forbid(unsafe_code)]
//! Async Tokio IMAP4rev1/rev2 + IMAPS + STARTTLS + IDLE server for dovecrate.

pub mod parser;
pub mod server;

pub use server::{handle_imap_session, ImapConfig, ImapServer};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use dovecrate_fts::FtsIndex;
    use dovecrate_lmtp::{LmtpConfig, LmtpServer};
    use dovecrate_store::{
        load_tls_server_config_from_pem, InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES,
    };
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    use super::*;

    async fn read_until_tag<R: AsyncBufReadExt + Unpin>(reader: &mut R, tag: &str) -> Vec<String> {
        let mut lines = Vec::new();
        let mut buf = String::new();
        loop {
            buf.clear();
            let n = reader.read_line(&mut buf).await.unwrap();
            assert!(n > 0, "EOF before tag {tag}");
            let trimmed = buf.trim_end_matches(['\r', '\n']).to_string();
            let done = trimmed.starts_with(&format!("{tag} "));
            lines.push(trimmed);
            if done {
                break;
            }
        }
        lines
    }

    fn test_tls_pair() -> (Arc<rustls::ServerConfig>, Arc<ClientConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let server_cfg =
            load_tls_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(cert.cert.der().to_vec()))
            .unwrap();
        #[allow(deprecated)]
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        (server_cfg, client_cfg)
    }

    #[tokio::test]
    async fn imap_e2e_lmtp_sieve_fts_envelope_bodystructure_peek_move_expunge() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        store
            .put_sieve_script(
                "alice@example.com",
                "main",
                r#"require ["fileinto"]; if header :contains "Subject" "Quarterly" { fileinto "Finance"; }"#,
            )
            .await
            .unwrap();
        store
            .set_active_sieve_script("alice@example.com", Some("main"))
            .await
            .unwrap();

        let lmtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lmtp_addr = lmtp_listener.local_addr().unwrap();
        let lmtp_server = LmtpServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            LmtpConfig::default(),
        );
        let lmtp_handle = tokio::spawn(async move {
            let _ = lmtp_server.serve(lmtp_listener).await;
        });

        let imap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imap_addr = imap_listener.local_addr().unwrap();
        let imap_server = ImapServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            ImapConfig::default(),
        );
        let imap_handle = tokio::spawn(async move {
            let _ = imap_server.serve(imap_listener).await;
        });

        {
            let stream = TcpStream::connect(lmtp_addr).await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"LHLO mx.example.com\r\n").await.unwrap();
            loop {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if line.starts_with("250 ") {
                    break;
                }
            }
            w.write_all(b"MAIL FROM:<cfo@example.com>\r\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"RCPT TO:<alice@example.com>\r\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"DATA\r\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let raw_mail = concat!(
                "From: CFO <cfo@example.com>\r\n",
                "To: Alice <alice@example.com>\r\n",
                "Subject: Quarterly Revenue Report\r\n",
                "Message-ID: <q4-rev@example.com>\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/alternative; boundary=\"alt1\"\r\n",
                "\r\n",
                "--alt1\r\n",
                "Content-Type: text/plain; charset=\"utf-8\"\r\n",
                "\r\n",
                "Revenue grew by 42 percent this quarter.\r\n",
                "--alt1\r\n",
                "Content-Type: text/html; charset=\"utf-8\"\r\n",
                "\r\n",
                "<p>Revenue grew by <b>42 percent</b>.</p>\r\n",
                "--alt1--\r\n",
                ".\r\n"
            );
            w.write_all(raw_mail.as_bytes()).await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("250 2.0.0") && line.contains("Finance"));
            w.write_all(b"QUIT\r\n").await.unwrap();
        }

        let stream = TcpStream::connect(imap_addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut greeting = String::new();
        reader.read_line(&mut greeting).await.unwrap();
        assert!(greeting.contains("IDLE"));

        w.write_all(b"A01 LOGIN alice@example.com secret\r\n")
            .await
            .unwrap();
        assert!(read_until_tag(&mut reader, "A01")
            .await
            .last()
            .unwrap()
            .starts_with("A01 OK"));

        w.write_all(b"A02 LIST \"\" \"*\" RETURN (STATUS (MESSAGES UNSEEN))\r\n")
            .await
            .unwrap();
        let list_resp = read_until_tag(&mut reader, "A02").await.join("\n");
        assert!(list_resp.contains("* STATUS \"Finance\" (MESSAGES 1 UNSEEN 1)"));

        w.write_all(b"A03 SELECT Finance\r\n").await.unwrap();
        let sel = read_until_tag(&mut reader, "A03").await;
        assert!(sel.iter().any(|l| l == "* 1 EXISTS"));

        w.write_all(b"A04 UID SEARCH TEXT revenue\r\n")
            .await
            .unwrap();
        let srch = read_until_tag(&mut reader, "A04").await;
        assert!(srch.iter().any(|l| l == "* SEARCH 1"));

        w.write_all(
            b"A05 FETCH 1 (UID ENVELOPE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (Subject From)])\r\n",
        )
        .await
        .unwrap();
        let fetched = read_until_tag(&mut reader, "A05").await.join("\n");
        assert!(fetched.contains("ENVELOPE"));
        assert!(fetched.contains("Quarterly Revenue Report"));
        assert!(fetched.contains("BODYSTRUCTURE"));
        assert!(fetched.contains("ALTERNATIVE"));
        assert!(fetched.contains("Subject: Quarterly Revenue Report"));

        w.write_all(b"A06 MOVE 1 Archive\r\n").await.unwrap();
        let mv = read_until_tag(&mut reader, "A06").await;
        assert!(mv.iter().any(|l| l == "* 1 EXPUNGE"));
        assert!(mv.last().unwrap().contains("COPYUID"));

        w.write_all(b"A07 LOGOUT\r\n").await.unwrap();
        let _ = read_until_tag(&mut reader, "A07").await;

        lmtp_handle.abort();
        imap_handle.abort();
    }

    #[tokio::test]
    async fn imap_live_idle_receives_exists_on_concurrent_lmtp_delivery() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let lmtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lmtp_addr = lmtp_listener.local_addr().unwrap();
        let lmtp_server = LmtpServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            LmtpConfig::default(),
        );
        let lmtp_handle = tokio::spawn(async move {
            let _ = lmtp_server.serve(lmtp_listener).await;
        });

        let imap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imap_addr = imap_listener.local_addr().unwrap();
        let imap_server = ImapServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            ImapConfig::default(),
        );
        let imap_handle = tokio::spawn(async move {
            let _ = imap_server.serve(imap_listener).await;
        });

        let stream = TcpStream::connect(imap_addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        w.write_all(b"I01 LOGIN alice@example.com secret\r\n")
            .await
            .unwrap();
        let _ = read_until_tag(&mut reader, "I01").await;

        w.write_all(b"I02 SELECT INBOX\r\n").await.unwrap();
        let _ = read_until_tag(&mut reader, "I02").await;

        w.write_all(b"I03 IDLE\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("+ idling"),
            "expected + idling, got: {line}"
        );

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let s = TcpStream::connect(lmtp_addr).await.unwrap();
            let (lr, mut lw) = s.into_split();
            let mut lreader = BufReader::new(lr);
            let mut l = String::new();
            lreader.read_line(&mut l).await.unwrap();
            lw.write_all(b"LHLO test\r\n").await.unwrap();
            loop {
                l.clear();
                lreader.read_line(&mut l).await.unwrap();
                if l.starts_with("250 ") {
                    break;
                }
            }
            lw.write_all(b"MAIL FROM:<ping@example.com>\r\n")
                .await
                .unwrap();
            l.clear();
            lreader.read_line(&mut l).await.unwrap();
            lw.write_all(b"RCPT TO:<alice@example.com>\r\n")
                .await
                .unwrap();
            l.clear();
            lreader.read_line(&mut l).await.unwrap();
            lw.write_all(b"DATA\r\n").await.unwrap();
            l.clear();
            lreader.read_line(&mut l).await.unwrap();
            lw.write_all(
                b"From: ping@example.com\r\nSubject: Realtime Push\r\n\r\nHello IDLE!\r\n.\r\n",
            )
            .await
            .unwrap();
            l.clear();
            lreader.read_line(&mut l).await.unwrap();
            lw.write_all(b"QUIT\r\n").await.unwrap();
        });

        // Client should immediately receive "* 1 EXISTS" while idling
        line.clear();
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(line.trim(), "* 1 EXISTS");

        w.write_all(b"DONE\r\n").await.unwrap();
        let done_lines = read_until_tag(&mut reader, "I03").await;
        assert!(done_lines.last().unwrap().starts_with("I03 OK"));

        lmtp_handle.abort();
        imap_handle.abort();
    }

    #[tokio::test]
    async fn imap_starttls_and_implicit_imaps() {
        let (server_cfg, client_cfg) = test_tls_pair();
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let imaps_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let imaps_addr = imaps_listener.local_addr().unwrap();
        let imaps_server = ImapServer::new(
            Arc::clone(&store),
            None,
            ImapConfig {
                tls_config: Some(Arc::clone(&server_cfg)),
                implicit_tls: true,
                ..ImapConfig::default()
            },
        );
        let h1 = tokio::spawn(async move {
            let _ = imaps_server.serve(imaps_listener).await;
        });

        let tcp = TcpStream::connect(imaps_addr).await.unwrap();
        let connector = TlsConnector::from(Arc::clone(&client_cfg));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(tls);
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.contains("IMAP4rev2"));
        w.write_all(b"T1 LOGIN alice@example.com secret\r\n")
            .await
            .unwrap();
        assert!(read_until_tag(&mut reader, "T1")
            .await
            .last()
            .unwrap()
            .starts_with("T1 OK"));
        h1.abort();

        let starttls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let starttls_addr = starttls_listener.local_addr().unwrap();
        let starttls_server = ImapServer::new(
            Arc::clone(&store),
            None,
            ImapConfig {
                tls_config: Some(server_cfg),
                implicit_tls: false,
                ..ImapConfig::default()
            },
        );
        let h2 = tokio::spawn(async move {
            let _ = starttls_server.serve(starttls_listener).await;
        });

        let tcp2 = TcpStream::connect(starttls_addr).await.unwrap();
        let mut br = BufReader::new(tcp2);
        line.clear();
        br.read_line(&mut line).await.unwrap();
        assert!(line.contains("STARTTLS"));

        br.get_mut().write_all(b"S1 STARTTLS\r\n").await.unwrap();
        line.clear();
        br.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("S1 OK"));

        let tcp2_inner = br.into_inner();
        let tls2 = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp2_inner)
            .await
            .unwrap();
        let (r2, mut w2) = tokio::io::split(tls2);
        let mut reader2 = BufReader::new(r2);
        w2.write_all(b"S2 LOGIN alice@example.com secret\r\n")
            .await
            .unwrap();
        assert!(read_until_tag(&mut reader2, "S2")
            .await
            .last()
            .unwrap()
            .starts_with("S2 OK"));
        h2.abort();
    }
}
