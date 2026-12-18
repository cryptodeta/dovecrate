//! Async Tokio IMAP4rev1/rev2 server for `dovecrate`.

pub mod parser;
pub mod server;

pub use server::{handle_imap_session, ImapConfig, ImapServer};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dovecrate_fts::FtsIndex;
    use dovecrate_store::{InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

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

    #[tokio::test]
    async fn imap_full_session_login_append_fetch_search_store_move_expunge() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = ImapServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            ImapConfig::default(),
        );
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut greeting = String::new();
        reader.read_line(&mut greeting).await.unwrap();
        assert!(greeting.contains("IMAP4rev2"));

        // LOGIN
        w.write_all(b"A001 LOGIN alice@example.com secret\r\n")
            .await
            .unwrap();
        let resp = read_until_tag(&mut reader, "A001").await;
        assert!(resp.last().unwrap().starts_with("A001 OK"));

        // NAMESPACE & LIST
        w.write_all(b"A002 NAMESPACE\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A002").await;
        assert!(resp.iter().any(|l| l.starts_with("* NAMESPACE")));

        w.write_all(b"A003 LIST \"\" \"*\"\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A003").await;
        assert!(resp.iter().any(|l| l.contains("INBOX")));

        // APPEND message with non-sync literal
        let msg = b"From: bob@example.com\r\nTo: alice@example.com\r\nSubject: Rust Mail\r\n\r\nWelcome to dovecrate IMAP!";
        w.write_all(format!("A004 APPEND INBOX (\\Seen) {{{}+}}\r\n", msg.len()).as_bytes())
            .await
            .unwrap();
        w.write_all(msg).await.unwrap();
        w.write_all(b"\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A004").await;
        assert!(resp.last().unwrap().contains("APPENDUID"));

        // SELECT INBOX
        w.write_all(b"A005 SELECT INBOX\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A005").await;
        assert!(resp.iter().any(|l| l == "* 1 EXISTS"));

        // FETCH UID, FLAGS, BODY[]
        w.write_all(b"A006 FETCH 1 (UID FLAGS BODY[])\r\n")
            .await
            .unwrap();
        let resp = read_until_tag(&mut reader, "A006").await;
        let joined = resp.join("\n");
        assert!(joined.contains("UID 1"));
        assert!(joined.contains("Welcome to dovecrate IMAP!"));

        // SEARCH via Tantivy FTS
        w.write_all(b"A007 UID SEARCH TEXT dovecrate\r\n")
            .await
            .unwrap();
        let resp = read_until_tag(&mut reader, "A007").await;
        assert!(resp.iter().any(|l| l == "* SEARCH 1"));

        // STORE +FLAGS (Flagged Deleted)
        w.write_all(b"A008 STORE 1 +FLAGS (\\Flagged \\Deleted)\r\n")
            .await
            .unwrap();
        let resp = read_until_tag(&mut reader, "A008").await;
        assert!(resp.iter().any(|l| l.contains("\\Flagged")));

        // COPY to Archive & EXPUNGE from INBOX
        w.write_all(b"A009 COPY 1 Archive\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A009").await;
        assert!(resp.last().unwrap().starts_with("A009 OK"));

        w.write_all(b"A010 EXPUNGE\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A010").await;
        assert!(resp.iter().any(|l| l == "* 1 EXPUNGE"));

        // STATUS Archive should show 1 message
        w.write_all(b"A011 STATUS Archive (MESSAGES UIDNEXT)\r\n")
            .await
            .unwrap();
        let resp = read_until_tag(&mut reader, "A011").await;
        assert!(resp.iter().any(|l| l.contains("MESSAGES 1")));

        // LOGOUT
        w.write_all(b"A012 LOGOUT\r\n").await.unwrap();
        let resp = read_until_tag(&mut reader, "A012").await;
        assert!(resp.last().unwrap().starts_with("A012 OK"));

        handle.abort();
    }
}
