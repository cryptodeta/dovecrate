#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dovecrate::fts::FtsIndex;
use dovecrate::imap::{ImapConfig, ImapServer, OAuth2Verifier};
use dovecrate::store::{AppendRequest, InMemoryMailStore, MailStore, MetricsRegistry};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
struct StaticBearerVerifier {
    expected_user: String,
    expected_token: String,
}

#[async_trait]
impl OAuth2Verifier for StaticBearerVerifier {
    async fn verify(&self, user: &str, token: &str) -> bool {
        user.eq_ignore_ascii_case(&self.expected_user) && token == self.expected_token
    }
}

async fn read_until_tag(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    tag: &str,
) -> String {
    let mut buf = String::new();
    let prefix = format!("{tag} ");
    loop {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .expect("IMAP read timeout")
            .expect("IMAP read IO error");
        assert!(n > 0, "unexpected EOF waiting for tag {tag}; got:\n{buf}");
        buf.push_str(&line);
        if line.starts_with(&prefix) {
            break;
        }
    }
    buf
}

async fn read_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut line = String::new();
    let n = timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("IMAP line timeout")
        .expect("IMAP line IO error");
    assert!(n > 0, "unexpected EOF");
    line
}

#[tokio::test]
async fn apple_mail_imap_e2e_sequence_capability_namespace_qresync_append_move_idle() {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account("apple@example.com", "apple-pass", 50 * 1024 * 1024)
        .await
        .expect("ensure account");

    let fts = Arc::new(FtsIndex::open_in_ram().expect("ram fts"));
    let metrics = MetricsRegistry::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let shutdown = CancellationToken::new();

    let server = ImapServer::new(
        Arc::clone(&store),
        Some(Arc::clone(&fts)),
        ImapConfig {
            bind_addr: addr,
            hostname: "mail.example.com".into(),
            metrics: Some(Arc::clone(&metrics)),
            ..ImapConfig::default()
        },
    );
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        let _ = server.serve_with_shutdown(listener, token).await;
    });

    let stream = TcpStream::connect(addr).await.expect("connect");
    let (rh, mut wh) = stream.into_split();
    let mut reader = BufReader::new(rh);

    let greeting = read_line(&mut reader).await;
    assert!(greeting.starts_with("* OK "), "greeting={greeting}");

    // 1. CAPABILITY
    wh.write_all(b"A001 CAPABILITY\r\n").await.unwrap();
    let cap = read_until_tag(&mut reader, "A001").await;
    assert!(cap.contains("CONDSTORE") && cap.contains("QRESYNC") && cap.contains("SPECIAL-USE"));

    // 2. LOGIN
    wh.write_all(b"A002 LOGIN apple@example.com apple-pass\r\n")
        .await
        .unwrap();
    let login = read_until_tag(&mut reader, "A002").await;
    assert!(login.contains("A002 OK"), "login={login}");

    // 3. NAMESPACE
    wh.write_all(b"A003 NAMESPACE\r\n").await.unwrap();
    let ns = read_until_tag(&mut reader, "A003").await;
    assert!(
        ns.contains("* NAMESPACE") && ns.contains("A003 OK"),
        "ns={ns}"
    );

    // 4. LIST "" "*" RETURN (SPECIAL-USE)
    wh.write_all(b"A004 LIST \"\" \"*\" RETURN (SPECIAL-USE)\r\n")
        .await
        .unwrap();
    let list = read_until_tag(&mut reader, "A004").await;
    assert!(
        list.contains("INBOX") && list.contains("Archive") && list.contains("A004 OK"),
        "list={list}"
    );

    // 5. ENABLE CONDSTORE QRESYNC
    wh.write_all(b"A005 ENABLE CONDSTORE QRESYNC\r\n")
        .await
        .unwrap();
    let enable = read_until_tag(&mut reader, "A005").await;
    assert!(
        enable.contains("* ENABLED") && enable.contains("QRESYNC"),
        "enable={enable}"
    );

    // 6. APPEND with literal -> APPENDUID
    let raw_msg = b"From: alice@example.com\r\nTo: apple@example.com\r\nSubject: Apple Mail Sync\r\n\r\nHello from macOS Mail.\r\n";
    let append_cmd = format!("A006 APPEND INBOX (\\Seen) {{{}}}\r\n", raw_msg.len());
    wh.write_all(append_cmd.as_bytes()).await.unwrap();
    let cont = read_line(&mut reader).await;
    assert!(cont.starts_with("+ "), "cont={cont}");
    wh.write_all(raw_msg).await.unwrap();
    wh.write_all(b"\r\n").await.unwrap();
    let append_resp = read_until_tag(&mut reader, "A006").await;
    assert!(
        append_resp.contains("APPENDUID"),
        "append_resp={append_resp}"
    );

    // 7. SELECT INBOX (QRESYNC ...)
    let inbox = store
        .get_mailbox("apple@example.com", "INBOX")
        .await
        .unwrap();
    let select_cmd = format!(
        "A007 SELECT INBOX (QRESYNC ({} 1 1:*))\r\n",
        inbox.uid_validity
    );
    wh.write_all(select_cmd.as_bytes()).await.unwrap();
    let select_resp = read_until_tag(&mut reader, "A007").await;
    assert!(
        select_resp.contains("A007 OK") && select_resp.contains("HIGHESTMODSEQ"),
        "select={select_resp}"
    );

    // 8. UID MOVE 1 Archive -> COPYUID
    wh.write_all(b"A008 UID MOVE 1 Archive\r\n").await.unwrap();
    let move_resp = read_until_tag(&mut reader, "A008").await;
    assert!(
        move_resp.contains("COPYUID") && move_resp.contains("A008 OK"),
        "move={move_resp}"
    );

    // 9. IDLE -> live append triggers * EXISTS -> DONE
    wh.write_all(b"A009 IDLE\r\n").await.unwrap();
    let idle_cont = read_line(&mut reader).await;
    assert!(idle_cont.starts_with("+ "), "idle_cont={idle_cont}");

    let store_bg = Arc::clone(&store);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = store_bg
            .append_message(AppendRequest {
                account: "apple@example.com".into(),
                mailbox: "INBOX".into(),
                raw: Bytes::from_static(
                    b"From: push@example.com\r\nSubject: Push!\r\n\r\nLive IDLE ping",
                ),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await;
    });

    let push_line = read_line(&mut reader).await;
    assert!(
        push_line.contains("EXISTS"),
        "expected EXISTS during IDLE, got {push_line}"
    );

    wh.write_all(b"DONE\r\n").await.unwrap();
    let idle_done = read_until_tag(&mut reader, "A009").await;
    assert!(idle_done.contains("A009 OK"), "idle_done={idle_done}");

    wh.write_all(b"A010 LOGOUT\r\n").await.unwrap();
    let _ = read_until_tag(&mut reader, "A010").await;

    shutdown.cancel();
    let _ = task.await;

    let prom = metrics.render_prometheus(Some(fts.num_docs()));
    assert!(prom.contains("dovecrate_auth_total{protocol=\"imap\",result=\"success\"} 1"));
    assert!(prom.contains("dovecrate_messages_appended_total 1"));
}

#[tokio::test]
async fn thunderbird_imap_e2e_sequence_id_quota_fetch_sort_thread_esearch() {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account("tbird@example.com", "tb-pass", 50 * 1024 * 1024)
        .await
        .unwrap();

    let raw1 = b"From: alice@example.com\r\nTo: tbird@example.com\r\nSubject: Beta Topic\r\nMessage-ID: <m1@example.com>\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\n\r\nFirst body";
    let raw2 = b"From: bob@example.com\r\nTo: tbird@example.com\r\nSubject: Alpha Topic\r\nMessage-ID: <m2@example.com>\r\nIn-Reply-To: <m1@example.com>\r\nReferences: <m1@example.com>\r\nDate: Fri, 18 Dec 2026 10:05:00 +0000\r\n\r\nReply body";

    store
        .append_message(AppendRequest {
            account: "tbird@example.com".into(),
            mailbox: "INBOX".into(),
            raw: Bytes::from_static(raw1),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap();
    store
        .append_message(AppendRequest {
            account: "tbird@example.com".into(),
            mailbox: "INBOX".into(),
            raw: Bytes::from_static(raw2),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let server = ImapServer::new(
        Arc::clone(&store),
        None,
        ImapConfig {
            bind_addr: addr,
            hostname: "mail.example.com".into(),
            ..ImapConfig::default()
        },
    );
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        let _ = server.serve_with_shutdown(listener, token).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rh, mut wh) = stream.into_split();
    let mut reader = BufReader::new(rh);
    let _ = read_line(&mut reader).await;

    wh.write_all(b"T1 LOGIN tbird@example.com tb-pass\r\n")
        .await
        .unwrap();
    assert!(read_until_tag(&mut reader, "T1").await.contains("T1 OK"));

    // ID
    wh.write_all(b"T2 ID (\"name\" \"Thunderbird\" \"version\" \"128.0\")\r\n")
        .await
        .unwrap();
    let id_resp = read_until_tag(&mut reader, "T2").await;
    assert!(
        id_resp.contains("* ID ") && id_resp.contains("T2 OK"),
        "id={id_resp}"
    );

    // GETQUOTAROOT
    wh.write_all(b"T3 GETQUOTAROOT INBOX\r\n").await.unwrap();
    let quota = read_until_tag(&mut reader, "T3").await;
    assert!(
        quota.contains("* QUOTA ") && quota.contains("T3 OK"),
        "quota={quota}"
    );

    // SELECT INBOX
    wh.write_all(b"T4 SELECT INBOX\r\n").await.unwrap();
    assert!(read_until_tag(&mut reader, "T4").await.contains("T4 OK"));

    // Thunderbird header fetch
    wh.write_all(b"T5 UID FETCH 1:* (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])\r\n")
        .await
        .unwrap();
    let fetch = read_until_tag(&mut reader, "T5").await;
    assert!(
        fetch.contains("Beta Topic") && fetch.contains("Alpha Topic") && fetch.contains("T5 OK"),
        "fetch={fetch}"
    );

    // UID SORT (SUBJECT) -> Alpha (UID 2) before Beta (UID 1)
    wh.write_all(b"T6 UID SORT (SUBJECT) UTF-8 ALL\r\n")
        .await
        .unwrap();
    let sort = read_until_tag(&mut reader, "T6").await;
    assert!(
        sort.contains("* SORT 2 1") && sort.contains("T6 OK"),
        "sort={sort}"
    );

    // UID THREAD REFERENCES
    wh.write_all(b"T7 UID THREAD REFERENCES UTF-8 ALL\r\n")
        .await
        .unwrap();
    let thread = read_until_tag(&mut reader, "T7").await;
    assert!(
        thread.contains("* THREAD ") && thread.contains("T7 OK"),
        "thread={thread}"
    );

    // ESEARCH
    wh.write_all(b"T8 UID SEARCH RETURN (MIN MAX COUNT ALL) ALL\r\n")
        .await
        .unwrap();
    let esearch = read_until_tag(&mut reader, "T8").await;
    assert!(
        esearch.contains("* ESEARCH ") && esearch.contains("COUNT 2") && esearch.contains("T8 OK"),
        "esearch={esearch}"
    );

    wh.write_all(b"T9 LOGOUT\r\n").await.unwrap();
    let _ = read_until_tag(&mut reader, "T9").await;
    shutdown.cancel();
    let _ = task.await;
}

#[tokio::test]
async fn outlook_xoauth2_and_status_imap_e2e_sequence() {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account("outlook@example.com", "unused-pass", 50 * 1024 * 1024)
        .await
        .unwrap();
    store
        .append_message(AppendRequest {
            account: "outlook@example.com".into(),
            mailbox: "INBOX".into(),
            raw: Bytes::from_static(b"From: boss@example.com\r\nSubject: Status Check\r\n\r\nBody"),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap();

    let verifier = Arc::new(StaticBearerVerifier {
        expected_user: "outlook@example.com".into(),
        expected_token: "ya29.valid-outlook-token".into(),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let server = ImapServer::new(
        Arc::clone(&store),
        None,
        ImapConfig {
            bind_addr: addr,
            hostname: "mail.example.com".into(),
            oauth2_verifier: Some(verifier),
            ..ImapConfig::default()
        },
    );
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        let _ = server.serve_with_shutdown(listener, token).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rh, mut wh) = stream.into_split();
    let mut reader = BufReader::new(rh);
    let _ = read_line(&mut reader).await;

    let xoauth2_raw = "user=outlook@example.com\x01auth=Bearer ya29.valid-outlook-token\x01\x01";
    let xoauth2_b64 = BASE64.encode(xoauth2_raw.as_bytes());
    let cmd = format!("O1 AUTHENTICATE XOAUTH2 {xoauth2_b64}\r\n");
    wh.write_all(cmd.as_bytes()).await.unwrap();
    let auth = read_until_tag(&mut reader, "O1").await;
    assert!(auth.contains("O1 OK"), "xoauth2 auth={auth}");

    wh.write_all(b"O2 STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ)\r\n")
        .await
        .unwrap();
    let status = read_until_tag(&mut reader, "O2").await;
    assert!(
        status.contains("* STATUS") && status.contains("MESSAGES 1") && status.contains("O2 OK"),
        "status={status}"
    );

    wh.write_all(b"O3 LOGOUT\r\n").await.unwrap();
    let _ = read_until_tag(&mut reader, "O3").await;
    shutdown.cancel();
    let _ = task.await;
}
