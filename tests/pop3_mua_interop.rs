#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dovecrate::pop3::{Pop3Config, Pop3Server};
use dovecrate::store::{AppendRequest, InMemoryMailStore, MailStore, MetricsRegistry};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

async fn read_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut line = String::new();
    let n = timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("POP3 line timeout")
        .expect("POP3 read IO error");
    assert!(n > 0, "unexpected EOF");
    line
}

async fn read_multiline(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut out = String::new();
    loop {
        let line = read_line(reader).await;
        if line == ".\r\n" || line == ".\n" {
            break;
        }
        out.push_str(&line);
    }
    out
}

#[tokio::test]
async fn outlook_pop3_e2e_capa_uidl_top_retr_dele() {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account("popuser@example.com", "pop-pass", 50 * 1024 * 1024)
        .await
        .unwrap();
    store
        .append_message(AppendRequest {
            account: "popuser@example.com".into(),
            mailbox: "INBOX".into(),
            raw: Bytes::from_static(
                b"From: sender@example.com\r\nTo: popuser@example.com\r\nSubject: POP3 Interop\r\n\r\nLine 1\r\nLine 2\r\nLine 3\r\n",
            ),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap();

    let metrics = MetricsRegistry::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();

    let server = Pop3Server::new(
        Arc::clone(&store),
        Pop3Config {
            bind_addr: addr,
            hostname: "pop.example.com".into(),
            metrics: Some(Arc::clone(&metrics)),
            ..Pop3Config::default()
        },
    );
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        let _ = server.serve_with_shutdown(listener, token).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rh, mut wh) = stream.into_split();
    let mut reader = BufReader::new(rh);

    assert!(read_line(&mut reader).await.starts_with("+OK"));

    // CAPA
    wh.write_all(b"CAPA\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));
    let capa = read_multiline(&mut reader).await;
    assert!(capa.contains("UIDL") && capa.contains("TOP"), "capa={capa}");

    // USER / PASS
    wh.write_all(b"USER popuser@example.com\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));
    wh.write_all(b"PASS pop-pass\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));

    // UIDL
    wh.write_all(b"UIDL\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));
    let uidl = read_multiline(&mut reader).await;
    assert!(uidl.starts_with("1 "), "uidl={uidl}");

    // TOP 1 1
    wh.write_all(b"TOP 1 1\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));
    let top = read_multiline(&mut reader).await;
    assert!(
        top.contains("Subject: POP3 Interop") && top.contains("Line 1"),
        "top={top}"
    );

    // RETR 1
    wh.write_all(b"RETR 1\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));
    let retr = read_multiline(&mut reader).await;
    assert!(retr.contains("Line 3"), "retr={retr}");

    // DELE 1 + QUIT
    wh.write_all(b"DELE 1\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));
    wh.write_all(b"QUIT\r\n").await.unwrap();
    assert!(read_line(&mut reader).await.starts_with("+OK"));

    // Verify expunge committed on QUIT
    let inbox = store
        .get_mailbox("popuser@example.com", "INBOX")
        .await
        .unwrap();
    let remaining = store
        .list_messages("popuser@example.com", inbox.id)
        .await
        .unwrap();
    assert!(
        remaining.is_empty(),
        "expected message deleted after POP3 QUIT"
    );

    shutdown.cancel();
    let _ = task.await;

    let prom = metrics.render_prometheus(None);
    assert!(prom.contains("dovecrate_auth_total{protocol=\"pop3\",result=\"success\"} 1"));
}
