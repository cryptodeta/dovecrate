#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dovecrate::fts::FtsIndex;
use dovecrate::jmap::{router, JmapState, SubmissionRequest, SubmissionTransport};
use dovecrate::store::{AppendRequest, InMemoryMailStore, MailStore, MetricsRegistry};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tower::ServiceExt;

#[derive(Debug, Default)]
struct RecordingTransport {
    sent: Mutex<Vec<SubmissionRequest>>,
}

#[async_trait]
impl SubmissionTransport for RecordingTransport {
    async fn send(&self, req: SubmissionRequest) -> Result<String, String> {
        let mut guard = self.sent.lock().map_err(|_| "lock poisoned".to_string())?;
        guard.push(req);
        Ok(format!("queue-{}", guard.len()))
    }
}

fn basic_auth(user: &str, pass: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{pass}")))
}

#[tokio::test]
async fn jmap_client_e2e_discovery_backrefs_blobs_submission_sse_and_observability() {
    let store = Arc::new(InMemoryMailStore::new());
    store
        .ensure_account("jmap@example.com", "jmap-pass", 50 * 1024 * 1024)
        .await
        .unwrap();

    let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
    let metrics = MetricsRegistry::new();
    let transport = Arc::new(RecordingTransport::default());

    let meta = store
        .append_message(AppendRequest {
            account: "jmap@example.com".into(),
            mailbox: "INBOX".into(),
            raw: Bytes::from_static(
                b"From: peer@example.com\r\nTo: jmap@example.com\r\nSubject: Quarterly Roadmap\r\n\r\nDetailed Q4 roadmap discussion.",
            ),
            flags: BTreeSet::new(),
            internal_date: None,
        })
        .await
        .unwrap();
    let raw = store
        .get_message_body("jmap@example.com", meta.mailbox_id, meta.uid)
        .await
        .unwrap();
    fts.index_raw_message("jmap@example.com", meta.mailbox_id, meta.uid, &raw)
        .unwrap();

    let state = JmapState::new(
        Arc::clone(&store),
        Some(Arc::clone(&fts)),
        "http://127.0.0.1:8080",
    )
    .with_submission_transport(Arc::clone(&transport) as Arc<dyn SubmissionTransport>)
    .with_metrics(Arc::clone(&metrics));
    let app = router(state.clone());
    let auth = basic_auth("jmap@example.com", "jmap-pass");

    // 1. /healthz
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health_json: Value =
        serde_json::from_slice(&to_bytes(health.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "dovecrate");

    // 2. /.well-known/jmap discovery
    let disc = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jmap")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc.status(), StatusCode::OK);
    let disc_json: Value =
        serde_json::from_slice(&to_bytes(disc.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(disc_json["apiUrl"].as_str().unwrap().ends_with("/jmap"));
    assert!(disc_json["eventSourceUrl"]
        .as_str()
        .unwrap()
        .contains("/jmap/events"));

    // 3. Chained #resultOf: Email/query -> Email/get + EmailSubmission/set
    let jmap_body = json!({
        "using": [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission"
        ],
        "methodCalls": [
            ["Email/query", {"accountId": "jmap@example.com", "filter": {"text": "Roadmap"}}, "q1"],
            ["Email/get", {
                "accountId": "jmap@example.com",
                "#ids": {"resultOf": "q1", "name": "Email/query", "path": "/ids"},
                "properties": ["id", "subject", "preview"]
            }, "g1"],
            ["EmailSubmission/set", {
                "accountId": "jmap@example.com",
                "create": {
                    "sub1": {
                        "emailId": meta.id.to_string(),
                        "envelope": {
                            "mailFrom": {"email": "jmap@example.com"},
                            "rcptTo": [{"email": "partner@example.com"}]
                        }
                    }
                }
            }, "s1"]
        ]
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/jmap")
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(jmap_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let jmap_res: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    let calls = jmap_res["methodResponses"].as_array().unwrap();
    assert_eq!(calls[1][0], "Email/get");
    assert_eq!(calls[1][1]["list"][0]["subject"], "Quarterly Roadmap");
    assert_eq!(calls[2][0], "EmailSubmission/set");
    assert!(calls[2][1]["created"]["sub1"].is_object());
    assert_eq!(transport.sent.lock().unwrap().len(), 1);

    // 4. Blob upload + download
    let blob_payload = b"PDF-binary-attachment-bytes";
    let up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/jmap/upload/jmap@example.com/")
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(&blob_payload[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);
    let up_json: Value =
        serde_json::from_slice(&to_bytes(up.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    let blob_id = up_json["blobId"].as_str().unwrap();

    let dl = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/jmap/download/jmap@example.com/{blob_id}/report.pdf"
                ))
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    let dl_bytes = to_bytes(dl.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(&dl_bytes[..], blob_payload);

    // 5. Live TCP HTTP SSE /jmap/events/ StateChange
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serve_app = router(state);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, serve_app).await;
    });

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let http_req = format!(
        "GET /jmap/events/ HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {auth}\r\nAccept: text/event-stream\r\n\r\n"
    );
    tcp.write_all(http_req.as_bytes()).await.unwrap();

    let store_bg = Arc::clone(&store);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = store_bg
            .append_message(AppendRequest {
                account: "jmap@example.com".into(),
                mailbox: "INBOX".into(),
                raw: Bytes::from_static(
                    b"From: sse@example.com\r\nSubject: SSE Push\r\n\r\nLive push!",
                ),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await;
    });

    let mut reader = BufReader::new(tcp);
    let mut sse_buf = String::new();
    let got_state_change = timeout(Duration::from_secs(5), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                return false;
            }
            sse_buf.push_str(&line);
            if sse_buf.contains("StateChange") {
                return true;
            }
        }
    })
    .await
    .expect("SSE timeout");
    assert!(
        got_state_change,
        "expected StateChange SSE event, got:\n{sse_buf}"
    );
    server_task.abort();

    // 6. /metrics Prometheus endpoint
    let prom_resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_resp.status(), StatusCode::OK);
    let prom_text = String::from_utf8(
        to_bytes(prom_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(prom_text.contains("dovecrate_active_sessions{protocol=\"jmap\"}"));
    assert!(prom_text.contains("dovecrate_auth_total{protocol=\"jmap\",result=\"success\"} 1"));
    assert!(prom_text.contains("dovecrate_fts_indexed_docs 1"));
}
