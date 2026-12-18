//! JMAP (RFC 8620 Core / RFC 8621 Mail) HTTP API foundation powered by [`axum`].
//!
//! Exposes:
//! - `GET /.well-known/jmap` — JMAP Session object discovery
//! - `POST /jmap` — JMAP batch method execution (`Core/echo`, `Mailbox/get`, `Email/query`, `Email/get`)

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use dovecrate_fts::{FtsIndex, FtsQuery};
use dovecrate_store::{extract_body_text, MailStore, MailboxId, SearchQuery};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// JMAP capability URNs.
pub const CAP_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAP_MAIL: &str = "urn:ietf:params:jmap:mail";

/// Shared application state for the JMAP router.
#[derive(Debug)]
pub struct JmapState<S: MailStore> {
    pub store: Arc<S>,
    pub fts: Option<Arc<FtsIndex>>,
    pub base_url: String,
}

impl<S: MailStore> Clone for JmapState<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            fts: self.fts.clone(),
            base_url: self.base_url.clone(),
        }
    }
}

/// Builds an [`axum::Router`] serving `/.well-known/jmap` and `/jmap`.
pub fn router<S: MailStore + 'static>(
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    base_url: impl Into<String>,
) -> Router {
    let state = JmapState {
        store,
        fts,
        base_url: base_url.into(),
    };
    Router::new()
        .route("/.well-known/jmap", get(well_known_jmap::<S>))
        .route("/jmap", post(jmap_api::<S>))
        .with_state(state)
}

/// JMAP batch request envelope (RFC 8620 section 3.3).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapRequest {
    pub using: Vec<String>,
    pub method_calls: Vec<(String, Value, String)>,
}

/// JMAP batch response envelope (RFC 8620 section 3.4).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapResponse {
    pub method_responses: Vec<(String, Value, String)>,
    pub session_state: String,
}

async fn authenticate_basic<S: MailStore>(
    headers: &HeaderMap,
    store: &S,
) -> Result<String, StatusCode> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded = raw.strip_prefix("Basic ").ok_or(StatusCode::UNAUTHORIZED)?;
    let decoded = BASE64
        .decode(encoded.trim())
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let creds = String::from_utf8(decoded).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let (user, pass) = creds.split_once(':').ok_or(StatusCode::UNAUTHORIZED)?;

    if store.authenticate(user, pass).await.unwrap_or(false) {
        Ok(user.to_ascii_lowercase())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn well_known_jmap<S: MailStore>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    let account = authenticate_basic(&headers, state.store.as_ref()).await?;
    let base = state.base_url.trim_end_matches('/');

    let session = json!({
        "capabilities": {
            CAP_CORE: {
                "maxSizeUpload": 50_000_000,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": 10_000_000,
                "maxConcurrentRequests": 4,
                "maxCallsInRequest": 16,
                "maxObjectsInGet": 500,
                "maxObjectsInSet": 500,
                "collationAlgorithms": ["i;ascii-casemap"]
            },
            CAP_MAIL: {
                "maxMailboxesPerEmail": 1,
                "maxMailboxDepth": 10,
                "maxSizeMailboxName": 255,
                "maxSizeAttachmentsPerEmail": 50_000_000,
                "emailQuerySortOptions": ["receivedAt"],
                "mayCreateTopLevelMailbox": true
            }
        },
        "accounts": {
            account.clone(): {
                "name": account,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    CAP_CORE: {},
                    CAP_MAIL: {}
                }
            }
        },
        "primaryAccounts": {
            CAP_CORE: account,
            CAP_MAIL: account
        },
        "username": account,
        "apiUrl": format!("{base}/jmap"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{base}/jmap/events"),
        "state": "v1"
    });

    Ok(Json(session))
}

async fn jmap_api<S: MailStore>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
    Json(req): Json<JmapRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    let account = authenticate_basic(&headers, state.store.as_ref()).await?;
    let mut responses = Vec::with_capacity(req.method_calls.len());

    for (method, args, call_id) in req.method_calls {
        let (resp_name, resp_body) = match method.as_str() {
            "Core/echo" => ("Core/echo".to_string(), args),
            "Mailbox/get" => handle_mailbox_get(&state, &account, &args).await,
            "Email/query" => handle_email_query(&state, &account, &args).await,
            "Email/get" => handle_email_get(&state, &account, &args).await,
            _ => (
                "error".to_string(),
                json!({
                    "type": "unknownMethod",
                    "description": format!("Method {method} is not supported")
                }),
            ),
        };
        responses.push((resp_name, resp_body, call_id));
    }

    Ok(Json(JmapResponse {
        method_responses: responses,
        session_state: "v1".into(),
    }))
}

async fn handle_mailbox_get<S: MailStore>(
    state: &JmapState<S>,
    account: &str,
    args: &Value,
) -> (String, Value) {
    let filter_ids: Option<Vec<String>> = args
        .get("ids")
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let Ok(mailboxes) = state.store.list_mailboxes(account).await else {
        return (
            "error".into(),
            json!({ "type": "serverFail", "description": "failed to list mailboxes" }),
        );
    };

    let mut list = Vec::new();
    for mb in mailboxes {
        let id_str = mb.id.to_string();
        if let Some(ref ids) = filter_ids {
            if !ids.contains(&id_str) {
                continue;
            }
        }
        let status = state
            .store
            .mailbox_status(account, mb.id)
            .await
            .unwrap_or_default();
        list.push(json!({
            "id": id_str,
            "name": mb.name,
            "role": mb.special_use.map(dovecrate_store::SpecialUse::jmap_role),
            "totalEmails": status.messages,
            "unreadEmails": status.unseen,
            "isSubscribed": mb.subscribed,
            "uidValidity": mb.uid_validity
        }));
    }

    (
        "Mailbox/get".into(),
        json!({
            "accountId": account,
            "state": "m1",
            "list": list,
            "notFound": []
        }),
    )
}

async fn handle_email_query<S: MailStore>(
    state: &JmapState<S>,
    account: &str,
    args: &Value,
) -> (String, Value) {
    let filter = args.get("filter");
    let in_mailbox: Option<MailboxId> = filter
        .and_then(|f| f.get("inMailbox"))
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    let text = filter
        .and_then(|f| f.get("text"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let subject = filter
        .and_then(|f| f.get("subject"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let from = filter
        .and_then(|f| f.get("from"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;

    let mut ids: Vec<String> = Vec::new();

    if let (Some(ref text_q), Some(ref fts)) = (&text, &state.fts) {
        let mut q = FtsQuery::new(account, text_q).with_limit(limit);
        if let Some(mb_id) = in_mailbox {
            q = q.in_mailbox(mb_id);
        }
        if let Ok(hits) = fts.search(&q) {
            for hit in hits {
                ids.push(format!("{}:{}", hit.mailbox_id, hit.uid));
            }
        }
    } else {
        let mailboxes = match in_mailbox {
            Some(mb_id) => state
                .store
                .get_mailbox_by_id(account, mb_id)
                .await
                .map(|m| vec![m])
                .unwrap_or_default(),
            None => state
                .store
                .list_mailboxes(account)
                .await
                .unwrap_or_default(),
        };

        let query = SearchQuery {
            from_contains: from,
            subject_contains: subject,
            text_contains: text,
            ..SearchQuery::default()
        };

        for mb in mailboxes {
            if let Ok(uids) = state.store.search_messages(account, mb.id, &query).await {
                for uid in uids {
                    ids.push(format!("{}:{uid}", mb.id));
                    if ids.len() >= limit {
                        break;
                    }
                }
            }
            if ids.len() >= limit {
                break;
            }
        }
    }

    (
        "Email/query".into(),
        json!({
            "accountId": account,
            "queryState": "q1",
            "canCalculateChanges": false,
            "position": 0,
            "ids": ids
        }),
    )
}

async fn handle_email_get<S: MailStore>(
    state: &JmapState<S>,
    account: &str,
    args: &Value,
) -> (String, Value) {
    let requested_ids: Vec<String> = args
        .get("ids")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    for email_id in requested_ids {
        let Some((mb_str, uid_str)) = email_id.split_once(':') else {
            not_found.push(email_id);
            continue;
        };
        let (Ok(mb_id), Ok(uid)) = (Uuid::parse_str(mb_str), uid_str.parse::<u32>()) else {
            not_found.push(email_id);
            continue;
        };

        match state.store.get_message(account, mb_id, uid).await {
            Ok(stored) => {
                let body_text = extract_body_text(&stored.body);
                let preview: String = body_text.chars().take(160).collect();
                let mut keywords = BTreeMap::new();
                for flag in &stored.meta.flags {
                    keywords.insert(flag.as_jmap_keyword().to_string(), true);
                }
                let mut mailbox_ids = BTreeMap::new();
                mailbox_ids.insert(mb_id.to_string(), true);

                list.push(json!({
                    "id": email_id,
                    "blobId": stored.meta.blob_id,
                    "mailboxIds": mailbox_ids,
                    "keywords": keywords,
                    "size": stored.meta.size,
                    "receivedAt": stored.meta.internal_date.to_rfc3339(),
                    "messageId": stored.meta.headers.message_id.map(|m| vec![m]).unwrap_or_default(),
                    "from": [{ "email": stored.meta.headers.from }],
                    "to": stored.meta.headers.to.iter().map(|t| json!({ "email": t })).collect::<Vec<_>>(),
                    "subject": stored.meta.headers.subject,
                    "preview": preview.trim(),
                    "textBody": body_text
                }));
            }
            Err(_) => not_found.push(email_id),
        }
    }

    (
        "Email/get".into(),
        json!({
            "accountId": account,
            "state": "e1",
            "list": list,
            "notFound": not_found
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use bytes::Bytes;
    use dovecrate_fts::FtsIndex;
    use dovecrate_store::{AppendRequest, Flag, InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use super::*;

    fn auth_header(user: &str, pass: &str) -> String {
        format!("Basic {}", BASE64.encode(format!("{user}:{pass}")))
    }

    #[tokio::test]
    async fn jmap_discovery_mailbox_and_email_endpoints() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let raw = Bytes::from_static(
            b"From: bob@example.com\r\nTo: alice@example.com\r\nSubject: JMAP Test\r\nMessage-Id: <m1@example.com>\r\n\r\nHello via JMAP protocol!",
        );
        let meta = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: raw.clone(),
                flags: BTreeSet::from([Flag::Flagged]),
                internal_date: None,
            })
            .await
            .unwrap();
        fts.index_raw_message("alice@example.com", meta.mailbox_id, meta.uid, &raw)
            .unwrap();

        let app = router(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            "https://mail.example.com",
        );

        // 1. Unauthorized without header
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jmap")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 2. Session discovery
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jmap")
                    .header(
                        header::AUTHORIZATION,
                        auth_header("alice@example.com", "secret"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let session: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(session["username"], "alice@example.com");
        assert_eq!(session["apiUrl"], "https://mail.example.com/jmap");

        // 3. Batch Mailbox/get + Email/query + Email/get
        let email_id = format!("{}:{}", meta.mailbox_id, meta.uid);
        let payload = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [
                ["Core/echo", { "hello": "world" }, "c0"],
                ["Mailbox/get", { "accountId": "alice@example.com" }, "c1"],
                ["Email/query", { "accountId": "alice@example.com", "filter": { "text": "protocol" } }, "c2"],
                ["Email/get", { "accountId": "alice@example.com", "ids": [email_id] }, "c3"]
            ]
        });

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/jmap")
                    .header(
                        header::AUTHORIZATION,
                        auth_header("alice@example.com", "secret"),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let responses = body["methodResponses"].as_array().unwrap();
        assert_eq!(responses.len(), 4);
        assert_eq!(responses[0][1]["hello"], "world");
        assert!(responses[1][1]["list"].as_array().unwrap().len() >= 6);
        assert_eq!(responses[2][1]["ids"].as_array().unwrap().len(), 1);
        assert_eq!(responses[3][1]["list"][0]["subject"], "JMAP Test");
    }
}
