#![forbid(unsafe_code)]
//! Real JMAP (RFC 8620 Core / RFC 8621 Mail / Submission) HTTP API server powered by axum.
//!
//! Exposes:
//! - GET /.well-known/jmap — JMAP Session object discovery
//! - POST /jmap — Batch method execution with RFC 8620 back-references (#resultOf)
//!   supporting Core/echo, Mailbox/get, Mailbox/set, Mailbox/changes, Email/get,
//!   Email/query (backed by Tantivy FTS), Email/set, Email/changes, Thread/get,
//!   and EmailSubmission/set.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use dovecrate_fts::{FtsIndex, FtsQuery};
use dovecrate_store::{
    AppendRequest, Flag, FlagOperation, FlagUpdate, MailStore, MailboxId, MessageMeta, ParsedMime,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tracing::{debug, info};
use uuid::Uuid;

/// JMAP capability URNs.
pub const CAP_CORE: &str = "urn:ietf:params:jmap:core";
pub const CAP_MAIL: &str = "urn:ietf:params:jmap:mail";
pub const CAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// Shared application state for the JMAP axum router.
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

/// Builds an axum Router exposing /.well-known/jmap and /jmap.
pub fn router<S: MailStore + 'static>(state: JmapState<S>) -> Router {
    Router::new()
        .route("/.well-known/jmap", get(get_session::<S>))
        .route("/jmap", post(post_jmap::<S>))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapRequest {
    #[allow(dead_code)]
    using: Vec<String>,
    method_calls: Vec<(String, Value, String)>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JmapResponse {
    method_responses: Vec<(String, Value, String)>,
    session_state: String,
}

async fn authenticate_basic<S: MailStore>(store: &S, headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = auth.strip_prefix("Basic ")?;
    let decoded = BASE64.decode(b64.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (user, pass) = pair.split_once(':')?;
    if store.authenticate(user, pass).await.unwrap_or(false) {
        Some(user.to_ascii_lowercase())
    } else {
        None
    }
}

async fn compute_account_state<S: MailStore>(store: &S, account: &str) -> u64 {
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    mailboxes
        .iter()
        .map(|m| m.highest_modseq)
        .sum::<u64>()
        .max(1)
}

async fn get_session<S: MailStore>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(account) = authenticate_basic(&*state.store, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };

    let base = state.base_url.trim_end_matches('/');
    let acc_state = compute_account_state(&*state.store, &account).await;
    let body = json!({
        "capabilities": {
            CAP_CORE: {
                "maxSizeUpload": 52_428_800,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": 10_485_760,
                "maxConcurrentRequests": 8,
                "maxCallsInRequest": 32,
                "maxObjectsInGet": 500,
                "maxObjectsInSet": 500,
                "collationAlgorithms": ["i;ascii-casemap"]
            },
            CAP_MAIL: {
                "maxMailboxesPerEmail": 1,
                "maxMailboxDepth": 10,
                "maxSizeMailboxName": 255,
                "maxSizeAttachmentsPerEmail": 52_428_800,
                "emailQuerySortOptions": ["receivedAt", "size"],
                "mayCreateTopLevelMailbox": true
            },
            CAP_SUBMISSION: {
                "maxDelayedSend": 0,
                "submissionExtensions": {}
            }
        },
        "accounts": {
            account.clone(): {
                "name": account,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    CAP_MAIL: {},
                    CAP_SUBMISSION: {}
                }
            }
        },
        "primaryAccounts": {
            CAP_MAIL: account,
            CAP_SUBMISSION: account
        },
        "username": account,
        "apiUrl": format!("{base}/jmap"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{base}/jmap/events/"),
        "state": acc_state.to_string()
    });

    (StatusCode::OK, Json(body)).into_response()
}

async fn post_jmap<S: MailStore>(
    State(state): State<JmapState<S>>,
    headers: HeaderMap,
    Json(req): Json<JmapRequest>,
) -> impl IntoResponse {
    let Some(account) = authenticate_basic(&*state.store, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"dovecrate JMAP\"")],
            Json(json!({"detail": "Authentication required"})),
        )
            .into_response();
    };

    let mut responses: Vec<(String, Value, String)> = Vec::with_capacity(req.method_calls.len());

    for (method, raw_args, call_id) in req.method_calls {
        let args = resolve_back_references(raw_args, &responses);
        debug!(%method, %call_id, "JMAP method call");

        let (resp_name, resp_val) = match method.as_str() {
            "Core/echo" => ("Core/echo".to_string(), args),
            "Mailbox/get" => (
                "Mailbox/get".to_string(),
                handle_mailbox_get(&*state.store, &account, &args).await,
            ),
            "Mailbox/set" => (
                "Mailbox/set".to_string(),
                handle_mailbox_set(&*state.store, &account, &args).await,
            ),
            "Mailbox/changes" => (
                "Mailbox/changes".to_string(),
                handle_mailbox_changes(&*state.store, &account, &args).await,
            ),
            "Email/query" => (
                "Email/query".to_string(),
                handle_email_query(&*state.store, state.fts.as_deref(), &account, &args).await,
            ),
            "Email/get" => (
                "Email/get".to_string(),
                handle_email_get(&*state.store, &account, &args).await,
            ),
            "Email/set" => (
                "Email/set".to_string(),
                handle_email_set(&*state.store, state.fts.as_deref(), &account, &args).await,
            ),
            "Email/changes" => (
                "Email/changes".to_string(),
                handle_email_changes(&*state.store, &account, &args).await,
            ),
            "Thread/get" => (
                "Thread/get".to_string(),
                handle_thread_get(&*state.store, &account, &args).await,
            ),
            "EmailSubmission/set" => (
                "EmailSubmission/set".to_string(),
                handle_email_submission_set(&*state.store, &account, &args).await,
            ),
            other => (
                "error".to_string(),
                json!({
                    "type": "unknownMethod",
                    "description": format!("unsupported method: {other}")
                }),
            ),
        };
        responses.push((resp_name, resp_val, call_id));
    }

    let acc_state = compute_account_state(&*state.store, &account).await;
    (
        StatusCode::OK,
        Json(JmapResponse {
            method_responses: responses,
            session_state: acc_state.to_string(),
        }),
    )
        .into_response()
}

/// Resolves RFC 8620 section 3.7 back-references (#prop -> { resultOf, name, path }).
fn resolve_back_references(args: Value, prev: &[(String, Value, String)]) -> Value {
    let Value::Object(obj) = args else {
        return args;
    };
    let mut resolved = Map::new();
    for (k, v) in obj {
        if let Some(real_key) = k.strip_prefix('#') {
            let result_of = v.get("resultOf").and_then(Value::as_str);
            let name = v.get("name").and_then(Value::as_str);
            let path = v.get("path").and_then(Value::as_str);
            if let (Some(call_id), Some(method_name), Some(ptr)) = (result_of, name, path) {
                if let Some((_, resp_val, _)) = prev
                    .iter()
                    .find(|(m, _, id)| id == call_id && m == method_name)
                {
                    if let Some(target) = resolve_jmap_pointer(resp_val, ptr) {
                        resolved.insert(real_key.to_string(), target);
                        continue;
                    }
                }
            }
        }
        resolved.insert(k, v);
    }
    Value::Object(resolved)
}

fn resolve_jmap_pointer(val: &Value, pointer: &str) -> Option<Value> {
    if let Some(v) = val.pointer(pointer) {
        return Some(v.clone());
    }
    // Support simple wildcard pointers like "/list/*/id"
    let segments: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    if let Some(star_pos) = segments.iter().position(|&s| s == "*") {
        let prefix = format!("/{}", segments[..star_pos].join("/"));
        let rest = &segments[star_pos + 1..];
        let arr = val.pointer(&prefix)?.as_array()?;
        let mut out = Vec::new();
        for item in arr {
            let mut cur = item;
            let mut ok = true;
            for seg in rest {
                if let Some(next) = cur.get(*seg) {
                    cur = next;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push(cur.clone());
            }
        }
        return Some(Value::Array(out));
    }
    None
}

async fn handle_mailbox_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let filter_ids: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });

    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    let mut list = Vec::new();
    let mut found_ids = BTreeSet::new();

    for mb in mailboxes {
        let id_str = mb.id.to_string();
        if let Some(ref wanted) = filter_ids {
            if !wanted.contains(&id_str) {
                continue;
            }
        }
        found_ids.insert(id_str.clone());
        let st = store
            .mailbox_status(account, mb.id)
            .await
            .unwrap_or_default();
        list.push(json!({
            "id": id_str,
            "name": mb.name,
            "parentId": Value::Null,
            "role": mb.special_use.map(dovecrate_store::SpecialUse::jmap_role),
            "totalEmails": st.messages,
            "unreadEmails": st.unseen,
            "totalThreads": st.messages,
            "unreadThreads": st.unseen,
            "isSubscribed": mb.subscribed
        }));
    }

    let not_found: Vec<String> = filter_ids
        .unwrap_or_default()
        .into_iter()
        .filter(|id| !found_ids.contains(id))
        .collect();
    let state = compute_account_state(store, account).await.to_string();

    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": not_found
    })
}

async fn handle_mailbox_set<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut updated = Map::new();
    let mut destroyed = Vec::new();
    let mut not_created = Map::new();
    let mut not_updated = Map::new();
    let mut not_destroyed = Map::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (client_id, spec) in create_map {
            let Some(name) = spec.get("name").and_then(Value::as_str) else {
                not_created.insert(
                    client_id.clone(),
                    json!({"type": "invalidProperties", "description": "missing name"}),
                );
                continue;
            };
            match store.create_mailbox(account, name, None).await {
                Ok(mb) => {
                    created.insert(client_id.clone(), json!({"id": mb.id.to_string()}));
                }
                Err(e) => {
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": "invalidArguments", "description": e.to_string()}),
                    );
                }
            }
        }
    }

    if let Some(update_map) = args.get("update").and_then(Value::as_object) {
        for (id_str, patch) in update_map {
            let Ok(mb_id) = Uuid::parse_str(id_str) else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(mb) = store.get_mailbox_by_id(account, mb_id).await else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };
            let mut cur_name = mb.name.clone();
            if let Some(new_name) = patch.get("name").and_then(Value::as_str) {
                if let Err(e) = store.rename_mailbox(account, &cur_name, new_name).await {
                    not_updated.insert(
                        id_str.clone(),
                        json!({"type": "invalidProperties", "description": e.to_string()}),
                    );
                    continue;
                }
                cur_name = new_name.to_string();
            }
            if let Some(sub) = patch.get("isSubscribed").and_then(Value::as_bool) {
                let _ = store.set_subscribed(account, &cur_name, sub).await;
            }
            updated.insert(id_str.clone(), Value::Null);
        }
    }

    if let Some(destroy_arr) = args.get("destroy").and_then(Value::as_array) {
        for id_val in destroy_arr {
            let Some(id_str) = id_val.as_str() else {
                continue;
            };
            let Ok(mb_id) = Uuid::parse_str(id_str) else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(mb) = store.get_mailbox_by_id(account, mb_id).await else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            match store.delete_mailbox(account, &mb.name).await {
                Ok(()) => destroyed.push(id_str.to_string()),
                Err(e) => {
                    not_destroyed.insert(
                        id_str.to_string(),
                        json!({"type": "mailboxHasEmail", "description": e.to_string()}),
                    );
                }
            }
        }
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed
    })
}

async fn handle_mailbox_changes<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let since_state = args
        .get("sinceState")
        .and_then(Value::as_str)
        .unwrap_or("0")
        .to_string();
    let new_state = compute_account_state(store, account).await.to_string();
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    let updated: Vec<String> = if since_state == new_state {
        Vec::new()
    } else {
        mailboxes.into_iter().map(|m| m.id.to_string()).collect()
    };

    json!({
        "accountId": account,
        "oldState": since_state,
        "newState": new_state,
        "hasMoreChanges": false,
        "created": [],
        "updated": updated,
        "destroyed": [],
        "updatedProperties": null
    })
}

async fn handle_email_query<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    account: &str,
    args: &Value,
) -> Value {
    let filter = args.get("filter").and_then(Value::as_object);
    let in_mailbox: Option<MailboxId> = filter
        .and_then(|f| f.get("inMailbox"))
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    let text_filter = filter
        .and_then(|f| {
            f.get("text")
                .or_else(|| f.get("body"))
                .or_else(|| f.get("subject"))
                .or_else(|| f.get("from"))
        })
        .and_then(Value::as_str);
    let has_keyword = filter
        .and_then(|f| f.get("hasKeyword"))
        .and_then(Value::as_str);
    let not_keyword = filter
        .and_then(|f| f.get("notKeyword"))
        .and_then(Value::as_str);

    let position = args.get("position").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;

    // Collect candidate messages across target mailbox(es)
    let target_mailboxes: Vec<MailboxId> = if let Some(mb_id) = in_mailbox {
        vec![mb_id]
    } else {
        store
            .list_mailboxes(account)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect()
    };

    let mut fts_matches: Option<BTreeSet<(MailboxId, u32)>> = None;
    if let (Some(text), Some(index)) = (text_filter, fts) {
        let mut q = FtsQuery::new(account, text).with_limit(500);
        if let Some(mb_id) = in_mailbox {
            q = q.in_mailbox(mb_id);
        }
        if let Ok(hits) = index.search(&q) {
            fts_matches = Some(hits.into_iter().map(|h| (h.mailbox_id, h.uid)).collect());
        }
    }

    let mut matched: Vec<MessageMeta> = Vec::new();
    for mb_id in target_mailboxes {
        let msgs = store
            .list_messages(account, mb_id)
            .await
            .unwrap_or_default();
        for m in msgs {
            if let Some(ref fts_set) = fts_matches {
                if !fts_set.contains(&(m.mailbox_id, m.uid)) {
                    continue;
                }
            } else if let Some(needle) = text_filter {
                let n = needle.to_ascii_lowercase();
                if !m.headers.subject.to_ascii_lowercase().contains(&n)
                    && !m.headers.from.to_ascii_lowercase().contains(&n)
                {
                    continue;
                }
            }
            if let Some(kw) = has_keyword {
                if !m.flags.iter().any(|f| f.as_jmap_keyword() == kw) {
                    continue;
                }
            }
            if let Some(kw) = not_keyword {
                if m.flags.iter().any(|f| f.as_jmap_keyword() == kw) {
                    continue;
                }
            }
            matched.push(m);
        }
    }

    matched.sort_by_key(|m| std::cmp::Reverse(m.internal_date));
    let total = matched.len();
    let ids: Vec<String> = matched
        .into_iter()
        .skip(position)
        .take(limit)
        .map(|m| m.id.to_string())
        .collect();
    let state = compute_account_state(store, account).await.to_string();

    json!({
        "accountId": account,
        "queryState": state,
        "canCalculateChanges": false,
        "position": position,
        "ids": ids,
        "total": total
    })
}

async fn handle_email_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let filter_ids: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    if let Some(ids) = filter_ids {
        for id_str in ids {
            let Ok(msg_id) = Uuid::parse_str(&id_str) else {
                not_found.push(id_str);
                continue;
            };
            match store.get_message_by_id(account, msg_id).await {
                Ok(stored) => list.push(format_jmap_email(&stored.meta, &stored.body)),
                Err(_) => not_found.push(id_str),
            }
        }
    } else {
        let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
        for mb in mailboxes {
            let msgs = store
                .list_messages(account, mb.id)
                .await
                .unwrap_or_default();
            for m in msgs {
                if let Ok(raw) = store.get_message_body(account, mb.id, m.uid).await {
                    list.push(format_jmap_email(&m, &raw));
                }
            }
        }
    }

    let state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": not_found
    })
}

async fn handle_email_set<S: MailStore>(
    store: &S,
    fts: Option<&FtsIndex>,
    account: &str,
    args: &Value,
) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut updated = Map::new();
    let mut destroyed = Vec::new();
    let mut not_created = Map::new();
    let mut not_updated = Map::new();
    let mut not_destroyed = Map::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (client_id, spec) in create_map {
            let subject = spec
                .get("subject")
                .and_then(Value::as_str)
                .unwrap_or("(no subject)");
            let from = spec
                .get("from")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|v| v.get("email"))
                .and_then(Value::as_str)
                .unwrap_or(account);
            let to = spec
                .get("to")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|v| v.get("email"))
                .and_then(Value::as_str)
                .unwrap_or(account);
            let body_text = spec
                .get("bodyValues")
                .and_then(Value::as_object)
                .and_then(|bv| bv.values().next())
                .and_then(|v| v.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("");

            let target_mb_name = if let Some(mb_ids) =
                spec.get("mailboxIds").and_then(Value::as_object)
            {
                if let Some(first_id) = mb_ids.keys().next().and_then(|s| Uuid::parse_str(s).ok()) {
                    store
                        .get_mailbox_by_id(account, first_id)
                        .await
                        .map_or_else(|_| "Drafts".to_string(), |m| m.name)
                } else {
                    "Drafts".to_string()
                }
            } else {
                "Drafts".to_string()
            };

            let mut flags = BTreeSet::new();
            if let Some(kw_map) = spec.get("keywords").and_then(Value::as_object) {
                for (kw, enabled) in kw_map {
                    if enabled.as_bool().unwrap_or(false) {
                        flags.insert(jmap_keyword_to_flag(kw));
                    }
                }
            }

            let raw = Bytes::from(format!(
                "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{}@dovecrate.local>\r\nDate: {}\r\n\r\n{body_text}\r\n",
                Uuid::new_v4(),
                Utc::now().to_rfc2822()
            ));

            match store
                .append_message(AppendRequest {
                    account: account.to_string(),
                    mailbox: target_mb_name,
                    raw: raw.clone(),
                    flags,
                    internal_date: None,
                })
                .await
            {
                Ok(meta) => {
                    if let Some(index) = fts {
                        let _ = index.index_raw_message(account, meta.mailbox_id, meta.uid, &raw);
                    }
                    created.insert(
                        client_id.clone(),
                        json!({
                            "id": meta.id.to_string(),
                            "blobId": meta.blob_id,
                            "threadId": compute_thread_id(&meta),
                            "size": meta.size
                        }),
                    );
                }
                Err(e) => {
                    not_created.insert(
                        client_id.clone(),
                        json!({"type": "invalidProperties", "description": e.to_string()}),
                    );
                }
            }
        }
    }

    if let Some(update_map) = args.get("update").and_then(Value::as_object) {
        for (id_str, patch) in update_map {
            let Ok(msg_id) = Uuid::parse_str(id_str) else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(stored) = store.get_message_by_id(account, msg_id).await else {
                not_updated.insert(id_str.clone(), json!({"type": "notFound"}));
                continue;
            };

            // Update keywords if provided
            if let Some(kw_obj) = patch.get("keywords").and_then(Value::as_object) {
                let flags: BTreeSet<Flag> = kw_obj
                    .iter()
                    .filter(|(_, v)| v.as_bool().unwrap_or(false))
                    .map(|(k, _)| jmap_keyword_to_flag(k))
                    .collect();
                let _ = store
                    .update_flags(
                        account,
                        stored.meta.mailbox_id,
                        &[stored.meta.uid],
                        FlagUpdate {
                            operation: FlagOperation::Set,
                            flags,
                        },
                    )
                    .await;
            }

            // Support JSON Pointer keyword patches like "keywords/$seen": true
            if let Some(patch_obj) = patch.as_object() {
                let mut add_flags = BTreeSet::new();
                let mut remove_flags = BTreeSet::new();
                for (k, v) in patch_obj {
                    if let Some(kw) = k.strip_prefix("keywords/") {
                        if v.as_bool() == Some(true) {
                            add_flags.insert(jmap_keyword_to_flag(kw));
                        } else {
                            remove_flags.insert(jmap_keyword_to_flag(kw));
                        }
                    }
                }
                if !add_flags.is_empty() {
                    let _ = store
                        .update_flags(
                            account,
                            stored.meta.mailbox_id,
                            &[stored.meta.uid],
                            FlagUpdate {
                                operation: FlagOperation::Add,
                                flags: add_flags,
                            },
                        )
                        .await;
                }
                if !remove_flags.is_empty() {
                    let _ = store
                        .update_flags(
                            account,
                            stored.meta.mailbox_id,
                            &[stored.meta.uid],
                            FlagUpdate {
                                operation: FlagOperation::Remove,
                                flags: remove_flags,
                            },
                        )
                        .await;
                }
            }

            // Move mailbox if mailboxIds provided
            if let Some(mb_obj) = patch.get("mailboxIds").and_then(Value::as_object) {
                if let Some(dest_id) = mb_obj
                    .iter()
                    .find(|(_, v)| v.as_bool().unwrap_or(false))
                    .and_then(|(k, _)| Uuid::parse_str(k).ok())
                {
                    if dest_id != stored.meta.mailbox_id {
                        if let Ok(dest_mb) = store.get_mailbox_by_id(account, dest_id).await {
                            let _ = store
                                .move_messages(
                                    account,
                                    stored.meta.mailbox_id,
                                    &[stored.meta.uid],
                                    &dest_mb.name,
                                )
                                .await;
                        }
                    }
                }
            }

            updated.insert(id_str.clone(), Value::Null);
        }
    }

    if let Some(destroy_arr) = args.get("destroy").and_then(Value::as_array) {
        for id_val in destroy_arr {
            let Some(id_str) = id_val.as_str() else {
                continue;
            };
            let Ok(msg_id) = Uuid::parse_str(id_str) else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let Ok(stored) = store.get_message_by_id(account, msg_id).await else {
                not_destroyed.insert(id_str.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let _ = store
                .update_flags(
                    account,
                    stored.meta.mailbox_id,
                    &[stored.meta.uid],
                    FlagUpdate {
                        operation: FlagOperation::Add,
                        flags: BTreeSet::from([Flag::Deleted]),
                    },
                )
                .await;
            let _ = store
                .expunge_uids(account, stored.meta.mailbox_id, &[stored.meta.uid])
                .await;
            destroyed.push(id_str.to_string());
        }
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed
    })
}

async fn handle_email_changes<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let since_str = args
        .get("sinceState")
        .and_then(Value::as_str)
        .unwrap_or("0");
    let since_num = since_str.parse::<u64>().unwrap_or(0);
    let new_state = compute_account_state(store, account).await.to_string();

    let mut updated = Vec::new();
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    for mb in mailboxes {
        let msgs = store
            .list_messages_since_modseq(account, mb.id, since_num)
            .await
            .unwrap_or_default();
        for m in msgs {
            updated.push(m.id.to_string());
        }
    }

    json!({
        "accountId": account,
        "oldState": since_str,
        "newState": new_state,
        "hasMoreChanges": false,
        "created": [],
        "updated": updated,
        "destroyed": []
    })
}

async fn handle_thread_get<S: MailStore>(store: &S, account: &str, args: &Value) -> Value {
    let filter_ids: Option<Vec<String>> = args.get("ids").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    });

    let mut threads: HashMap<String, Vec<String>> = HashMap::new();
    let mailboxes = store.list_mailboxes(account).await.unwrap_or_default();
    for mb in mailboxes {
        let msgs = store
            .list_messages(account, mb.id)
            .await
            .unwrap_or_default();
        for m in msgs {
            let tid = compute_thread_id(&m);
            threads.entry(tid).or_default().push(m.id.to_string());
        }
    }

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    if let Some(wanted) = filter_ids {
        for tid in wanted {
            if let Some(email_ids) = threads.get(&tid) {
                list.push(json!({ "id": tid, "emailIds": email_ids }));
            } else {
                not_found.push(tid);
            }
        }
    } else {
        for (tid, email_ids) in threads {
            list.push(json!({ "id": tid, "emailIds": email_ids }));
        }
    }

    let state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "state": state,
        "list": list,
        "notFound": not_found
    })
}

async fn handle_email_submission_set<S: MailStore>(
    store: &S,
    account: &str,
    args: &Value,
) -> Value {
    let old_state = compute_account_state(store, account).await.to_string();
    let mut created = Map::new();
    let mut not_created = Map::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (client_id, spec) in create_map {
            let Some(email_id_str) = spec.get("emailId").and_then(Value::as_str) else {
                not_created.insert(
                    client_id.clone(),
                    json!({"type": "invalidProperties", "description": "missing emailId"}),
                );
                continue;
            };
            let Ok(email_id) = Uuid::parse_str(email_id_str) else {
                not_created.insert(client_id.clone(), json!({"type": "invalidEmail"}));
                continue;
            };
            if store.get_message_by_id(account, email_id).await.is_err() {
                not_created.insert(client_id.clone(), json!({"type": "invalidEmail"}));
                continue;
            }
            let submission_id = Uuid::new_v4().to_string();
            info!(%account, %email_id, %submission_id, "JMAP EmailSubmission accepted");
            created.insert(
                client_id.clone(),
                json!({
                    "id": submission_id,
                    "sendAt": Utc::now().to_rfc3339(),
                    "undoStatus": "final"
                }),
            );
        }
    }

    // Apply optional onSuccessUpdateEmail / onSuccessDestroyEmail hooks
    if let Some(on_update) = args.get("onSuccessUpdateEmail").and_then(Value::as_object) {
        let mut update_map = Map::new();
        for (k, v) in on_update {
            let clean_id = k.trim_start_matches('#');
            update_map.insert(clean_id.to_string(), v.clone());
        }
        let _ = handle_email_set(store, None, account, &json!({"update": update_map})).await;
    }
    if let Some(on_destroy) = args.get("onSuccessDestroyEmail").and_then(Value::as_array) {
        let _ = handle_email_set(store, None, account, &json!({"destroy": on_destroy})).await;
    }

    let new_state = compute_account_state(store, account).await.to_string();
    json!({
        "accountId": account,
        "oldState": old_state,
        "newState": new_state,
        "created": created,
        "notCreated": not_created
    })
}

fn format_jmap_email(meta: &MessageMeta, raw: &[u8]) -> Value {
    let parsed = ParsedMime::parse(raw);
    let mut keywords = BTreeMap::new();
    for flag in &meta.flags {
        keywords.insert(flag.as_jmap_keyword().to_string(), true);
    }
    let mut mailbox_ids = BTreeMap::new();
    mailbox_ids.insert(meta.mailbox_id.to_string(), true);

    let mut body_values = Map::new();
    let mut text_body = Vec::new();
    let mut html_body = Vec::new();
    if let Some(ref txt) = parsed.text_body {
        body_values.insert(
            "text".into(),
            json!({"value": txt, "isEncodingProblem": false, "isTruncated": false}),
        );
        text_body.push(json!({"partId": "text", "type": "text/plain"}));
    }
    if let Some(ref html) = parsed.html_body {
        body_values.insert(
            "html".into(),
            json!({"value": html, "isEncodingProblem": false, "isTruncated": false}),
        );
        html_body.push(json!({"partId": "html", "type": "text/html"}));
    }

    let attachments: Vec<Value> = parsed
        .attachments
        .iter()
        .map(|a| {
            json!({
                "partId": a.part_id,
                "name": a.filename,
                "type": a.content_type,
                "size": a.size_bytes,
                "cid": a.content_id,
                "disposition": a.disposition
            })
        })
        .collect();

    json!({
        "id": meta.id.to_string(),
        "blobId": meta.blob_id,
        "threadId": compute_thread_id(meta),
        "mailboxIds": mailbox_ids,
        "keywords": keywords,
        "size": meta.size,
        "receivedAt": meta.internal_date.to_rfc3339(),
        "messageId": parsed.message_id.as_ref().map(|m| vec![m]),
        "inReplyTo": parsed.in_reply_to.as_ref().map(|m| vec![m]),
        "subject": parsed.subject,
        "from": parsed.from.iter().map(|a| json!({"name": a.name, "email": a.email})).collect::<Vec<_>>(),
        "to": parsed.to.iter().map(|a| json!({"name": a.name, "email": a.email})).collect::<Vec<_>>(),
        "cc": parsed.cc.iter().map(|a| json!({"name": a.name, "email": a.email})).collect::<Vec<_>>(),
        "preview": parsed.preview(),
        "hasAttachment": !attachments.is_empty(),
        "textBody": text_body,
        "htmlBody": html_body,
        "attachments": attachments,
        "bodyValues": body_values
    })
}

fn compute_thread_id(meta: &MessageMeta) -> String {
    let base = meta
        .headers
        .in_reply_to
        .as_deref()
        .or(meta.headers.message_id.as_deref())
        .unwrap_or(&meta.headers.subject);
    let normalized = base
        .trim()
        .trim_start_matches("Re:")
        .trim_start_matches("RE:")
        .trim_start_matches("Fwd:")
        .trim()
        .to_ascii_lowercase();
    format!("T-{:x}", fnv1a_64(normalized.as_bytes()))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn jmap_keyword_to_flag(kw: &str) -> Flag {
    match kw {
        "$seen" => Flag::Seen,
        "$answered" => Flag::Answered,
        "$flagged" => Flag::Flagged,
        "$deleted" => Flag::Deleted,
        "$draft" => Flag::Draft,
        "$recent" => Flag::Recent,
        other => Flag::Custom(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::Request;
    use bytes::Bytes;
    use dovecrate_fts::FtsIndex;
    use dovecrate_store::{AppendRequest, InMemoryMailStore, MailStore, DEFAULT_QUOTA_BYTES};
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn jmap_discovery_mailbox_email_backref_thread_and_submission() {
        let store = Arc::new(InMemoryMailStore::new());
        let fts = Arc::new(FtsIndex::open_in_ram().unwrap());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let raw = Bytes::from_static(
            b"From: Bob <bob@example.com>\r\nTo: Alice <alice@example.com>\r\nSubject: JMAP Test\r\nMessage-ID: <m1@example.com>\r\n\r\nSearching with Tantivy over JMAP works!",
        );
        let meta = store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: raw.clone(),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();
        fts.index_raw_message("alice@example.com", meta.mailbox_id, meta.uid, &raw)
            .unwrap();

        let app = router(JmapState {
            store: Arc::clone(&store),
            fts: Some(Arc::clone(&fts)),
            base_url: "https://mail.example.com".into(),
        });

        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        // 1. Discovery /.well-known/jmap
        let resp = app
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
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let session: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(session["apiUrl"], "https://mail.example.com/jmap");

        // 2. Batch POST /jmap: Mailbox/get + Email/query + back-referenced Email/get (#ids) + Thread/get + Email/set + EmailSubmission/set
        let jmap_req = json!({
            "using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
            "methodCalls": [
                ["Mailbox/get", {"accountId": "alice@example.com"}, "c0"],
                ["Email/query", {"accountId": "alice@example.com", "filter": {"text": "Tantivy"}}, "c1"],
                ["Email/get", {
                    "accountId": "alice@example.com",
                    "#ids": {"resultOf": "c1", "name": "Email/query", "path": "/ids"}
                }, "c2"],
                ["Thread/get", {"accountId": "alice@example.com"}, "c3"],
                ["Email/set", {
                    "accountId": "alice@example.com",
                    "update": {
                        meta.id.to_string(): {"keywords/$seen": true}
                    }
                }, "c4"],
                ["EmailSubmission/set", {
                    "accountId": "alice@example.com",
                    "create": {
                        "sub1": {"emailId": meta.id.to_string()}
                    }
                }, "c5"]
            ]
        });

        let resp2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(jmap_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let jmap_resp: Value = serde_json::from_slice(&body2).unwrap();
        let calls = jmap_resp["methodResponses"].as_array().unwrap();
        assert_eq!(calls.len(), 6);
        // Mailbox/get
        assert!(!calls[0][1]["list"].as_array().unwrap().is_empty());
        // Email/query
        assert_eq!(calls[1][1]["ids"][0], meta.id.to_string());
        // Email/get resolved via #ids back-reference!
        assert_eq!(calls[2][1]["list"][0]["subject"], "JMAP Test");
        assert!(calls[2][1]["list"][0]["preview"]
            .as_str()
            .unwrap()
            .contains("Tantivy"));
        // Thread/get
        assert_eq!(calls[3][1]["list"].as_array().unwrap().len(), 1);
        // Email/set marked $seen
        assert!(calls[4][1]["updated"].get(meta.id.to_string()).is_some());
        // EmailSubmission/set accepted
        assert!(calls[5][1]["created"].get("sub1").is_some());
    }

    #[tokio::test]
    async fn jmap_mailbox_set_changes_and_email_create_destroy() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let app = router(JmapState {
            store: Arc::clone(&store),
            fts: None,
            base_url: "https://mail.example.com".into(),
        });
        let auth = format!("Basic {}", BASE64.encode("alice@example.com:secret"));

        // Create mailbox + create email + query changes
        let req1 = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [
                ["Mailbox/set", {
                    "accountId": "alice@example.com",
                    "create": { "mb1": { "name": "Projects" } }
                }, "m1"],
                ["Email/set", {
                    "accountId": "alice@example.com",
                    "create": {
                        "e1": {
                            "subject": "Draft Plan",
                            "from": [{"email": "alice@example.com"}],
                            "to": [{"email": "bob@example.com"}],
                            "keywords": {"$draft": true},
                            "bodyValues": {"t": {"value": "Initial plan body"}}
                        }
                    }
                }, "e1"],
                ["Mailbox/changes", {"accountId": "alice@example.com", "sinceState": "0"}, "mc1"],
                ["Email/changes", {"accountId": "alice@example.com", "sinceState": "0"}, "ec1"]
            ]
        });

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(req1.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        let calls = parsed["methodResponses"].as_array().unwrap();

        let created_mb_id = calls[0][1]["created"]["mb1"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let created_email_id = calls[1][1]["created"]["e1"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!calls[2][1]["updated"].as_array().unwrap().is_empty());
        assert!(calls[3][1]["updated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(created_email_id.as_str())));

        // Destroy both email and mailbox
        let req2 = json!({
            "using": [CAP_CORE, CAP_MAIL],
            "methodCalls": [
                ["Email/set", {"accountId": "alice@example.com", "destroy": [created_email_id]}, "d1"],
                ["Mailbox/set", {"accountId": "alice@example.com", "destroy": [created_mb_id]}, "d2"]
            ]
        });
        let resp2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jmap")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(req2.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let bytes2 = axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed2: Value = serde_json::from_slice(&bytes2).unwrap();
        assert_eq!(
            parsed2["methodResponses"][0][1]["destroyed"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parsed2["methodResponses"][1][1]["destroyed"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
