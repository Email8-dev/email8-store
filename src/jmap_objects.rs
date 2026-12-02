// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! JMAP object handlers - Mailbox/Email/Thread get, query, changes.
//! All run on a tenant-context connection with the account binding set.
use uuid::Uuid;

use serde_json::{json, Value};
use sqlx::Row;

use email8::contracts::Collection;
use email8::mail_core::ParsedMessage;

use crate::store_ops::{self, StoreOpError};

/// `Mailbox/get` - list (optionally filtered by `ids`).
pub async fn mailbox_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let ids: Option<Vec<Uuid>> = args.get("ids").map(|v| {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|i| i.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                    .collect()
            })
            .unwrap_or_default()
    });
    let state = store_ops::current_state(conn, account_id, Collection::Mailbox).await?;
    let rows = if let Some(ids) = ids.filter(|v| !v.is_empty()) {
        sqlx::query(
            "SELECT id, name, role, parent_id, sort_order, uid_validity, is_subscribed \
             FROM email8.mailboxes WHERE account_id = $1 AND id = ANY($2) ORDER BY sort_order, id",
        )
        .bind(account_id)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?
    } else {
        sqlx::query(
            "SELECT id, name, role, parent_id, sort_order, uid_validity, is_subscribed \
             FROM email8.mailboxes WHERE account_id = $1 ORDER BY sort_order, id",
        )
        .bind(account_id)
        .fetch_all(&mut *conn)
        .await?
    };
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                "name": r.get::<String, _>("name"),
                "parentId": r.get::<Option<Uuid>, _>("parent_id").map(|v| v.to_string()),
                "role": r.get::<Option<String>, _>("role"),
                "sortOrder": r.get::<i32, _>("sort_order"),
                "myRights": { "mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true, "maySetKeywords": true, "mayCreateChild": true, "mayRename": true, "mayDelete": true, "maySubmit": true },
                "isSubscribed": r.get::<bool, _>("is_subscribed"),
            })
        })
        .collect();
    Ok(json!({ "list": list, "state": state.to_string(), "notFound": [] }))
}

/// `Email/get` - full properties incl. preview + blob id.
pub async fn email_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
    state: &crate::data_api::AppState,
) -> Result<Value, StoreOpError> {
    let ids: Vec<Uuid> = args
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                .collect()
        })
        .unwrap_or_default();
    let state_token = store_ops::current_state(conn, account_id, Collection::Email).await?;
    if ids.is_empty() {
        return Ok(json!({ "list": [], "state": state_token.to_string(), "notFound": [] }));
    }
    let rows = sqlx::query(
        "SELECT id, blob_hash, thread_id, size, received_at, sent_at, message_id, subject, \
                preview, keywords, has_attachment, metadata \
         FROM email8.emails WHERE account_id = $1 AND id = ANY($2)",
    )
    .bind(account_id)
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut list = Vec::with_capacity(rows.len());
    let mut not_found: Vec<String> = Vec::new();
    let found_ids: Vec<Uuid> = rows.iter().map(|r| r.get::<Uuid, _>("id")).collect();
    for id in &ids {
        if !found_ids.contains(id) {
            not_found.push(id.to_string());
        }
    }
    for r in rows {
        let id: Uuid = r.get("id");
        let received: chrono::DateTime<chrono::Utc> = r.get("received_at");
        let metadata: Value = r.get("metadata");
        // Sender address comes from the parsed headers - fetch lazily via
        // Storage only when properties were requested. P1 keeps the row
        // fields (headers are re-parsed by the client from blobId).
        let blob_hash: String = r.get("blob_hash");
        let sender = metadata
            .get("from")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let from_value: Value = sender
            .map(|s| json!([{ "email": s }]))
            .unwrap_or(Value::Null);
        list.push(json!({
            "id": id.to_string(),
            "blobId": blob_hash,
            "threadId": r.get::<Uuid, _>("thread_id").to_string(),
            "mailboxIds": email_mailbox_ids(conn, account_id, id).await?,
            "keywords": keywords_map(r.get::<Vec<String>, _>("keywords")),
            "size": r.get::<i64, _>("size"),
            "receivedAt": received.to_rfc3339(),
            "sentAt": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("sent_at").map(|d| d.to_rfc3339()),
            "messageId": r.get::<Option<String>, _>("message_id"),
            "subject": r.get::<Option<String>, _>("subject"),
            "preview": r.get::<Option<String>, _>("preview"),
            "hasAttachment": r.get::<bool, _>("has_attachment"),
            "from": from_value,
        }));
    }
    let _ = state;
    Ok(json!({ "list": list, "state": state_token.to_string(), "notFound": not_found }))
}

async fn email_mailbox_ids(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    email_id: Uuid,
) -> Result<Value, StoreOpError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT mailbox_id FROM email8.email_mailboxes WHERE account_id = $1 AND email_id = $2",
    )
    .bind(account_id)
    .bind(email_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut map = serde_json::Map::new();
    for (m,) in rows {
        map.insert(m.to_string(), json!(true));
    }
    Ok(Value::Object(map))
}

fn keywords_map(keywords: Vec<String>) -> Value {
    let mut map = serde_json::Map::new();
    for k in keywords {
        map.insert(k, json!(true));
    }
    Value::Object(map)
}

/// `Thread/get`.
pub async fn thread_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let ids: Vec<Uuid> = args
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                .collect()
        })
        .unwrap_or_default();
    let state = store_ops::current_state(conn, account_id, Collection::Thread).await?;
    if ids.is_empty() {
        return Ok(json!({ "list": [], "state": state.to_string(), "notFound": [] }));
    }
    let rows = sqlx::query(
        "SELECT t.id, t.subject FROM email8.threads t \
         WHERE t.account_id = $1 AND t.id = ANY($2)",
    )
    .bind(account_id)
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut list = Vec::new();
    for r in rows {
        let id: Uuid = r.get("id");
        let emails: Vec<Uuid> = sqlx::query_scalar(
            "SELECT email_id FROM email8.thread_members WHERE account_id = $1 AND thread_id = $2 ORDER BY email_id",
        )
        .bind(account_id)
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
        list.push(json!({
            "id": id.to_string(),
            // RFC 8621 §5.1 - the Thread object's property is `emailIds`
            // (the former `emails` was not a JMAP property at all, so
            // every conversation view saw a thread with no messages).
            "emailIds": emails.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
            "subject": r.get::<Option<String>, _>("subject"),
        }));
    }
    Ok(json!({ "list": list, "state": state.to_string(), "notFound": [] }))
}

/// `Email/query` - filter translation onto the SQL surface (store design §4).
pub async fn email_query(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let position = args
        .get("position")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let limit = args
        .get("limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(50)
        .clamp(1, 512);
    let filter = args.get("filter").cloned().unwrap_or(json!({}));

    // Build the WHERE clause from the filter object.
    // Parameter numbering (E2E-QUERY-1, found by the lifecycle suite): the
    // account_id bind is $1 on every query - the FILTER binds start at $2
    // (`n` starts at 1). The former zero-start numbered every filter
    // clause $1+0 = $1, colliding with the account bind (the subject
    // filter matched the account UUID and returned zero rows).
    let mut clauses: Vec<String> = Vec::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut n = 1;
    // A DESTROYED email is tombstoned (`deleted_at`), not physically
    // removed - every query must exclude it or a destroyed draft keeps
    // showing up in its mailbox (RFC 8620 §5.3 destroy semantics).
    clauses.push("deleted_at IS NULL".to_string());
    if let Some(mailbox) = filter.get("inMailbox").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!(
            "id IN (SELECT email_id FROM email8.email_mailboxes WHERE account_id = $1 AND mailbox_id = ${n}::uuid)"
        ));
        binds.push(json!(mailbox));
    }
    if let Some(text) = filter.get("text").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!("search_text ILIKE '%' || ${n} || '%'"));
        binds.push(json!(text));
    }
    if let Some(subject) = filter.get("subject").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!("subject ILIKE '%' || ${n} || '%'"));
        binds.push(json!(subject));
    }
    if let Some(from) = filter.get("from").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!("search_text ILIKE '%' || ${n} || '%'"));
        binds.push(json!(from));
    }
    if let Some(keyword) = filter.get("hasKeyword").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!("${n} = ANY(keywords)"));
        binds.push(json!(keyword));
    }
    if let Some(before) = filter.get("before").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!("received_at < ${n}::timestamptz"));
        binds.push(json!(before));
    }
    if let Some(after) = filter.get("after").and_then(|v| v.as_str()) {
        n += 1;
        clauses.push(format!("received_at > ${n}::timestamptz"));
        binds.push(json!(after));
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("AND {}", clauses.join(" AND "))
    };

    // Count matches with the filter binds applied ($2..$N+1).
    let count_sql = format!("SELECT COUNT(*) FROM email8.emails WHERE account_id = $1 {where_sql}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql).bind(account_id);
    for b in &binds {
        count_q = count_q.bind(b.as_str().unwrap_or(""));
    }
    let total = count_q.fetch_one(&mut *conn).await?;

    // Page the ids: the filter binds occupy $2..$n (the last filter's
    // index is `n`), so limit and position land at $n+1 / $n+2 - NO
    // gaps (a gapped $n+2/$n+3 form leaves an unused parameter and
    // Postgres rejects the bind count - E2E-QUERY-1).
    let limit_p = n + 1;
    let offset_p = n + 2;
    let page_sql = format!(
        "SELECT id FROM email8.emails WHERE account_id = $1 {where_sql} \
         ORDER BY received_at DESC LIMIT ${limit_p} OFFSET ${offset_p}"
    );
    let mut q = sqlx::query_scalar::<_, Uuid>(&page_sql).bind(account_id);
    for b in &binds {
        q = q.bind(b.as_str().unwrap_or(""));
    }
    let rows: Vec<Uuid> = q.bind(limit).bind(position).fetch_all(&mut *conn).await?;

    // SearchSnippet support (RFC 8620 §5, story 2.6): when the filter
    // carries a text query, build per-id snippets from preview/subject.
    let snippets = match filter.get("text").and_then(|v| v.as_str()) {
        Some(text) => {
            let snippet_sql = format!(
                "SELECT id, coalesce(subject, '') || ' ' || coalesce(preview, '') \
                 FROM email8.emails WHERE account_id = $1 {where_sql} \
                 ORDER BY received_at DESC LIMIT ${limit_p} OFFSET ${offset_p}"
            );
            let mut sq = sqlx::query(&snippet_sql).bind(account_id);
            for b in &binds {
                sq = sq.bind(b.as_str().unwrap_or(""));
            }
            let corpus_rows = sq.bind(limit).bind(position).fetch_all(&mut *conn).await?;
            let map: serde_json::Map<String, Value> = corpus_rows
                .iter()
                .filter_map(|r| {
                    let id: Uuid = r.try_get(0).ok()?;
                    let corpus: String = r.try_get(1).unwrap_or_default();
                    Some((
                        id.to_string(),
                        serde_json::Value::String(
                            email8::mail_core::snippet(&corpus, text, 100).preview,
                        ),
                    ))
                })
                .collect();
            Some(serde_json::Value::Object(map))
        }
        None => None,
    };

    Ok(json!({
        "ids": rows.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
        "position": position,
        "total": total,
        "canCalculateChanges": false,
        "limit": limit,
        "snippet": snippets,
    }))
}

/// `{Type}/changes` - shared for Email/Mailbox/Thread.
pub async fn changes(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    object: &str,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let collection = match object {
        "Email" => Collection::Email,
        "Mailbox" => Collection::Mailbox,
        "Thread" => Collection::Thread,
        _ => return Err(StoreOpError::Conflict),
    };
    let since = args
        .get("sinceState")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<i64>().ok());
    let max = args
        .get("maxChanges")
        .and_then(|v| v.as_u64())
        .unwrap_or(64) as usize;
    let window = store_ops::changes_since(conn, account_id, collection, since, max).await?;
    Ok(json!({
        "oldState": window.old_state.to_string(),
        "newState": window.new_state.to_string(),
        "created": window.created.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
        "updated": window.updated.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
        "destroyed": window.destroyed.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
        "hasMoreChanges": window.has_more_changes,
    }))
}

/// Reuse the parser for admin/report views (search corpus builder).
pub fn parse_headers(raw: &[u8]) -> Option<ParsedMessage> {
    ParsedMessage::parse(raw).ok()
}

// ── JMAP set methods (RFC 8620 §5.3) ─────────────────────────────────────

/// `Email/set` - create / update (keywords) / destroy.
///
/// Creation is how a JMAP client composes mail: the request carries the
/// addresses, subject and body text, and Store renders the RFC 5322 bytes,
/// persists them as a blob and files the message through the same ingest
/// path SMTP/APPEND use - so every reader (IMAP FETCH, POP3 RETR, the
/// webmail) sees one consistent corpus.
pub async fn email_set(
    state: &crate::data_api::AppState,
    m: &crate::auth::MailAuth,
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let old_state = args
        .get("ifInState")
        .and_then(|v| v.as_str())
        .unwrap_or("0");
    let _ = old_state;
    let mut created = serde_json::Map::new();
    let mut not_created: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut updated: Vec<String> = Vec::new();
    let mut destroyed: Vec<String> = Vec::new();
    let mut not_updated = json!({});
    let mut not_destroyed = json!({});

    // Create path - render, persist the blob, then ingest exactly as SMTP
    // delivery would (one code path, one set of invariants).
    if let Some(creates) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, spec) in creates {
            match email_create_one(state, m, conn, account_id, spec).await {
                Ok(email_id) => {
                    created.insert(
                        cid.clone(),
                        json!({ "id": email_id.to_string(), "blobId": email_id.to_string() }),
                    );
                }
                Err(e) => {
                    not_created.insert(cid.clone(), json!(e.to_string()));
                }
            }
        }
    }

    // Update path - keywords / mailboxIds today.
    if let Some(updates) = args.get("update").and_then(|v| v.as_object()) {
        for (id_str, patch) in updates {
            let Ok(id) = id_str.parse::<Uuid>() else {
                not_updated
                    .as_object_mut()
                    .unwrap()
                    .insert(id_str.clone(), json!("Invalid email id"));
                continue;
            };
            let res = email_apply_patch(conn, account_id, id, patch).await;
            match res {
                Ok(()) => updated.push(id_str.clone()),
                Err(e) => {
                    not_updated
                        .as_object_mut()
                        .unwrap()
                        .insert(id_str.clone(), json!(e.to_string()));
                }
            }
        }
    }

    // Destroy path - tombstone + membership delete (the IMAP EXPUNGE
    // shares this semantics).
    if let Some(destroys) = args.get("destroy").and_then(|v| v.as_array()) {
        for id_val in destroys {
            let Some(id) = id_val.as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                not_destroyed
                    .as_object_mut()
                    .unwrap()
                    .insert(id_val.to_string(), json!("Invalid email id"));
                continue;
            };
            let res = sqlx::query(
                "DELETE FROM email8.email_mailboxes WHERE account_id = $1 AND email_id = $2",
            )
            .bind(account_id)
            .bind(id)
            .execute(&mut *conn)
            .await;
            match res {
                Ok(_) => {
                    let _ = sqlx::query(
                        "UPDATE email8.emails SET deleted_at = now() WHERE account_id = $1 AND id = $2",
                    )
                    .bind(account_id)
                    .bind(id)
                    .execute(&mut *conn)
                    .await;
                    destroyed.push(id.to_string());
                }
                Err(e) => {
                    not_destroyed
                        .as_object_mut()
                        .unwrap()
                        .insert(id.to_string(), json!(e.to_string()));
                }
            }
        }
    }

    Ok(json!({
        "oldState": old_state,
        "newState": "1",
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed,
    }))
}

/// Read one address list from a JMAP Email/set `create` object.
fn addresses_of(spec: &Value, field: &str) -> Vec<crate::compose::Address> {
    spec.get(field)
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|a| {
                    let email = a.get("email").and_then(|v| v.as_str())?.trim();
                    if email.is_empty() {
                        return None;
                    }
                    Some(crate::compose::Address {
                        email: email.to_string(),
                        name: a.get("name").and_then(|v| v.as_str()).map(String::from),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The text body of a create object: `bodyValues` first (what JMAP clients
/// send), then `textBody`, then a plain `body` string.
fn body_text_of(spec: &Value) -> String {
    if let Some(values) = spec.get("bodyValues").and_then(|v| v.as_object()) {
        let mut parts: Vec<String> = Vec::new();
        for v in values.values() {
            if let Some(s) = v.get("value").and_then(|x| x.as_str()) {
                parts.push(s.to_string());
            }
        }
        if !parts.is_empty() {
            return parts.join("");
        }
    }
    if let Some(s) = spec.get("textBody").and_then(|v| v.as_str()) {
        return s.to_string();
    }
    spec.get("body")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string()
}

/// Create one email: render RFC 5322, persist the blob, ingest.
async fn email_create_one(
    state: &crate::data_api::AppState,
    m: &crate::auth::MailAuth,
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    spec: &Value,
) -> Result<Uuid, StoreOpError> {
    let from = addresses_of(spec, "from");
    let to = addresses_of(spec, "to");
    let cc = addresses_of(spec, "cc");
    let bcc = addresses_of(spec, "bcc");
    let reply_to = addresses_of(spec, "replyTo");
    if from.is_empty() || (to.is_empty() && cc.is_empty() && bcc.is_empty()) {
        return Err(StoreOpError::Conflict);
    }

    let message = crate::compose::ComposeMessage {
        from,
        to,
        cc,
        bcc,
        reply_to,
        subject: spec
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        body: body_text_of(spec),
        message_id: spec
            .get("messageId")
            .and_then(|v| v.as_str())
            .map(String::from),
        in_reply_to: spec
            .get("inReplyTo")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .map(String::from),
        references: spec
            .get("references")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect())
            .unwrap_or_default(),
    };
    let raw = message.render(chrono::Utc::now());

    // Persist the blob first: ingest links it, and a failure here must not
    // leave an email row pointing at bytes that do not exist.
    let hash = blake3::hash(&raw).to_hex().to_string();
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:write"],
    )
    .await
    .map_err(|_| StoreOpError::Conflict)?;
    storage
        .put(
            "",
            "",
            &format!("email8/blobs/{hash}"),
            "message/rfc822",
            raw.clone(),
        )
        .await
        .map_err(|_| StoreOpError::Conflict)?;

    // Target mailboxes: the create object's mailboxIds, else the default.
    let target: Vec<Uuid> = spec
        .get("mailboxIds")
        .and_then(|v| v.as_object())
        .map(|ids| {
            ids.iter()
                .filter(|(_, on)| on.as_bool().unwrap_or(false))
                .filter_map(|(k, _)| Uuid::parse_str(k).ok())
                .collect()
        })
        .unwrap_or_default();

    let outcome = crate::store_ops::ingest_email(
        conn,
        &storage,
        m.env_id(),
        account_id,
        &raw,
        &hash,
        "jmap",
        None,
        &target,
    )
    .await?;

    // A draft stays a draft: `$draft` is set when the client asked for it.
    if spec
        .get("keywords")
        .and_then(|v| v.get("$draft"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let _ = sqlx::query(
            "UPDATE email8.emails SET keywords = array_append(keywords, '$draft') \
             WHERE account_id = $1 AND id = $2 AND NOT ('$draft' = ANY(keywords))",
        )
        .bind(account_id)
        .bind(outcome.email_id)
        .execute(&mut *conn)
        .await;
    }

    Ok(outcome.email_id)
}

/// Apply one Email/set patch (keywords / mailboxIds).
pub(crate) async fn email_apply_patch(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    email_id: Uuid,
    patch: &Value,
) -> Result<(), StoreOpError> {
    if let Some(keywords) = patch.get("keywords").and_then(|v| v.as_object()) {
        // The patch object maps keyword → true (set) / false (clear).
        let mut kws: Vec<String> = Vec::new();
        for (k, on) in keywords {
            if on.as_bool().unwrap_or(false) {
                kws.push(k.to_ascii_lowercase());
            }
        }
        sqlx::query(
            "UPDATE email8.emails SET keywords = $3, updated_at = now() \
             WHERE account_id = $1 AND id = $2",
        )
        .bind(account_id)
        .bind(email_id)
        .bind(&kws)
        .execute(&mut *conn)
        .await?;
    }
    if let Some(mailbox_ids) = patch.get("mailboxIds").and_then(|v| v.as_object()) {
        // Re-place the email into the set of mailboxes (RFC 8620 -
        // mailboxIds is the authoritative membership set).
        sqlx::query("DELETE FROM email8.email_mailboxes WHERE account_id = $1 AND email_id = $2")
            .bind(account_id)
            .bind(email_id)
            .execute(&mut *conn)
            .await?;
        for (mailbox_str, on) in mailbox_ids {
            if !on.as_bool().unwrap_or(false) {
                continue;
            }
            let Ok(mailbox_id) = Uuid::parse_str(mailbox_str) else {
                continue;
            };
            let uid: i64 = sqlx::query_scalar(
                "UPDATE email8.mailboxes SET uid_next = uid_next + 1 \
                 WHERE account_id = $1 AND id = $2 RETURNING uid_next - 1",
            )
            .bind(account_id)
            .bind(mailbox_id)
            .fetch_optional(&mut *conn)
            .await?
            .unwrap_or(0);
            sqlx::query(
                "INSERT INTO email8.email_mailboxes (account_id, env_id, email_id, mailbox_id, imap_uid) \
                 VALUES ($1, (SELECT env_id FROM email8.principals WHERE id = $1), $2, $3, $4) \
                 ON CONFLICT (account_id, email_id, mailbox_id) DO NOTHING",
            )
            .bind(account_id)
            .bind(email_id)
            .bind(mailbox_id)
            .bind(uid)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// `Mailbox/set` - create / update / destroy mailboxes.
pub async fn mailbox_set(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let mut created = json!({});
    let mut updated: Vec<String> = Vec::new();
    let mut destroyed: Vec<String> = Vec::new();
    let mut not_created = json!({});
    let mut not_updated = json!({});
    let mut not_destroyed = json!({});

    if let Some(creates) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, props) in creates {
            let name = props.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.is_empty() {
                not_created
                    .as_object_mut()
                    .unwrap()
                    .insert(cid.clone(), json!("Mailbox name required"));
                continue;
            }
            let role = props.get("role").and_then(|v| v.as_str());
            let parent_id = props
                .get("parentId")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok());
            let id = Uuid::new_v4();
            let res = sqlx::query(
                "INSERT INTO email8.mailboxes \
                     (id, env_id, account_id, name, role, parent_id, uid_validity) \
                 SELECT $1, env_id, $2, $3, $4, $5, $6 \
                 FROM email8.principals WHERE id = $2",
            )
            .bind(id)
            .bind(account_id)
            .bind(name)
            .bind(role)
            .bind(parent_id)
            .bind(chrono::Utc::now().timestamp_millis())
            .execute(&mut *conn)
            .await;
            match res {
                Ok(_) => {
                    created
                        .as_object_mut()
                        .unwrap()
                        .insert(cid.clone(), json!({ "id": id.to_string(), "name": name }));
                }
                Err(e) => {
                    not_created
                        .as_object_mut()
                        .unwrap()
                        .insert(cid.clone(), json!(e.to_string()));
                }
            }
        }
    }

    if let Some(updates) = args.get("update").and_then(|v| v.as_object()) {
        for (id_str, patch) in updates {
            let Ok(id) = id_str.parse::<Uuid>() else {
                not_updated
                    .as_object_mut()
                    .unwrap()
                    .insert(id_str.clone(), json!("Invalid mailbox id"));
                continue;
            };
            let name = patch.get("name").and_then(|v| v.as_str());
            let subscribed = patch.get("isSubscribed").and_then(|v| v.as_bool());
            let res = sqlx::query(
                "UPDATE email8.mailboxes SET \
                     name = COALESCE($3, name), \
                     is_subscribed = COALESCE($4, is_subscribed), \
                     updated_at = now() \
                 WHERE account_id = $1 AND id = $2",
            )
            .bind(account_id)
            .bind(id)
            .bind(name)
            .bind(subscribed)
            .execute(&mut *conn)
            .await;
            match res {
                Ok(_) => updated.push(id_str.clone()),
                Err(e) => {
                    not_updated
                        .as_object_mut()
                        .unwrap()
                        .insert(id_str.clone(), json!(e.to_string()));
                }
            }
        }
    }

    if let Some(destroys) = args.get("destroy").and_then(|v| v.as_array()) {
        for id_val in destroys {
            let Some(id) = id_val.as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                not_destroyed
                    .as_object_mut()
                    .unwrap()
                    .insert(id_val.to_string(), json!("Invalid mailbox id"));
                continue;
            };
            // Refuse to destroy a non-empty mailbox (RFC 8620 §4.6:
            // destroy fails with mailboxHasEmail).
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM email8.email_mailboxes \
                 WHERE account_id = $1 AND mailbox_id = $2",
            )
            .bind(account_id)
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .unwrap_or(0);
            if count > 0 {
                not_destroyed
                    .as_object_mut()
                    .unwrap()
                    .insert(id.to_string(), json!("mailboxHasEmail"));
                continue;
            }
            let res = sqlx::query("DELETE FROM email8.mailboxes WHERE account_id = $1 AND id = $2")
                .bind(account_id)
                .bind(id)
                .execute(&mut *conn)
                .await;
            match res {
                Ok(_) => destroyed.push(id.to_string()),
                Err(e) => {
                    not_destroyed
                        .as_object_mut()
                        .unwrap()
                        .insert(id.to_string(), json!(e.to_string()));
                }
            }
        }
    }

    Ok(json!({
        "oldState": args.get("ifInState").and_then(|v| v.as_str()).unwrap_or("0"),
        "newState": "1",
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed,
    }))
}

/// `Identity/get` - the user's send identities (RFC 8622 §2.2).
pub async fn identity_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let ids: Option<Vec<String>> = args.get("ids").and_then(|v| v.as_array()).map(|a| {
        a.iter()
            .filter_map(|i| i.as_str().map(String::from))
            .collect()
    });
    let rows = if let Some(want) = &ids {
        sqlx::query(
            "SELECT id, address, name, reply_to, bcc_to, text_signature, html_signature \
             FROM email8.identities WHERE account_id = $1 AND id = ANY($2)",
        )
        .bind(account_id)
        .bind(want)
        .fetch_all(&mut *conn)
        .await?
    } else {
        sqlx::query(
            "SELECT id, address, name, reply_to, bcc_to, text_signature, html_signature \
             FROM email8.identities WHERE account_id = $1",
        )
        .bind(account_id)
        .fetch_all(&mut *conn)
        .await?
    };
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let address: String = r.get("address");
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                // RFC 8622 §2.2 names the identity's address `email`. The
                // column is `address` internally, so both keys are emitted:
                // clients (and the JMAP conformance surface) read `email`,
                // while anything already reading the column name keeps
                // working.
                "email": address,
                "address": address,
                "name": r.get::<Option<String>, _>("name"),
                "replyTo": r.get::<Option<String>, _>("reply_to"),
                "bccTo": r.get::<Option<String>, _>("bcc_to"),
                "textSignature": r.get::<Option<String>, _>("text_signature"),
                "htmlSignature": r.get::<Option<String>, _>("html_signature"),
            })
        })
        .collect();
    Ok(json!({ "list": list, "notFound": [] }))
}

/// `PushSubscription/get` - the user's push subscriptions (RFC 8620 §7).
pub async fn push_subscription_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let _ = args;
    let rows = sqlx::query(
        "SELECT id, endpoint, types_filter, expires_at \
         FROM email8.push_subscriptions WHERE account_id = $1",
    )
    .bind(account_id)
    .fetch_all(&mut *conn)
    .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                "endpoint": r.get::<String, _>("endpoint"),
                "types": r.get::<Option<String>, _>("types_filter"),
                "expires": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("expires_at")
                    .map(|d| d.to_rfc3339()),
            })
        })
        .collect();
    Ok(json!({ "list": list, "notFound": [] }))
}
// ── Groupware JMAP objects (story 4.5) ────────────────────────────────────

/// `Calendar/get` - the account's calendar list.
pub async fn calendar_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let _ = args;
    let rows = sqlx::query(
        "SELECT id, name, color, description, time_zone, supported_components, version \
         FROM email8.calendars WHERE account_id = $1 ORDER BY sort_order, id",
    )
    .bind(account_id)
    .fetch_all(&mut *conn)
    .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                "name": r.get::<String, _>("name"),
                "color": r.get::<Option<String>, _>("color"),
                "description": r.get::<Option<String>, _>("description"),
                "timeZone": r.get::<Option<String>, _>("time_zone"),
                "supportedComponents": r.get::<Vec<String>, _>("supported_components"),
            })
        })
        .collect();
    Ok(json!({ "list": list, "notFound": [] }))
}

/// `CalendarEvent/get` - events (with occurrence data) filtered by
/// calendar via propertiesFilter.
pub async fn calendar_event_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let calendar_filter: Option<Vec<String>> = args
        .get("filter")
        .and_then(|f| f.get("calendarIds"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        });
    let rows = if let Some(cals) = calendar_filter {
        let cal_ids: Vec<Uuid> = cals
            .iter()
            .filter_map(|s| Uuid::parse_str(s).ok())
            .collect();
        sqlx::query(
            "SELECT id, calendar_id, uid, display_name, data, occurrences, updated_at \
             FROM email8.calendar_events \
             WHERE account_id = $1 AND calendar_id = ANY($2) ORDER BY id",
        )
        .bind(account_id)
        .bind(&cal_ids)
        .fetch_all(&mut *conn)
        .await?
    } else {
        sqlx::query(
            "SELECT id, calendar_id, uid, display_name, data, occurrences, updated_at \
             FROM email8.calendar_events WHERE account_id = $1 ORDER BY id",
        )
        .bind(account_id)
        .fetch_all(&mut *conn)
        .await?
    };
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                "calendarId": r.get::<Uuid, _>("calendar_id").to_string(),
                "uid": r.get::<String, _>("uid"),
                "title": r.get::<Option<String>, _>("display_name"),
                "data": r.get::<serde_json::Value, _>("data"),
                "occurrences": r.get::<serde_json::Value, _>("occurrences"),
                "updated": r.get::<chrono::DateTime<chrono::Utc>, _>("updated_at").to_rfc3339(),
            })
        })
        .collect();
    Ok(json!({ "list": list, "notFound": [] }))
}

/// `AddressBook/get` - the account's address books.
pub async fn addressbook_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let _ = args;
    let rows = sqlx::query(
        "SELECT id, name, description, version \
         FROM email8.addressbooks WHERE account_id = $1 ORDER BY id",
    )
    .bind(account_id)
    .fetch_all(&mut *conn)
    .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                "name": r.get::<String, _>("name"),
                "description": r.get::<Option<String>, _>("description"),
            })
        })
        .collect();
    Ok(json!({ "list": list, "notFound": [] }))
}

/// `ContactCard/get` - contact cards (the parsed vCard JSON + the
/// normalized emails array for ham-override lookups).
pub async fn contact_card_get(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let book_filter: Option<Vec<String>> = args
        .get("filter")
        .and_then(|f| f.get("addressbookIds"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        });
    let rows = if let Some(books) = book_filter {
        let ids: Vec<Uuid> = books
            .iter()
            .filter_map(|s| Uuid::parse_str(s).ok())
            .collect();
        sqlx::query(
            "SELECT id, addressbook_id, display_name, card, emails, updated_at \
             FROM email8.contact_cards \
             WHERE account_id = $1 AND addressbook_id = ANY($2) ORDER BY id",
        )
        .bind(account_id)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?
    } else {
        sqlx::query(
            "SELECT id, addressbook_id, display_name, card, emails, updated_at \
             FROM email8.contact_cards WHERE account_id = $1 ORDER BY id",
        )
        .bind(account_id)
        .fetch_all(&mut *conn)
        .await?
    };
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id").to_string(),
                "addressbookId": r.get::<Uuid, _>("addressbook_id").to_string(),
                "displayName": r.get::<Option<String>, _>("display_name"),
                "card": r.get::<serde_json::Value, _>("card"),
                "emails": r.get::<Vec<String>, _>("emails"),
            })
        })
        .collect();
    Ok(json!({ "list": list, "notFound": [] }))
}

// ── EmailSubmission/set (story 3.11) ──────────────────────────────────────

/// `EmailSubmission/set` - create submissions by proxying to the Mta
/// `/v1/internal/submit` API (RFC 8621 §6.3). Each create carries the
/// draft Email id + envelope; onSuccessUpdateEmail-style chaining is
/// the client's follow-up Email/set call.
/// The envelope a submission needs, derived from its Email (RFC 8621 §7.5).
struct DraftEnvelope {
    mail_from: String,
    rcpt_to: Vec<String>,
}

/// Derive the RFC 8621 §7.5 envelope for a draft Email.
///
/// `mailFrom` is the `Sender` address when present, otherwise the first
/// `From`; `rcptTo` is the deduplicated `To` + `Cc` + `Bcc` list. The
/// addresses come from the message itself (the store keeps no per-header
/// columns for them), parsed with the same MIME reader the rest of the
/// store uses, so EAI addresses survive.
async fn load_draft_envelope(
    state: &crate::data_api::AppState,
    m: &crate::auth::MailAuth,
    account_id: Uuid,
    email_id: &str,
) -> Result<DraftEnvelope, String> {
    let email_pk = Uuid::parse_str(email_id).map_err(|_| "invalidProperties: emailId")?;
    let mut conn = state.pool.acquire().await.map_err(|e| e.to_string())?;
    use sqlx::Acquire as _;
    let mut tx = conn.begin().await.map_err(|e| e.to_string())?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(m.env_id())
        .bind(&m.auth.claims.sub)
        .bind(&m.auth.claims.token_tp)
        .bind(&m.auth.claims.scope)
        .bind(m.auth.is_platform_admin())
        .bind(false)
        .bind(m.auth.claims.is_env_admin())
        .bind(Uuid::parse_str(&m.auth.claims.sub).ok())
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("SELECT set_config('app.account_id', $1::text, true)")
        .bind(account_id.to_string())
        .execute(&mut *tx)
        .await;
    let blob: Option<String> =
        sqlx::query_scalar("SELECT blob_hash FROM email8.emails WHERE account_id = $1 AND id = $2")
            .bind(account_id)
            .bind(email_pk)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    let _ = tx.commit().await;
    let Some(blob_hash) = blob else {
        return Err("emailNotFound".to_string());
    };
    // The raw message backs the envelope: read it from Storage.
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:read"],
    )
    .await
    .map_err(|e| e.to_string())?;
    let raw = storage
        .get("", "", &format!("email8/blobs/{blob_hash}"))
        .await
        .map_err(|e| e.to_string())?;
    let parsed = ParsedMessage::parse(&raw).map_err(|e| e.to_string())?;
    // `from_address`/`to_addresses` already strip display names and angle
    // brackets and return bare addr-specs.
    let mail_from = parsed
        .header("sender")
        .map(|s| s.trim().to_string())
        .map(|s| match (s.rfind('<'), s.rfind('>')) {
            (Some(open), Some(close)) if open < close => s[open + 1..close].trim().to_string(),
            _ => s,
        })
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.from_address())
        .unwrap_or_default();
    if mail_from.is_empty() {
        return Err("forbiddenMailFrom".to_string());
    }
    // `Bcc` is not exposed by the parser (the store never writes it into a
    // stored message), so To + Cc is the derivable recipient set.
    let mut rcpt_to: Vec<String> = Vec::new();
    for addr in parsed.to_addresses() {
        let email = addr.trim().to_string();
        if !email.is_empty() && !rcpt_to.iter().any(|a| a.eq_ignore_ascii_case(&email)) {
            rcpt_to.push(email);
        }
    }
    if let Some(cc) = parsed.header("cc") {
        for addr in email8::mail_core::ParsedMessage::parse(
            format!("Cc: {cc}\r\n\r\n").as_bytes(),
        )
        .map(|p| p.to_addresses())
        .unwrap_or_default()
        {
            let email = addr.trim().to_string();
            if !email.is_empty() && !rcpt_to.iter().any(|a| a.eq_ignore_ascii_case(&email)) {
                rcpt_to.push(email);
            }
        }
    }
    Ok(DraftEnvelope {
        mail_from,
        rcpt_to,
    })
}

pub async fn email_submission_set(
    state: &crate::data_api::AppState,
    m: &crate::auth::MailAuth,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, String> {
    let mut created = serde_json::Map::new();
    let mut not_created = serde_json::Map::new();
    if let Some(creates) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, sub) in creates {
            let email_id = sub
                .get("emailId")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if email_id.is_empty() {
                not_created.insert(cid.clone(), json!("invalidProperties: emailId"));
                continue;
            }
            // RFC 8621 §7.5: `envelope` is OPTIONAL. When it is absent the
            // server MUST generate it from the referenced Email:
            // mailFrom = Sender, else From; rcptTo = the deduplicated To + Cc
            // + Bcc addresses. Requiring a client-supplied envelope rejected
            // every spec-conforming client, and the webmail's Send silently
            // reported success while nothing was queued.
            let draft = load_draft_envelope(state, m, account_id, email_id).await;
            let draft = match draft {
                Ok(d) => d,
                Err(reason) => {
                    not_created.insert(cid.clone(), json!(reason));
                    continue;
                }
            };
            // An explicit envelope still wins, per the same section.
            let return_path = sub
                .get("envelope")
                .and_then(|e| e.get("mailFrom"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| draft.mail_from.clone());
            let rcpts: Vec<String> = match sub
                .get("envelope")
                .and_then(|e| e.get("rcptTo"))
                .and_then(|v| v.as_array())
            {
                Some(a) if !a.is_empty() => a
                    .iter()
                    .filter_map(|r| r.as_str().map(String::from))
                    .collect(),
                _ => draft.rcpt_to.clone(),
            };
            if rcpts.is_empty() {
                not_created.insert(cid.clone(), json!("noRecipients"));
                continue;
            }
            // Resolve the draft email's blob hash (RLS-scoped read).
            //
            // The connection needs the SAME tenant context the request path
            // stamps, and it must be stamped inside a transaction that the
            // read shares: `sentin8_set_tenant_context` sets its GUCs with
            // `is_local => true`, so a bare 1-arg call on a pooled connection
            // left every lookup empty and the submission answered
            // `emailNotFound` for a draft that existed.
            let mut conn = state.pool.acquire().await.map_err(|e| e.to_string())?;
            use sqlx::Acquire as _;
            let mut tx = conn.begin().await.map_err(|e| e.to_string())?;
            let _ = sqlx::query(
                "SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(m.env_id())
            .bind(&m.auth.claims.sub)
            .bind(&m.auth.claims.token_tp)
            .bind(&m.auth.claims.scope)
            .bind(m.auth.is_platform_admin())
            .bind(false)
            .bind(m.auth.claims.is_env_admin())
            .bind(Uuid::parse_str(&m.auth.claims.sub).ok())
            .execute(&mut *tx)
            .await;
            // The `emails` policy admits the row on
            // `account_id = sentin8_current_account_id()` as well, so the
            // holder binding has to be stamped too - the tenant context alone
            // left it NULL and the lookup still returned nothing.
            let _ = sqlx::query("SELECT set_config('app.account_id', $1::text, true)")
                .bind(account_id.to_string())
                .execute(&mut *tx)
                .await;
            let email_pk: Uuid = match Uuid::parse_str(email_id) {
                Ok(v) => v,
                Err(_) => {
                    not_created.insert(cid.clone(), json!("invalid emailId"));
                    continue;
                }
            };
            let blob: Option<String> = sqlx::query_scalar(
                "SELECT blob_hash FROM email8.emails WHERE account_id = $1 AND id = $2",
            )
            .bind(account_id)
            .bind(email_pk)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            let _ = tx.commit().await;
            let Some(blob_hash) = blob else {
                not_created.insert(cid.clone(), json!("emailNotFound"));
                continue;
            };
            // Proxy to Mta. Mta RE-VERIFIES the caller's token and its
            // `email8:submission:send` scope, so the USER's bearer is what
            // must travel - a store service token is refused ("expected
            // Bearer token" / a missing scope).
            let caller_token = m
                .raw_token
                .clone()
                .or_else(|| std::env::var("EMAIL8_STORE_TOKEN").ok().filter(|t| !t.is_empty()))
                .unwrap_or_default();
            let client = reqwest::Client::new();
            let url = format!(
                "{}/v1/internal/submit",
                state.config.mta_url.trim_end_matches('/')
            );
            let resp = client
                .post(&url)
                .bearer_auth(caller_token)
                .json(&json!({
                    "env_id": m.env_id(),
                    "account_id": account_id,
                    "user_sub": m.user_sub().unwrap_or_default(),
                    "return_path": return_path,
                    "recipients": rcpts,
                    "blob_hash": blob_hash,
                    "size": 0,
                    "source": "jmap",
                    "idempotency_key": cid,
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
                created.insert(
                    cid.clone(),
                    json!({
                        "id": body.get("queue_id").cloned().unwrap_or(json!("pending")),
                        "emailId": email_id,
                    }),
                );
                // RFC 8621 §6.4 onSuccess chaining: the submission
                // succeeded - apply onSuccessUpdateEmail (a patch over
                // the draft, typically `keywords: {$draft: null, $seen:
                // true}` + a Sent mailbox move) or destroy it
                // (onSuccessDestroyEmail).
                if let Ok(draft_pk) = email_id.parse::<Uuid>() {
                    if let Some(on_patch) = sub.get("onSuccessUpdateEmail") {
                        if let Err(e) =
                            chain_update_email(state, m, account_id, draft_pk, on_patch).await
                        {
                            tracing::warn!(error = %e, "email8:store: onSuccessUpdateEmail failed (submission kept)");
                        }
                    } else if sub
                        .get("onSuccessDestroyEmail")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        if let Err(e) = chain_destroy_email(state, m, account_id, draft_pk).await {
                            tracing::warn!(error = %e, "email8:store: onSuccessDestroyEmail failed (submission kept)");
                        }
                    }
                }
            } else {
                let err = resp.text().await.unwrap_or_else(|_| "submit failed".into());
                not_created.insert(cid.clone(), json!(err));
            }
        }
    }
    Ok(json!({
        "oldState": args.get("ifInState").and_then(|v| v.as_str()).unwrap_or("0"),
        "newState": "1",
        "created": Value::Object(created),
        "notCreated": Value::Object(not_created),
    }))
}

/// RFC 8621 §6.4 - apply `onSuccessUpdateEmail`: a standard Email/set
/// patch over the submitted draft (keywords nulling + mailbox moves).
async fn chain_update_email(
    state: &crate::data_api::AppState,
    m: &crate::auth::MailAuth,
    account_id: Uuid,
    email_id: Uuid,
    patch: &Value,
) -> Result<(), String> {
    let mut conn = state.pool.acquire().await.map_err(|e| e.to_string())?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(m.env_id())
        .execute(&mut *conn)
        .await;
    email_apply_patch(&mut conn, account_id, email_id, patch)
        .await
        .map_err(|e| e.to_string())?;
    // The changelog 'updated' entry keeps SSE/push consumers in sync.
    // The table requires (change_id, changes) - a partial insert violates
    // NOT NULL and silently failed, so push consumers never saw the change.
    let change = crate::store_ops::next_change_id(&mut conn, account_id, Collection::Email).await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO email8.changelog (account_id, env_id, collection, change_id, changes) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(account_id)
    .bind(m.env_id())
    .bind(Collection::Email as u16 as i16)
    .bind(change)
    .bind(serde_json::json!([{"op": "upd", "id": email_id.to_string()}]))
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// RFC 8621 §6.4 - destroy the draft after successful submission
/// (membership rows removed + tombstone; the IMAP EXPUNGE semantics).
async fn chain_destroy_email(
    state: &crate::data_api::AppState,
    m: &crate::auth::MailAuth,
    account_id: Uuid,
    email_id: Uuid,
) -> Result<(), String> {
    let mut tx = state.pool.begin().await.map_err(|e| e.to_string())?;
    // Full tenant context + the holder binding, in the SAME transaction as
    // the writes: the GUCs are `is_local`, so a 1-arg stamp on a separate
    // statement left the policy with no account and every delete matched
    // zero rows (the submitted draft stayed in Drafts).
    let _ = sqlx::query(
        "SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(m.env_id())
    .bind(&m.auth.claims.sub)
    .bind(&m.auth.claims.token_tp)
    .bind(&m.auth.claims.scope)
    .bind(m.auth.is_platform_admin())
    .bind(false)
    .bind(m.auth.claims.is_env_admin())
    .bind(Uuid::parse_str(&m.auth.claims.sub).ok())
    .execute(&mut *tx)
    .await;
    let _ = sqlx::query("SELECT set_config('app.account_id', $1::text, true)")
        .bind(account_id.to_string())
        .execute(&mut *tx)
        .await;
    sqlx::query("DELETE FROM email8.email_mailboxes WHERE account_id = $1 AND email_id = $2")
        .bind(account_id)
        .bind(email_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("UPDATE email8.emails SET deleted_at = now() WHERE account_id = $1 AND id = $2")
        .bind(account_id)
        .bind(email_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    let change = crate::store_ops::next_change_id(&mut tx, account_id, Collection::Email)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO email8.changelog (account_id, env_id, collection, change_id, changes) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(account_id)
    .bind(m.env_id())
    .bind(Collection::Email as u16 as i16)
    .bind(change)
    .bind(serde_json::json!([{"op": "destroyed", "id": email_id.to_string()}]))
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

/// `PushSubscription/set` - create/update/destroy push subscriptions
/// (RFC 8620 §7.2 + RFC 8887 §5). New subscriptions get a verification
/// code; the store marks them unverified until the client posts the
/// code back through the push endpoint.
pub async fn push_subscription_set(
    conn: &mut sqlx::PgConnection,
    env_id: uuid::Uuid,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let mut created = serde_json::Map::new();
    let mut not_found: Vec<String> = Vec::new();

    if let Some(create_map) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, obj) in create_map {
            let Some(endpoint) = obj.get("endpoint").and_then(|v| v.as_str()) else {
                created.insert(
                    cid.clone(),
                    serde_json::json!({ "error": "invalidProperties" }),
                );
                continue;
            };
            let types = obj
                .get("types")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| t.as_str())
                        .map(crate::data_api::push_type_code)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let expires = obj
                .get("expires")
                .and_then(|v| v.as_str())
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&chrono::Utc));
            let verification_code = crate::data_api::random_token();
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO email8.push_subscriptions \
                    (id, env_id, account_id, types, endpoint, keys, verification_code, verified, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, '{}', $6, FALSE, $7)",
            )
            .bind(id)
            .bind(env_id)
            .bind(account_id)
            .bind(&types)
            .bind(endpoint)
            .bind(&verification_code)
            .bind(expires)
            .execute(&mut *conn)
            .await?;
            created.insert(
                cid.clone(),
                serde_json::json!({
                    "id": id.to_string(),
                    "endpoint": endpoint,
                    "verificationCode": verification_code,
                    "verified": false,
                }),
            );
        }
    }

    if let Some(update_map) = args.get("update").and_then(|v| v.as_object()) {
        for (id, patch) in update_map {
            let Ok(pk) = id.parse::<Uuid>() else {
                not_found.push(id.clone());
                continue;
            };
            let n = sqlx::query(
                "UPDATE email8.push_subscriptions \
                 SET types = COALESCE($3, types), \
                     expires_at = COALESCE($4, expires_at) \
                 WHERE account_id = $1 AND id = $2",
            )
            .bind(account_id)
            .bind(pk)
            .bind(patch.get("types").and_then(|v| v.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|t| t.as_str())
                    .map(crate::data_api::push_type_code)
                    .collect::<Vec<i16>>()
            }))
            .bind(
                patch
                    .get("expires")
                    .and_then(|v| v.as_str())
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|d| d.with_timezone(&chrono::Utc)),
            )
            .execute(&mut *conn)
            .await?;
            if n.rows_affected() == 0 {
                not_found.push(id.clone());
            }
        }
    }

    if let Some(ids) = args.get("destroy") {
        let Some(id_list) = ids.as_array() else {
            return Err(StoreOpError::Db(sqlx::Error::Protocol(
                "destroy must be an array".into(),
            )));
        };
        for id in id_list {
            let Some(pk) = id.as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                not_found.push(id.to_string());
                continue;
            };
            let n = sqlx::query(
                "DELETE FROM email8.push_subscriptions WHERE account_id = $1 AND id = $2",
            )
            .bind(account_id)
            .bind(pk)
            .execute(&mut *conn)
            .await?;
            if n.rows_affected() == 0 {
                not_found.push(id.to_string());
            }
        }
    }

    Ok(serde_json::json!({ "created": created, "updated": {}, "notFound": not_found }))
}

// ── Vacation response (JMAP VacationResponse, RFC 8621 §8) ───────────────

/// The id RFC 8621 §8 fixes for the one VacationResponse object.
pub const VACATION_SINGLETON_ID: &str = "singleton";

/// Load the account's VacationResponse row, creating the default one on
/// first use.
///
/// RFC 8621 §8.1: "There MUST only be exactly one VacationResponse object
/// in an account. It MUST have the id `singleton`." The object therefore
/// always exists; an empty `list` is a protocol violation, not an "unset"
/// state. Creating the row lazily on read keeps account provisioning
/// untouched and still guarantees the object is present from the very
/// first call (an autoresponder that was never configured is simply
/// `isEnabled: false`).
async fn vacation_row(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    account_id: Uuid,
) -> Result<sqlx::postgres::PgRow, StoreOpError> {
    sqlx::query(
        "INSERT INTO email8.vacation_responses (env_id, account_id) \
         VALUES ($1, $2) ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(env_id)
    .bind(account_id)
    .execute(&mut *conn)
    .await?;
    let row = sqlx::query(
        "SELECT is_enabled, from_date, to_date, subject, text_body, html_body \
         FROM email8.vacation_responses WHERE env_id = $1 AND account_id = $2",
    )
    .bind(env_id)
    .bind(account_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(row)
}

/// `VacationResponse/get` - always the single `singleton` object.
pub async fn vacation_response_get(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    let row = vacation_row(conn, env_id, account_id).await?;
    let object = serde_json::json!({
        "id": VACATION_SINGLETON_ID,
        "isEnabled": row.get::<bool, _>("is_enabled"),
        "fromDate": row
            .get::<Option<chrono::DateTime<chrono::Utc>>, _>("from_date")
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        "toDate": row
            .get::<Option<chrono::DateTime<chrono::Utc>>, _>("to_date")
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        "subject": row.get::<Option<String>, _>("subject"),
        "textBody": row.get::<Option<String>, _>("text_body"),
        "htmlBody": row.get::<Option<String>, _>("html_body"),
    });
    // `ids: null` (or absent) means "all", which for a singleton is itself.
    let wanted = match args.get("ids") {
        None | Some(Value::Null) => true,
        Some(Value::Array(list)) => list
            .iter()
            .any(|i| i.as_str() == Some(VACATION_SINGLETON_ID)),
        Some(_) => true,
    };
    let (list, not_found) = if wanted {
        (vec![object], Vec::<String>::new())
    } else {
        (
            Vec::new(),
            vec![VACATION_SINGLETON_ID.to_string()],
        )
    };
    Ok(serde_json::json!({ "list": list, "notFound": not_found }))
}

/// `VacationResponse/set` - update the singleton (RFC 8621 §8.2).
///
/// Creation and destruction are refused: the object always exists and
/// cannot be removed, so `create`/`destroy` answer `forbidden` per RFC 8620
/// §5.3 (the standard SetError for an operation the server does not allow
/// on that object).
pub async fn vacation_response_set(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    account_id: Uuid,
    args: &Value,
) -> Result<Value, StoreOpError> {
    vacation_row(conn, env_id, account_id).await?;
    let mut updated = serde_json::Map::new();
    let mut not_updated = serde_json::Map::new();

    if let Some(patches) = args.get("update").and_then(|v| v.as_object()) {
        for (id, patch) in patches {
            if id != VACATION_SINGLETON_ID {
                not_updated.insert(
                    id.clone(),
                    json!({ "type": "notFound" }),
                );
                continue;
            }
            let Some(patch) = patch.as_object() else {
                not_updated.insert(
                    id.clone(),
                    json!({ "type": "invalidProperties", "description": "update must be an object" }),
                );
                continue;
            };
            // Parse every present property BEFORE writing, so a bad value
            // cannot leave the singleton half-applied (RFC 8620 §5.3: an
            // update is atomic).
            let mut bad: Vec<String> = Vec::new();
            let mut is_enabled: Option<bool> = None;
            let mut from_date: Option<Option<chrono::DateTime<chrono::Utc>>> = None;
            let mut to_date: Option<Option<chrono::DateTime<chrono::Utc>>> = None;
            let mut subject: Option<Option<String>> = None;
            let mut text_body: Option<Option<String>> = None;
            let mut html_body: Option<Option<String>> = None;
            for (key, value) in patch {
                match key.as_str() {
                    "isEnabled" => match value.as_bool() {
                        Some(b) => is_enabled = Some(b),
                        None => bad.push(key.clone()),
                    },
                    "fromDate" => match rfc3339_or_null(value) {
                        Some(d) => from_date = Some(d),
                        None => bad.push(key.clone()),
                    },
                    "toDate" => match rfc3339_or_null(value) {
                        Some(d) => to_date = Some(d),
                        None => bad.push(key.clone()),
                    },
                    "subject" => match text_or_null(value) {
                        Some(s) => subject = Some(s),
                        None => bad.push(key.clone()),
                    },
                    "textBody" => match text_or_null(value) {
                        Some(s) => text_body = Some(s),
                        None => bad.push(key.clone()),
                    },
                    "htmlBody" => match text_or_null(value) {
                        Some(s) => html_body = Some(s),
                        None => bad.push(key.clone()),
                    },
                    // `id` is immutable; any other property (including the
                    // RFC 8620 `keyword`/`mailboxIds` style extensions) is
                    // not part of the object.
                    "id" => {}
                    other => bad.push(other.to_string()),
                }
            }
            if !bad.is_empty() {
                bad.sort();
                bad.dedup();
                not_updated.insert(
                    id.clone(),
                    json!({ "type": "invalidProperties", "properties": bad }),
                );
                continue;
            }
            sqlx::query(
                "UPDATE email8.vacation_responses SET \
                    is_enabled = COALESCE($3, is_enabled), \
                    from_date  = CASE WHEN $4 THEN $5 ELSE from_date END, \
                    to_date    = CASE WHEN $6 THEN $7 ELSE to_date END, \
                    subject    = CASE WHEN $8 THEN $9 ELSE subject END, \
                    text_body  = CASE WHEN $10 THEN $11 ELSE text_body END, \
                    html_body  = CASE WHEN $12 THEN $13 ELSE html_body END, \
                    updated_at = now() \
                 WHERE env_id = $1 AND account_id = $2",
            )
            .bind(env_id)
            .bind(account_id)
            .bind(is_enabled)
            .bind(from_date.is_some())
            .bind(from_date.flatten())
            .bind(to_date.is_some())
            .bind(to_date.flatten())
            .bind(subject.is_some())
            .bind(subject.flatten())
            .bind(text_body.is_some())
            .bind(text_body.flatten())
            .bind(html_body.is_some())
            .bind(html_body.flatten())
            .execute(&mut *conn)
            .await?;
            updated.insert(id.clone(), Value::Null);
        }
    }

    let forbidden = |args: &Value, key: &str, out: &mut serde_json::Map<String, Value>| {
        if let Some(map) = args.get(key).and_then(|v| v.as_object()) {
            for id in map.keys() {
                out.insert(id.clone(), json!({ "type": "forbidden" }));
            }
        }
        if let Some(list) = args.get(key).and_then(|v| v.as_array()) {
            for id in list {
                if let Some(id) = id.as_str() {
                    out.insert(id.to_string(), json!({ "type": "forbidden" }));
                }
            }
        }
    };
    let mut not_created = serde_json::Map::new();
    let mut not_destroyed = serde_json::Map::new();
    forbidden(args, "create", &mut not_created);
    forbidden(args, "destroy", &mut not_destroyed);

    Ok(json!({
        "created": {},
        "updated": updated,
        "destroyed": [],
        "notCreated": not_created,
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed,
    }))
}

/// `Some(Some(date))` for a good timestamp, `Some(None)` for an explicit
/// null (clear the field), `None` when the value is not a UTCDate.
fn rfc3339_or_null(
    value: &Value,
) -> Option<Option<chrono::DateTime<chrono::Utc>>> {
    match value {
        Value::Null => Some(None),
        Value::String(s) => chrono::DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|d| Some(d.with_timezone(&chrono::Utc))),
        _ => None,
    }
}

/// Same three-way shape as [`rfc3339_or_null`] for nullable strings.
fn text_or_null(value: &Value) -> Option<Option<String>> {
    match value {
        Value::Null => Some(None),
        Value::String(s) => Some(Some(s.clone())),
        _ => None,
    }
}
