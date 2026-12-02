// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! Internal data API - the typed service-to-service surface Mta, Access
//! and Apps call (M2M-authenticated). Also carries the user context of
//! the *originating* caller via headers when proxied (master design §4.8).

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use uuid::Uuid;

use email8::contracts::{
    BlobQuotaVerdict, ChangesSinceRequest, ChangesSinceResponse, Collection,
    CreateMailboxRequest, IngestMessage, IngestedEmail, MailboxDto, ResolveAddressRequest,
    ResolvedAddress, SubmitRequest, SubmitResponse,
};
use sqlx::Row;

use crate::{auth, config::StoreConfig, store_ops};

/// Service state: the service config + the shell `ServiceCore`
/// (pool + Sentin8:Policy engine + shared admin surface - Phase 28 §3.6).
/// The engine inside `core.admin` is the SAME instance the step-5 gate
/// evaluates, so admin writes and request-time decisions agree.
/// (`ServiceCore` is not `Clone`; `Arc` gives the cheap axum-state clone.)
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<StoreConfig>,
    pub pool: sqlx::PgPool,
    pub core: std::sync::Arc<sentin8::shell::ServiceCore>,
    /// The boot-loaded workload registry map - the authorization
    /// record for cert-presenting internal callers (auth DESIGN
    /// §4.3f; group DESIGN.md §3.1).
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
}

/// `POST /v1/internal/resolve` - RCPT resolution (sub-addressing, aliases,
/// catch-all, group expansion).
// ── Typed response envelopes (OAPEC JMAP semantics) ──────────────

/// An email with its mailbox memberships (wire mirror of the stored doc;
/// `metadata` stays a value field per JMAP).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EmailDoc {
    /// The email id.
    pub id: Uuid,
    /// The blob the full message lives in.
    pub blob_hash: String,
    /// The thread id.
    pub thread_id: Uuid,
    /// Size in bytes.
    pub size: i64,
    /// When the email was received.
    pub received_at: chrono::DateTime<chrono::Utc>,
    /// Send date (absent for drafts).
    pub sent_at: Option<chrono::DateTime<chrono::Utc>>,
    /// RFC 5322 Message-ID.
    pub message_id: Option<String>,
    /// Subject.
    pub subject: Option<String>,
    /// Preview snippet.
    pub preview: Option<String>,
    /// IMAP keywords/flags.
    pub keywords: Vec<String>,
    /// Attachment presence.
    pub has_attachment: bool,
    /// The raw metadata document (JMAP extension fields).
    pub metadata: serde_json::Value,
    /// Mailbox memberships + per-mailbox UIDs.
    pub mailboxes: serde_json::Value,
    /// The full RFC 5322 message, base64-encoded.
    ///
    /// POP3 RETR/TOP and IMAP BODY fetches serve the message BYTES, and the
    /// blob is only reachable through the Store - without this field every
    /// RETR answered "no such message" because the access layer had no way
    /// to materialise the body (PROTO-09).
    pub raw_b64: String,
}

/// One mailbox email row (IMAP/POP3 projection).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MailboxEmailRow {
    /// The email id.
    pub id: Uuid,
    /// The IMAP UID in the mailbox.
    pub uid: u32,
    /// Size in bytes.
    pub size: i64,
    /// IMAP keywords/flags.
    pub keywords: Vec<String>,
    /// Subject.
    pub subject: Option<String>,
    /// Received timestamp.
    pub received_at: chrono::DateTime<chrono::Utc>,
}

/// Mailbox emails list.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MailboxEmails {
    /// The mailbox's emails.
    pub items: Vec<MailboxEmailRow>,
}

/// Blob-store ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BlobStored {
    /// The content-addressed blob hash.
    pub blob_hash: String,
    /// Blob size in bytes.
    pub size: usize,
}

/// Keyword-set ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct KeywordsUpdated {
    /// Always `true` (else the request errors).
    pub updated: bool,
}

/// Copy ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CopiedCount {
    /// Emails copied.
    pub copied: usize,
}

/// Append (IMAP APPEND) result.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AppendResult {
    /// The created email id.
    pub email_id: Uuid,
    /// The UID assigned in the target mailbox (absent in preview-only paths).
    pub imap_uid: Option<u32>,
}

/// Sieve scripts list.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveScriptRow {
    /// The script id.
    pub id: Uuid,
    /// The script name.
    pub name: String,
    /// Whether the script is active.
    pub is_active: bool,
    /// Source size in bytes.
    pub size: i64,
}

/// Sieve scripts list.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveList {
    /// The script rows.
    pub items: Vec<SieveScriptRow>,
}

/// Sieve script content.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveSource {
    /// The script source (UTF-8).
    pub source: String,
}

/// Sieve put ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveStored {
    /// Always `true`.
    pub stored: bool,
}

/// Sieve active-script ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveActiveAck {
    /// The now-active script name (empty = none).
    pub active: String,
}

/// Sieve delete ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveDeleted {
    /// `true` when a script row was removed.
    pub deleted: bool,
}

/// Sieve rename ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SieveRenamed {
    /// Always `true`.
    pub renamed: bool,
}

/// Destroy count ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DestroyedCount {
    /// Emails destroyed.
    pub destroyed: usize,
}

/// ACL grant ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AclGranted {
    /// Always `true`.
    pub granted: bool,
}

/// ACL revoke ack.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AclRevoked {
    /// Whether the grant existed (and was removed).
    pub revoked: bool,
}

/// Effective-rights read.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AclEffectiveRights {
    /// The rights bitmask (RFC 2086-style ACL int; owner = i32::MAX).
    pub rights: i32,
    /// Whether the grantee owns the mailbox.
    pub is_owner: bool,
}

#[utoipa::path(
    post,
    path = "/v1/internal/resolve",
    request_body = ResolvedAddress,
    responses(
        (status = 200, description = "Resolved address", body = ResolvedAddress),
    ),
    security(),
    tag = "store",
)]
pub async fn resolve_address(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ResolveAddressRequest>,
) -> Result<Json<ResolvedAddress>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, Uuid::nil()).await;
    let lower = req.address.to_ascii_lowercase();

    // Group expansion first.
    let members = store_ops::group_members(&mut tx, req.env_id, &lower)
        .await
        .map_err(err_op)?;
    if !members.is_empty() {
        tx.commit().await.map_err(err_db)?;
        return Ok(Json(ResolvedAddress::Group {
            group_id: Uuid::nil(),
            members,
        }));
    }
    match store_ops::resolve_address(&mut tx, req.env_id, &req.address)
        .await
        .map_err(err_op)?
    {
        Some(account_id) => {
            tx.commit().await.map_err(err_db)?;
            Ok(Json(ResolvedAddress::Account {
                account_id,
                name: req.address.clone(),
                address: req.address,
            }))
        }
        None => {
            tx.commit().await.map_err(err_db)?;
            Ok(Json(ResolvedAddress::External {
                address: req.address,
            }))
        }
    }
}

/// `POST /v1/internal/ingest` - local delivery filing.
#[utoipa::path(
    post,
    path = "/v1/internal/ingest",
    request_body = IngestedEmail,
    responses(
        (status = 200, description = "Ingested", body = IngestedEmail),
    ),
    security(),
    tag = "store",
)]
pub async fn ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IngestMessage>,
) -> Result<Json<IngestedEmail>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    // Fetch the raw bytes from Storage before opening the transaction.
    let raw = fetch_blob(&state, &req.blob_hash).await?;
    // One Storage client for the whole ingest: the blob read here and the
    // account's Sieve script the filter loads (store design §2).
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:read"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;

    let outcome = store_ops::ingest_email(
        &mut tx,
        &storage,
        req.env_id,
        req.account_id,
        &raw,
        &req.blob_hash,
        &req.source,
        req.spam_percentage,
        &req.mailboxes,
    )
    .await;
    let outcome = match outcome {
        Ok(o) => o,
        // Discarded by a Sieve filter: nothing was filed, but the delivery
        // SUCCEEDED (RFC 5228 §4.4) - answer 200 with a zeroed body so the
        // MTA records the recipient as completed rather than retrying.
        Err(store_ops::StoreOpError::Discarded) => {
            tx.commit().await.map_err(err_db)?;
            return Ok(Json(IngestedEmail {
                email_id: Uuid::nil(),
                account_id: req.account_id,
                thread_id: Uuid::nil(),
                mailboxes: Vec::new(),
                change_id: 0,
                size: raw.len() as i64,
            }));
        }
        Err(e) => return Err(map_op(e)),
    };

    // Outbox event: email8:mail:email:ingested (inbox-first, same tx window).
    // `user_id` (the principal's Sentin8:Auth sub) rides the payload so
    // the BFF /subscribe per-user filter (platform story 0.5) can fan the
    // event to the owning session only.
    let user_id: Option<Uuid> =
        sqlx::query_scalar("SELECT sentin8_auth_user_id FROM email8.principals WHERE id = $1")
            .bind(req.account_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    emit_event(
        &state.pool,
        req.env_id,
        "email8:mail:email:ingested",
        serde_json::json!({
            "env_id": req.env_id,
            "account_id": req.account_id,
            "user_id": user_id,
            "email_id": outcome.email_id,
            "thread_id": outcome.thread_id,
            "mailboxes": outcome.mailboxes.iter().map(|(m, _)| m).collect::<Vec<_>>(),
            "imap_uids": outcome.mailboxes.iter().map(|(_, u)| u).collect::<Vec<_>>(),
            "change_id": outcome.email_change_id,
            "size": outcome.size,
            "is_spam": outcome.is_spam,
        }),
    )
    .await;
    // Story 4.6 - an iMIP (RFC 6047 text/calendar) ingest is also a
    // groupware domain event: the calendar row was filed, so fan out the
    // event-driven notification for apps (webmail, mobile) and triggers.
    if outcome.is_imip {
        let operation = match outcome.imip_method.as_deref() {
            Some(m) if m.eq_ignore_ascii_case("cancel") => "cancelled",
            Some(m) if m.eq_ignore_ascii_case("reply") => "updated",
            _ => "created",
        };
        emit_event(
            &state.pool,
            req.env_id,
            &format!("email8:groupware:event:{operation}"),
            serde_json::json!({
                "env_id": req.env_id,
                "account_id": req.account_id,
                "user_id": user_id,
                "email_id": outcome.email_id,
                "uid": outcome.imip_uid,
                "method": outcome.imip_method,
            }),
        )
        .await;
    }
    // Deferred merge when the thread key hit multiple threads.
    if outcome.thread_merge_candidates.len() > 1 {
        emit_event(
            &state.pool,
            req.env_id,
            "email8:mail:thread:merge",
            serde_json::json!({
                "env_id": req.env_id,
                "account_id": req.account_id,
                "surviving_thread_id": outcome.thread_id,
                "merged_thread_ids": outcome.thread_merge_candidates,
                "email_id": outcome.email_id,
            }),
        )
        .await;
    }

    tx.commit().await.map_err(err_db)?;
    // Sieve `redirect` (RFC 5228 §4.2): a filter on this account forwards a
    // copy of the message elsewhere. The Store files mail; the MTA owns the
    // queue, so the forward rides `/v1/internal/submit` - presented with the
    // STORE's enrolled workload certificate, because no user request is in
    // flight at delivery time (the account's own filter made the decision).
    //
    // Never fails the delivery: the copy still reached the user's own
    // mailbox, which is what RFC 5228 §4.2 requires of a rule whose redirect
    // cannot be honoured.
    if let Some(target) = outcome.redirect_to.clone() {
        let body = serde_json::json!({
            "env_id": req.env_id,
            "account_id": req.account_id,
            // The submit DTO types `user_sub` as a UUID; a filter-generated
            // forward has no user subject.
            "user_sub": Uuid::nil(),
            // RFC 5228 §4.2 leaves the envelope sender to the server; the
            // null return path (<>) means "no bounce" for a forward.
            "return_path": "",
            "recipients": [target.clone()],
            "blob_hash": req.blob_hash,
            "size": 0,
            "source": "sieve",
            "idempotency_key": format!("sieve:{}", outcome.email_id),
        });
        let url = format!(
            "{}/v1/internal/submit",
            state.config.mta_url.trim_end_matches('/')
        );
        match crate::storage_auth::internal_http_client(&state.pool).await {
            Ok(client) => {
                if let Err(e) = client
                    .post(&url)
                    .json(&body)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                {
                    tracing::warn!(
                        error = %e, target = %target,
                        "email8:store: sieve redirect could not be queued"
                    );
                }
            }
            Err(e) => tracing::warn!(
                error = %e, target = %target,
                "email8:store: sieve redirect skipped (workload certificate unavailable)"
            ),
        }
    }
    // Autoresponder (RFC 8621 §8 + RFC 3834). Same delivery-time constraint
    // as the Sieve redirect above: the decision was made by the account's
    // own setting, with no user request in flight, so the queue entry is
    // presented with the Store's workload certificate. A failure here is
    // logged and swallowed - the message itself was filed, which is what
    // the SMTP client was promised.
    if let Some(reply) = outcome.vacation_reply.clone() {
        queue_vacation_reply(&state, req.env_id, req.account_id, &reply).await;
    }
    Ok(Json(IngestedEmail {
        email_id: outcome.email_id,
        account_id: req.account_id,
        thread_id: outcome.thread_id,
        mailboxes: outcome
            .mailboxes
            .iter()
            .map(|(m, u)| email8::contracts::MailboxUid {
                mailbox_id: *m,
                imap_uid: *u,
            })
            .collect(),
        change_id: outcome.email_change_id,
        size: outcome.size,
    }))
}

/// `GET /v1/internal/mailboxes?env_id=&account_id=` - list an account's
/// mailboxes (Access services bootstrap their session cache from this).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ListMailboxesQuery {
    pub env_id: Uuid,
    pub account_id: Uuid,
}

#[utoipa::path(
    get,
    path = "/v1/internal/mailboxes",
    responses(
        (status = 200, description = "Mailboxes", body = Vec<MailboxDto>),
    ),
    security(),
    tag = "store",
)]
pub async fn list_mailboxes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListMailboxesQuery>,
) -> Result<Json<Vec<MailboxDto>>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, q.env_id, q.account_id).await;
    let rows = sqlx::query(
        "SELECT id, account_id, name, role, parent_id, sort_order, uid_validity, uid_next, is_subscribed \
         FROM email8.mailboxes WHERE env_id = $1 AND account_id = $2 ORDER BY sort_order, id",
    )
    .bind(q.env_id)
    .bind(q.account_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| MailboxDto {
                id: r.get("id"),
                account_id: r.get("account_id"),
                name: r.get("name"),
                role: r.get("role"),
                parent_id: r.get("parent_id"),
                sort_order: r.get("sort_order"),
                uid_validity: r.get("uid_validity"),
                uid_next: r.get("uid_next"),
                is_subscribed: r.get("is_subscribed"),
            })
            .collect(),
    ))
}

/// `POST /v1/internal/mailboxes` - create a mailbox.
#[utoipa::path(
    post,
    path = "/v1/internal/mailboxes",
    request_body = MailboxDto,
    responses(
        (status = 200, description = "Mailbox created", body = MailboxDto),
    ),
    security(),
    tag = "store",
)]
pub async fn create_mailbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateMailboxRequest>,
) -> Result<Json<MailboxDto>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    // Entity ids are DB-generated UUIDs; the sequences table only backs
    // change-id counters now.
    let id = uuid::Uuid::new_v4();
    let row = sqlx::query(
        r#"INSERT INTO email8.mailboxes
               (id, env_id, account_id, name, role, parent_id, sort_order, uid_validity)
           VALUES ($1, $2, $3, $4, $5, $6, 100, $7)
           RETURNING id, account_id, name, role, parent_id, sort_order, uid_validity, uid_next, is_subscribed"#,
    )
    .bind(id)
    .bind(req.env_id)
    .bind(req.account_id)
    .bind(&req.name)
    .bind(&req.role)
    .bind(req.parent_id)
    .bind(chrono::Utc::now().timestamp_millis())
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(MailboxDto {
        id: row.get("id"),
        account_id: row.get("account_id"),
        name: row.get("name"),
        role: row.get("role"),
        parent_id: row.get("parent_id"),
        sort_order: row.get("sort_order"),
        uid_validity: row.get("uid_validity"),
        uid_next: row.get("uid_next"),
        is_subscribed: row.get("is_subscribed"),
    }))
}

/// `POST /v1/internal/changes` - changelog window (JMAP/IMAP sync).
#[utoipa::path(
    post,
    path = "/v1/internal/changes",
    request_body = ChangesSinceResponse,
    responses(
        (status = 200, description = "State changes", body = ChangesSinceResponse),
    ),
    security(),
    tag = "store",
)]
pub async fn changes_since(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangesSinceRequest>,
) -> Result<Json<ChangesSinceResponse>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let collection = email8::contracts::Collection::from_u16(req.collection)
        .ok_or((StatusCode::BAD_REQUEST, "unknown collection".into()))?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let window = store_ops::changes_since(
        &mut tx,
        req.account_id,
        collection,
        req.since_change_id,
        req.max_changes.unwrap_or(64),
    )
    .await
    .map_err(map_op)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(ChangesSinceResponse {
        old_state: window.old_state,
        new_state: window.new_state,
        has_more_changes: window.has_more_changes,
        created: window.created,
        updated: window.updated,
        destroyed: window.destroyed,
    }))
}

/// `POST /v1/internal/submit` - enqueue a submission into the Mta queue.
/// Store proxies to Mta (it owns the queue); the response is Mta's.
#[utoipa::path(
    post,
    path = "/v1/internal/submit",
    request_body = SubmitResponse,
    responses(
        (status = 200, description = "Submitted", body = SubmitResponse),
    ),
    security(),
    tag = "store",
)]
pub async fn submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SubmitRequest>,
) -> Result<Json<SubmitResponse>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:submission:send",
    )
    .await?;
    // Verify the user's identity binding: return_path must be one of the
    // caller's addresses (master design §4.4 - enforced again at Mta).
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let known: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM email8.principal_addresses WHERE env_id = $1 AND account_id = $2 AND lower(address) = lower($3)",
    )
    .bind(req.env_id)
    .bind(req.account_id)
    .bind(&req.return_path)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    if known.is_none() && !req.return_path.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "return_path is not one of the caller's addresses".into(),
        ));
    }

    // Proxy to Mta with the caller's token attached (delegated user send).
    let client = reqwest::Client::new();
    let token = auth_header(&headers);
    let url = format!(
        "{}/v1/internal/submit",
        state.config.mta_url.trim_end_matches('/')
    );
    let resp = client
        .post(&url)
        .header("Authorization", token)
        .json(&req)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err((status, body));
    }
    let verdict: SubmitResponse = resp
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(verdict))
}

/// `POST /v1/internal/blob-quota` - upload quota gate.
#[utoipa::path(
    post,
    path = "/v1/internal/blob-quota",
    request_body = BlobQuotaVerdict,
    responses(
        (status = 200, description = "Quota verdict", body = BlobQuotaVerdict),
    ),
    security(),
    tag = "store",
)]
pub async fn blob_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<email8::contracts::BlobQuotaCheck>,
) -> Result<Json<BlobQuotaVerdict>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(used_bytes, 0) FROM email8.quota_counters WHERE env_id = $1 AND account_id = $2",
    )
    .bind(req.env_id)
    .bind(req.account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?
    .unwrap_or(0);
    let policy: i64 = sqlx::query_scalar(
        "SELECT default_account_quota_bytes FROM email8.quota_policy WHERE env_id = $1",
    )
    .bind(req.env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?
    .unwrap_or(10 * 1024 * 1024 * 1024);
    tx.commit().await.map_err(err_db)?;
    Ok(Json(BlobQuotaVerdict {
        allowed: policy == 0 || used + req.size <= policy,
        used_bytes: used,
        quota_bytes: if policy == 0 { None } else { Some(policy) },
    }))
}

/// `GET /v1/internal/email/{email_id}` - fetch one email's metadata (Access
/// FETCH path) with mailbox membership.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct EmailPath {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub email_id: Uuid,
}

#[utoipa::path(
    get,
    path = "/v1/internal/email/{env_id}/{account_id}/{email_id}",
    params(
        ("env_id" = String, Path, description = "Env id"),
        ("account_id" = String, Path, description = "Account id"),
        ("email_id" = String, Path, description = "Email id"),
    ),
    responses(
        (status = 200, description = "The email", body = EmailDoc),
        (status = 404, description = "Unknown email"),
    ),
    security(),
    tag = "store",
)]
pub async fn get_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((env_id, account_id, email_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<EmailDoc>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, env_id, account_id).await;
    let row = sqlx::query(
        "SELECT id, blob_hash, thread_id, size, received_at, sent_at, message_id, subject, \
                preview, keywords, has_attachment, metadata \
         FROM email8.emails WHERE env_id = $1 AND account_id = $2 AND id = $3",
    )
    .bind(env_id)
    .bind(account_id)
    .bind(email_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?
    .ok_or((StatusCode::NOT_FOUND, "email not found".into()))?;
    let memberships: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT mailbox_id, imap_uid FROM email8.email_mailboxes WHERE account_id = $1 AND email_id = $2",
    )
    .bind(account_id)
    .bind(email_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    let mailboxes: serde_json::Value = memberships
        .iter()
        .map(|(m, u)| serde_json::json!({"mailbox_id": m, "imap_uid": u}))
        .collect::<Vec<_>>()
        .into();
    tx.commit().await.map_err(err_db)?;
    // The raw message, for the protocol projections that serve bytes
    // (POP3 RETR/TOP, IMAP BODY). Fetched from Storage by blob hash.
    let blob_hash: String = row.get::<String, _>("blob_hash");
    use base64::Engine;
    let raw_b64 = match fetch_blob(&state, &blob_hash).await {
        Ok(bytes) => base64::engine::general_purpose::STANDARD.encode(bytes),
        Err((_, e)) => {
            tracing::warn!(error = %e, blob = %blob_hash, "email8:store: raw body unavailable");
            String::new()
        }
    };
    Ok(Json(EmailDoc {
        id: row.get::<Uuid, _>("id"),
        blob_hash,
        thread_id: row.get::<Uuid, _>("thread_id"),
        size: row.get::<i64, _>("size"),
        received_at: row.get::<chrono::DateTime<chrono::Utc>, _>("received_at"),
        sent_at: row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("sent_at"),
        message_id: row.get::<Option<String>, _>("message_id"),
        subject: row.get::<Option<String>, _>("subject"),
        preview: row.get::<Option<String>, _>("preview"),
        keywords: row.get::<Vec<String>, _>("keywords"),
        has_attachment: row.get::<bool, _>("has_attachment"),
        metadata: row.get::<serde_json::Value, _>("metadata"),
        mailboxes,
        raw_b64,
    }))
}

// ── helpers ────────────────────────────────────────────────────────────────

/// `GET /v1/internal/mailbox/emails?env_id=&account_id=&mailbox_id=` -
/// a mailbox's messages (id, uid, size, flags) for POP3/IMAP projections.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct MailboxEmailsQuery {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub mailbox_id: Uuid,
}

#[utoipa::path(
    get,
    path = "/v1/internal/mailbox/emails",
    responses(
        (status = 200, description = "Emails in the mailbox", body = MailboxEmails),
    ),
    security(),
    tag = "store",
)]
pub async fn list_mailbox_emails(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<MailboxEmailsQuery>,
) -> Result<Json<MailboxEmails>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, q.env_id, q.account_id).await;
    let rows = sqlx::query(
        "SELECT e.id, m.imap_uid, e.size, e.keywords, e.subject, e.received_at \
         FROM email8.email_mailboxes m \
         JOIN email8.emails e ON e.id = m.email_id AND e.account_id = m.account_id \
         WHERE m.account_id = $1 AND m.mailbox_id = $2 \
         ORDER BY m.imap_uid",
    )
    .bind(q.account_id)
    .bind(q.mailbox_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    let items: Vec<MailboxEmailRow> = rows
        .iter()
        .map(|r| MailboxEmailRow {
            id: r.get::<Uuid, _>("id"),
            uid: r.get::<i64, _>("imap_uid").max(0) as u32,
            size: r.get::<i64, _>("size"),
            keywords: r.get::<Vec<String>, _>("keywords"),
            subject: r.get::<Option<String>, _>("subject"),
            received_at: r.get::<chrono::DateTime<chrono::Utc>, _>("received_at"),
        })
        .collect();
    tx.commit().await.map_err(err_db)?;
    Ok(Json(MailboxEmails { items }))
}

/// `POST /v1/internal/emails/destroy` - batch expunge (POP3 QUIT, IMAP
/// EXPUNGE). Only removes the membership row (message moves to no
/// mailbox → eligible for GC; the POP3/IMAP destroy is a membership
/// delete + `destroyed` changelog entries).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct DestroyEmailsRequest {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub mailbox_id: Uuid,
    pub email_ids: Vec<Uuid>,
}

#[utoipa::path(
    post,
    path = "/v1/internal/emails/destroy",
    request_body = DestroyEmailsRequest,
    responses(
        (status = 200, description = "Destroyed", body = DestroyedCount),
    ),
    security(),
    tag = "store",
)]
pub async fn destroy_emails(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DestroyEmailsRequest>,
) -> Result<Json<DestroyedCount>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    for id in &req.email_ids {
        sqlx::query(
            "DELETE FROM email8.email_mailboxes \
             WHERE account_id = $1 AND mailbox_id = $2 AND email_id = $3",
        )
        .bind(req.account_id)
        .bind(req.mailbox_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
        // A message that is now in NO mailbox is DESTROYED (RFC 9051 §6.4.3:
        // expunge removes the message from the mailbox and, once it is in no
        // other mailbox, from the store). Leaving the `emails` row behind
        // made it still visible to JMAP - the message reappeared in the
        // conversation view after every successful EXPUNGE (IMAP-05). The
        // tombstone is stamped rather than hard-deleted so a sync window
        // can still report the removal.
        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM email8.email_mailboxes \
             WHERE account_id = $1 AND email_id = $2",
        )
        .bind(req.account_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(err_db)?;
        if remaining == 0 {
            sqlx::query(
                "UPDATE email8.emails SET deleted_at = now() \
                 WHERE account_id = $1 AND id = $2 AND deleted_at IS NULL",
            )
            .bind(req.account_id)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
        }
        // Changelog `destroyed` entry. The canonical row carries the
        // allocated `change_id` + the `changes` document (the
        // `change_type`/`record_id` columns are read-only conveniences,
        // and `change_id` is NOT NULL - the former insert omitted it and
        // every destroy answered 500).
        let change = store_ops::next_change_id(&mut tx, req.account_id, Collection::Email)
            .await
            .map_err(map_op)?;
        sqlx::query(
            "INSERT INTO email8.changelog \
                (account_id, env_id, collection, change_id, changes, change_type, record_id, mailbox_id) \
             VALUES ($1, $2, $3, $4, $5, 'destroyed', $6, $7)",
        )
        .bind(req.account_id)
        .bind(req.env_id)
        .bind(Collection::Email as u16 as i16)
        .bind(change)
        .bind(serde_json::json!([{"op": "destroy", "id": id}]))
        .bind(id)
        .bind(req.mailbox_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }
    tx.commit().await.map_err(err_db)?;
    Ok(Json(DestroyedCount {
        destroyed: req.email_ids.len(),
    }))
}

/// `POST /v1/internal/email/store` - store the raw blob for an APPEND
/// (IMAP/POP3 upload path): bytes → Storage, blob-hash returned.
#[utoipa::path(
    post,
    path = "/v1/internal/email/store",
    request_body = [u8],
    responses(
        (status = 200, description = "Blob stored", body = BlobStored),
    ),
    security(),
    tag = "store",
)]
pub async fn store_raw_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<BlobStored>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let hash = blake3_hash(&body);
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:read"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    storage
        .put_if_absent(
            "",
            "",
            &format!("email8/blobs/{hash}"),
            "application/octet-stream",
            body.to_vec(),
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(BlobStored {
        blob_hash: hash,
        size: body.len(),
    }))
}

fn blake3_hash(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// `POST /v1/internal/email/keywords` - flag set/clear (IMAP STORE).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct KeywordsRequest {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub email_id: Uuid,
    /// true = set/replace, false = remove.
    pub set: bool,
    pub keywords: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/v1/internal/email/keywords",
    request_body = KeywordsRequest,
    responses(
        (status = 200, description = "Keywords set"),
    ),
    security(),
    tag = "store",
)]
pub async fn set_email_keywords(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<KeywordsRequest>,
) -> Result<Json<KeywordsUpdated>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    // Normalize: lowercase, strip backslashes.
    let norm: Vec<String> = req
        .keywords
        .iter()
        .map(|k| k.trim_start_matches('\\').to_ascii_lowercase())
        .collect();
    if req.set {
        sqlx::query(
            "UPDATE email8.emails SET keywords = $3 \
             WHERE env_id = $1 AND account_id = $2 AND id = $4",
        )
        .bind(req.env_id)
        .bind(req.account_id)
        .bind(&norm)
        .bind(req.email_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    } else {
        sqlx::query(
            "UPDATE email8.emails \
                SET keywords = ARRAY(SELECT unnest(keywords) EXCEPT SELECT unnest($3::text[])) \
             WHERE env_id = $1 AND account_id = $2 AND id = $4",
        )
        .bind(req.env_id)
        .bind(req.account_id)
        .bind(&norm)
        .bind(req.email_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }
    // Changelog updated entry (same canonical shape as the destroy path:
    // `change_id` is NOT NULL).
    let change = store_ops::next_change_id(&mut tx, req.account_id, Collection::Email)
        .await
        .map_err(map_op)?;
    sqlx::query(
        "INSERT INTO email8.changelog \
            (account_id, env_id, collection, change_id, changes, change_type, record_id) \
         VALUES ($1, $2, $3, $4, $5, 'updated', $6)",
    )
    .bind(req.account_id)
    .bind(req.env_id)
    .bind(Collection::Email as u16 as i16)
    .bind(change)
    .bind(serde_json::json!([{"op": "upd", "id": req.email_id}]))
    .bind(req.email_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    // Junk-move training signal (story 5.4): setting/unsetting the
    // $junk keyword enqueues an FTRL sample (the Mta worker drains it).
    if norm.iter().any(|k| k == "$junk") {
        sqlx::query(
            "INSERT INTO email8.spam_training (env_id, account_id, email_id, label) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(req.env_id)
        .bind(req.account_id)
        .bind(req.email_id)
        .bind(req.set) // set $junk → spam sample; unset → ham sample
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }
    tx.commit().await.map_err(err_db)?;
    Ok(Json(KeywordsUpdated { updated: true }))
}

/// `POST /v1/internal/emails/copy` - membership add (IMAP COPY/MOVE).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CopyEmailsRequest {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub dest_mailbox_id: Uuid,
    pub email_ids: Vec<Uuid>,
}

#[utoipa::path(
    post,
    path = "/v1/internal/emails/copy",
    request_body = CopyEmailsRequest,
    responses(
        (status = 200, description = "Copied", body = CopiedCount),
    ),
    security(),
    tag = "store",
)]
pub async fn copy_emails(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CopyEmailsRequest>,
) -> Result<Json<CopiedCount>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    for id in &req.email_ids {
        // Allocate the destination uid.
        let uid: i64 = sqlx::query_scalar(
            "UPDATE email8.mailboxes SET uid_next = uid_next + 1 \
             WHERE account_id = $1 AND id = $2 RETURNING uid_next - 1",
        )
        .bind(req.account_id)
        .bind(req.dest_mailbox_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(err_db)?;
        sqlx::query(
            "INSERT INTO email8.email_mailboxes (account_id, env_id, email_id, mailbox_id, imap_uid) \
             VALUES ($1, $5, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(req.account_id)
        .bind(id)
        .bind(req.dest_mailbox_id)
        .bind(uid)
        .bind(req.env_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }
    tx.commit().await.map_err(err_db)?;
    Ok(Json(CopiedCount {
        copied: req.email_ids.len(),
    }))
}

/// `POST /v1/internal/ingest/append` - IMAP APPEND / POP3-compatible
/// upload: raw bytes → blob → email row + membership in one call.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AppendRequest {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub mailbox_id: Uuid,
    pub raw_b64: String,
}

#[utoipa::path(
    post,
    path = "/v1/internal/ingest/append",
    request_body = AppendRequest,
    responses(
        (status = 200, description = "Appended", body = AppendResult),
    ),
    security(),
    tag = "store",
)]
pub async fn ingest_append(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AppendRequest>,
) -> Result<Json<AppendResult>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&req.raw_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let hash = blake3_hash(&raw);
    // Blob → Storage.
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:write"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    storage
        .put_if_absent(
            "",
            "",
            &format!("email8/blobs/{hash}"),
            "application/octet-stream",
            raw.clone(),
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    // Ingest into the target mailbox. An APPEND names its mailbox
    // explicitly, so Sieve does not redirect it (the plan only applies to
    // the default INBOX filing) - but a `discard` still drops it.
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:read"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    // The holder binding is what admits the child-table writes
    // (`email_mailboxes`, `changelog`); the 8-arg context stamp alone
    // leaves `app.account_id` unset and RLS rejects the membership row.
    let _ = sqlx::query("SELECT set_config('app.account_id', $1::text, true)")
        .bind(req.account_id.to_string())
        .execute(&mut *tx)
        .await;
    let outcome = store_ops::ingest_email(
        &mut tx,
        &storage,
        req.env_id,
        req.account_id,
        &raw,
        &hash,
        "imap",
        None,
        &[req.mailbox_id],
    )
    .await;
    let outcome = match outcome {
        Ok(o) => o,
        Err(store_ops::StoreOpError::Discarded) => {
            tx.commit().await.map_err(err_db)?;
            return Ok(Json(AppendResult {
                email_id: Uuid::nil(),
                imap_uid: Some(0),
            }));
        }
        Err(e) => return Err(map_op(e)),
    };
    tx.commit().await.map_err(err_db)?;
    Ok(Json(AppendResult {
        email_id: outcome.email_id,
        imap_uid: outcome.mailboxes.first().map(|(_, uid)| *uid as u32),
    }))
}

// ── Sieve scripts (RFC 5804 backing store) ───────────────────────────────

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SieveBase {
    pub env_id: Uuid,
    pub account_id: Uuid,
    #[serde(default)]
    pub name: Option<String>,
}

/// `POST /v1/internal/sieve/list` - the account's scripts + active flag.
#[utoipa::path(
    post,
    path = "/v1/internal/sieve/list",
    request_body = SieveBase,
    responses(
        (status = 200, description = "Scripts", body = SieveList),
    ),
    security(),
    tag = "store",
)]
pub async fn sieve_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SieveBase>,
) -> Result<Json<SieveList>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:sieve:manage",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    // `sieve_scripts` has no `updated_at` column - selecting one aborted the
    // query and the handler answered a database error, which the ManageSieve
    // session surfaced as `NO "error decoding response body"` on every
    // LISTSCRIPTS (PROTO-11).
    let rows = sqlx::query(
        "SELECT s.id, s.name, s.is_active, s.size \
         FROM email8.sieve_scripts s \
         WHERE s.account_id = $1 ORDER BY s.name",
    )
    .bind(req.account_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    let items: Vec<SieveScriptRow> = rows
        .iter()
        .map(|r| SieveScriptRow {
            id: r.get::<Uuid, _>("id"),
            name: r.get::<String, _>("name"),
            is_active: r.get::<bool, _>("is_active"),
            size: r.get::<i64, _>("size"),
        })
        .collect();
    tx.commit().await.map_err(err_db)?;
    Ok(Json(SieveList { items }))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SieveGet {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub name: String,
}

/// `POST /v1/internal/sieve/get` - one script's source (from Storage).
#[utoipa::path(
    post,
    path = "/v1/internal/sieve/get",
    request_body = SieveGet,
    responses(
        (status = 200, description = "Script", body = SieveSource),
    ),
    security(),
    tag = "store",
)]
pub async fn sieve_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SieveGet>,
) -> Result<Json<SieveSource>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:sieve:manage",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT blob_hash FROM email8.sieve_scripts WHERE account_id = $1 AND name = $2",
    )
    .bind(req.account_id)
    .bind(&req.name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    let Some((blob_hash,)) = row else {
        tx.commit().await.map_err(err_db)?;
        return Err((StatusCode::NOT_FOUND, "no such script".into()));
    };
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:write"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let bytes = storage
        .get("", "", &format!("email8/sieve/{blob_hash}"))
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(SieveSource {
        source: String::from_utf8_lossy(&bytes).into_owned(),
    }))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SievePut {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub source: String,
}

/// `POST /v1/internal/sieve/put` - store a compiled script (blob →
/// Storage, row upsert).
#[utoipa::path(
    post,
    path = "/v1/internal/sieve/put",
    request_body = SievePut,
    responses(
        (status = 200, description = "Stored"),
    ),
    security(),
    tag = "store",
)]
pub async fn sieve_put(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SievePut>,
) -> Result<Json<SieveStored>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:sieve:manage",
    )
    .await?;
    let hash = blake3_hash(req.source.as_bytes());
    let storage = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:write"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    storage
        .put(
            "",
            "",
            &format!("email8/sieve/{hash}"),
            "application/sieve",
            req.source.as_bytes().to_vec(),
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    // Allocate the script id only when inserting a new row (the upsert
    // path reuses the existing id via ON CONFLICT). Entity ids are
    // DB-generated UUIDs; sequences only back change-id counters now.
    let id = uuid::Uuid::new_v4();
    let _result = sqlx::query(
        "INSERT INTO email8.sieve_scripts \
            (env_id, account_id, id, name, blob_hash, size, is_active) \
         VALUES ($1, $2, $6, $3, $4, $5, false) \
         ON CONFLICT (account_id, lower(name)) DO UPDATE \
            SET blob_hash = EXCLUDED.blob_hash, size = EXCLUDED.size",
    )
    .bind(req.env_id)
    .bind(req.account_id)
    .bind(&req.name)
    .bind(&hash)
    .bind(req.source.len() as i64)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    // Without this commit the row was rolled back the moment `tx` dropped:
    // PUTSCRIPT answered OK, SETACTIVE answered OK, and the account still
    // had no script - so no rule ever ran (SIEVE-01).
    tx.commit().await.map_err(err_db)?;
    Ok(Json(SieveStored { stored: true }))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SieveActive {
    pub env_id: Uuid,
    pub account_id: Uuid,
    /// None → deactivate; Some(name) → activate that script.
    pub name: Option<String>,
}

/// `POST /v1/internal/sieve/setactive` - flip the active script (only one
/// may be active; the row flips + the account pointer updates).
#[utoipa::path(
    post,
    path = "/v1/internal/sieve/setactive",
    request_body = SieveActive,
    responses(
        (status = 200, description = "Activated"),
    ),
    security(),
    tag = "store",
)]
pub async fn sieve_set_active(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SieveActive>,
) -> Result<Json<SieveActiveAck>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:sieve:manage",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    sqlx::query("UPDATE email8.sieve_scripts SET is_active = false WHERE account_id = $1")
        .bind(req.account_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    match &req.name {
        Some(name) => {
            sqlx::query(
                "UPDATE email8.sieve_scripts \
                    SET is_active = true \
                 WHERE account_id = $1 AND name = $2",
            )
            .bind(req.account_id)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
            if let Some(id) = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM email8.sieve_scripts WHERE account_id = $1 AND name = $2",
            )
            .bind(req.account_id)
            .bind(name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?
            {
                sqlx::query("UPDATE email8.principals SET active_script_id = $2 WHERE id = $1")
                    .bind(req.account_id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(err_db)?;
            }
        }
        None => {
            sqlx::query("UPDATE email8.principals SET active_script_id = NULL WHERE id = $1")
                .bind(req.account_id)
                .execute(&mut *tx)
                .await
                .map_err(err_db)?;
        }
    }
    tx.commit().await.map_err(err_db)?;
    Ok(Json(SieveActiveAck {
        active: req.name.unwrap_or_default(),
    }))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SieveDelete {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub name: String,
}

/// `POST /v1/internal/sieve/delete` - remove a script row.
#[utoipa::path(
    post,
    path = "/v1/internal/sieve/delete",
    request_body = SieveDelete,
    responses(
        (status = 200, description = "Deleted"),
    ),
    security(),
    tag = "store",
)]
pub async fn sieve_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SieveDelete>,
) -> Result<Json<SieveDeleted>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:sieve:manage",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let result =
        sqlx::query("DELETE FROM email8.sieve_scripts WHERE account_id = $1 AND name = $2")
            .bind(req.account_id)
            .bind(&req.name)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(SieveDeleted {
        deleted: result.rows_affected() > 0,
    }))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SieveRename {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub from: String,
    pub to: String,
}

/// `POST /v1/internal/sieve/rename` - rename a script.
#[utoipa::path(
    post,
    path = "/v1/internal/sieve/rename",
    request_body = SieveRename,
    responses(
        (status = 200, description = "Renamed"),
    ),
    security(),
    tag = "store",
)]
pub async fn sieve_rename(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SieveRename>,
) -> Result<Json<SieveRenamed>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:sieve:manage",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let result = sqlx::query(
        "UPDATE email8.sieve_scripts SET name = $3 \
         WHERE account_id = $1 AND name = $2",
    )
    .bind(req.account_id)
    .bind(&req.from)
    .bind(&req.to)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    if result.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "no such script".into()));
    }
    Ok(Json(SieveRenamed { renamed: true }))
}

fn err_db(e: sqlx::Error) -> (StatusCode, String) {
    tracing::error!(error = %e, "email8:store: database error");
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())}

fn err_op(e: store_ops::StoreOpError) -> (StatusCode, String) {
    map_op(e)
}

fn map_op(e: store_ops::StoreOpError) -> (StatusCode, String) {
    match e {
        store_ops::StoreOpError::Db(db) => err_db(db),
        store_ops::StoreOpError::NoAccount => (StatusCode::NOT_FOUND, e.to_string()),
        store_ops::StoreOpError::MailboxNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
        store_ops::StoreOpError::QuotaExceeded => (StatusCode::INSUFFICIENT_STORAGE, e.to_string()),
        store_ops::StoreOpError::Conflict => (StatusCode::CONFLICT, e.to_string()),
        // A Sieve discard is a successful delivery that filed nothing -
        // 200 so the MTA acknowledges to the sender (RFC 5228 §4.4).
        store_ops::StoreOpError::Discarded => (StatusCode::OK, e.to_string()),
    }
}

fn auth_header(headers: &HeaderMap) -> String {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

/// Queue the vacation autoresponder reply (RFC 8621 §8, RFC 3834).
///
/// The reply is rendered locally by [`crate::compose`] - the Store owns the
/// message format - then written to Storage and enqueued through the MTA,
/// exactly like a Sieve `redirect` and for the same reason: the Store files
/// mail, the MTA owns the queue. Presented with the Store's own workload
/// certificate because no user request is in flight.
///
/// Every failure is logged and swallowed: the delivered message is already
/// filed, and an autoresponder that cannot be sent must never turn a
/// successful delivery into a retry.
async fn queue_vacation_reply(
    state: &AppState,
    env_id: Uuid,
    account_id: Uuid,
    reply: &store_ops::VacationReply,
) {
    let message = crate::compose::ComposeMessage {
        from: vec![crate::compose::Address {
            email: reply.from.clone(),
            name: None,
        }],
        to: vec![crate::compose::Address {
            email: reply.to.clone(),
            name: None,
        }],
        subject: reply.subject.clone(),
        body: reply.body(),
        ..Default::default()
    };
    let raw = message.render(chrono::Utc::now());
    let hash = blake3_hash(&raw);
    let storage = match crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:write"],
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                error = %e, to = %reply.to,
                "email8:store: vacation response not stored (storage credential unavailable)"
            );
            return;
        }
    };
    if let Err(e) = storage
        .put(
            "",
            "",
            &format!("email8/blobs/{hash}"),
            "message/rfc822",
            raw.clone(),
        )
        .await
    {
        tracing::warn!(
            error = %e, to = %reply.to,
            "email8:store: vacation response could not be stored"
        );
        return;
    }
    let body = serde_json::json!({
        "env_id": env_id,
        "account_id": account_id,
        // The reply is generated by the account's own setting, not by a
        // signed-in user.
        "user_sub": Uuid::nil(),
        // RFC 3834 §5.2: an automatic reply MUST have a null return path,
        // so a bounce of the reply never comes back to the user.
        "return_path": "",
        "recipients": [reply.to.clone()],
        "blob_hash": hash.clone(),
        "size": raw.len() as i64,
        "source": "vacation",
        // One reply per (account, sender) per window - the ledger in
        // `email8.vacation_responders` already gated the decision, and the
        // hash makes a retry of THIS delivery idempotent.
        "idempotency_key": format!("vacation:{account_id}:{hash}"),
    });
    let url = format!(
        "{}/v1/internal/submit",
        state.config.mta_url.trim_end_matches('/')
    );
    match crate::storage_auth::internal_http_client(&state.pool).await {
        Ok(client) => {
            if let Err(e) = client
                .post(&url)
                .json(&body)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                tracing::warn!(
                    error = %e, to = %reply.to,
                    "email8:store: vacation response could not be queued"
                );
            } else {
                tracing::info!(to = %reply.to, "email8:store: vacation response queued");
            }
        }
        Err(e) => tracing::warn!(
            error = %e, to = %reply.to,
            "email8:store: vacation response skipped (workload certificate unavailable)"
        ),
    }
}

/// Fetch a message blob from Sentin8:Storage (M2M-authenticated).
async fn fetch_blob(state: &AppState, blob_hash: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    let client = crate::storage_auth::storage_client(
        &state.pool,
        &state.config.sentin8_storage_url,
        &["sentin8:storage:env:read"],
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    client
        .get("", "", &format!("email8/blobs/{blob_hash}"))
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
}

/// Append an event to the local `email8.outbox` (OUTBOX-EMAIL8,
/// architecture-principles §6.7 - the DBX producer path). The row is
/// relayed to Bus `POST /v1/produce` post-commit by the shell's 8b task
/// (idempotency_key = row id; consumers dedupe). The shared-schema note:
/// email8 keeps every table in `email8` - the helper's unqualified
/// `outbox` resolves through the service role's search_path.
async fn emit_event(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    event_type: &str,
    payload: serde_json::Value,
) {
    if let Err(e) =
        sentin8::bus::outbox::insert_outbox_row_pool(pool, env_id, "email8", event_type, &payload)
            .await
    {
        tracing::warn!(error = %e, %event_type, "email8:store: outbox insert failed");
    }
}
// ── ACL grants + effective rights (story 2.7) ─────────────────────────────

/// `POST /v1/internal/acl/grant` - grant rights on one document.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AclGrantRequest {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection: i16,
    pub document_id: Uuid,
    pub grantee_account_id: Uuid,
    /// Bitwise rights (email8::contracts::Acl bits).
    pub rights: i32,
}

#[utoipa::path(
    post,
    path = "/v1/internal/acl/grant",
    request_body = AclGrantRequest,
    responses(
        (status = 200, description = "Granted"),
    ),
    security(),
    tag = "store",
)]
pub async fn acl_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AclGrantRequest>,
) -> Result<Json<AclGranted>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    sqlx::query(
        r#"INSERT INTO email8.acl_grants
               (env_id, account_id, collection, document_id, grantee_account_id, rights)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (account_id, collection, document_id, grantee_account_id)
           DO UPDATE SET rights = $6"#,
    )
    .bind(req.env_id)
    .bind(req.account_id)
    .bind(req.collection)
    .bind(req.document_id)
    .bind(req.grantee_account_id)
    .bind(req.rights)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    // ShareNotification rides the bus (inbox-first): the grantee's
    // client refreshes its shared-with-me view.
    emit_event(
        &state.pool,
        req.env_id,
        "email8:mail:share:granted",
        serde_json::json!({
            "grantee_account_id": req.grantee_account_id,
            "collection": req.collection,
            "document_id": req.document_id,
            "rights": req.rights,
        }),
    )
    .await;
    Ok(Json(AclGranted { granted: true }))
}

/// `POST /v1/internal/acl/revoke` - remove a grant.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AclRevokeRequest {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection: i16,
    pub document_id: Uuid,
    pub grantee_account_id: Uuid,
}

#[utoipa::path(
    post,
    path = "/v1/internal/acl/revoke",
    request_body = AclRevokeRequest,
    responses(
        (status = 200, description = "Revoked"),
    ),
    security(),
    tag = "store",
)]
pub async fn acl_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AclRevokeRequest>,
) -> Result<Json<AclRevoked>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let deleted = sqlx::query(
        "DELETE FROM email8.acl_grants \
         WHERE account_id = $1 AND collection = $2 AND document_id = $3 AND grantee_account_id = $4",
    )
    .bind(req.account_id)
    .bind(req.collection)
    .bind(req.document_id)
    .bind(req.grantee_account_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    let revoked = deleted.rows_affected() > 0;
    tx.commit().await.map_err(err_db)?;
    emit_event(
        &state.pool,
        req.env_id,
        "email8:mail:share:revoked",
        serde_json::json!({
            "grantee_account_id": req.grantee_account_id,
            "collection": req.collection,
            "document_id": req.document_id,
        }),
    )
    .await;
    Ok(Json(AclRevoked { revoked }))
}

/// `GET /v1/internal/acl/rights?env_id&grantee_account_id&collection&document_id`
/// - effective rights for a grantee on one document (the union of
/// direct grants; owners implicitly hold everything).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AclRightsQuery {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection: i16,
    pub document_id: Uuid,
    /// The grantee to compute rights for (defaults to the owner).
    pub grantee_account_id: Option<Uuid>,
}

#[utoipa::path(
    get,
    path = "/v1/internal/acl/rights",
    responses(
        (status = 200, description = "Effective rights", body = AclEffectiveRights),
    ),
    security(),
    tag = "store",
)]
pub async fn acl_effective_rights(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AclRightsQuery>,
) -> Result<Json<AclEffectiveRights>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:mail:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, q.env_id, q.account_id).await;
    let grantee = q.grantee_account_id.unwrap_or(q.account_id);
    // The owner holds every right; a grantee holds the union of grants.
    let rights: Option<i32> = sqlx::query_scalar(
        "SELECT BIT_OR(rights)::int FROM email8.acl_grants \
         WHERE account_id = $1 AND collection = $2 AND document_id = $3 AND grantee_account_id = $4",
    )
    .bind(q.account_id)
    .bind(q.collection)
    .bind(q.document_id)
    .bind(grantee)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    let effective = if grantee == q.account_id {
        i32::MAX // owner
    } else {
        rights.unwrap_or(0)
    };
    tx.commit().await.map_err(err_db)?;
    Ok(Json(AclEffectiveRights {
        rights: effective,
        is_owner: grantee == q.account_id,
    }))
}

/// Map a JMAP push type string ("Email", "Mailbox", "Calendar", …) to
/// the changelog collection code stored in `push_subscriptions.types`.
pub fn push_type_code(name: &str) -> i16 {
    match name {
        "Email" => 0,
        "Mailbox" => 1,
        "Thread" => 2,
        "Identity" => 3,
        "Calendar" => 4,
        "CalendarEvent" => 5,
        "AddressBook" => 6,
        "ContactCard" => 7,
        _ => 99,
    }
}

/// A random URL-safe token (push verification codes, DAV lock tokens…).
pub fn random_token() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..24)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}
