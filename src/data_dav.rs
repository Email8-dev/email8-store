// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! DAV backing-store internal endpoints (`/v1/internal/dav/*`) - the
//! persistence layer behind the Access DAV projection (access design
//! §6, store design). Collections mirror MKCOL/MKCALENDAR paths; items
//! content-address their bytes in Sentin8:Storage exactly like email
//! blobs and carry the RFC 4791/6352 query columns (UID, DTSTART/DTEND,
//! FN) plus RFC 4918 §5.4 dead properties.
//!
//! Authorization: the same `require_mail_auth` gate as every other
//! internal endpoint (workload certificate OR bearer) - the Access
//! workload cert satisfies the former; the actions are the DAV-backed
//! write/read actions the scope-mirror carries. RLS context is stamped
//! per request on the same connection, with the account id taken from
//! the request body (the internal-caller contract, like `/sieve/*`).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{auth, data_api::AppState};

fn err_db(e: sqlx::Error) -> (StatusCode, String) {
    tracing::error!(error = %e, "email8:store: dav database error");
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn blake3_hash(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// The DAV action for a collection kind: calendar/addressbook/file each
/// ride their vertical action (the scope-mirror mirrors all of them from
/// the DAV/roles scope set).
fn action_for(kind: &str) -> &'static str {
    match kind {
        "calendar" => "email8:calendar:write",
        "addressbook" => "email8:contacts:write",
        _ => "email8:files:write",
    }
}

/// `POST /v1/internal/dav/collection` - ensure a collection exists
/// (idempotent: the (account, kind, path) unique key demotes a repeat
/// MKCOL/MKCALENDAR to a lookup).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DavCollectionReq {
    pub env_id: Uuid,
    pub account_id: Uuid,
    /// `calendar` | `addressbook` | `file`
    pub kind: String,
    /// The path segment the client created (leading slash stripped by
    /// the caller; trailing slash tolerated).
    pub path: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DavCollectionResp {
    pub collection_id: Uuid,
    pub created: bool,
}

#[utoipa::path(
    post,
    path = "/v1/internal/dav/collection",
    request_body = DavCollectionReq,
    responses(
        (status = 200, description = "Collection ensured", body = DavCollectionResp),
        (status = 403, description = "DAV action denied"),
        (status = 400, description = "Bad collection kind"),
    ),
    security(),
    tag = "store",
)]
pub async fn ensure_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DavCollectionReq>,
) -> Result<Json<DavCollectionResp>, (StatusCode, String)> {
    let kind = req.kind.as_str();
    if !matches!(kind, "calendar" | "addressbook" | "file") {
        return Err((StatusCode::BAD_REQUEST, format!("bad collection kind: {kind}")));
    }
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        action_for(kind),
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;

    // Upsert on the (account, kind, path) key; `created` reports whether
    // this call inserted the row (RFC 4918 §9.3: 201 vs 200). A provided
    // display_name rides the conflict arm too (PROPPATCH on an existing
    // collection renames through this same endpoint).
    let row: (Uuid, bool) = sqlx::query_as(
        "INSERT INTO email8.dav_collections \
             (env_id, account_id, kind, path, display_name) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (account_id, kind, path) DO UPDATE \
             SET updated_at = now(), \
                 display_name = COALESCE($5, email8.dav_collections.display_name) \
         RETURNING id, (xmax = 0) AS inserted",
    )
    .bind(req.env_id)
    .bind(req.account_id)
    .bind(kind)
    .bind(req.path.trim().trim_end_matches('/'))
    .bind(req.display_name.unwrap_or_else(|| {
        req.path.trim().trim_end_matches('/').rsplit('/').next().unwrap_or("collection").to_string()
    }))
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(DavCollectionResp { collection_id: row.0, created: row.1 }))
}

/// `POST /v1/internal/dav/item/put` - store an item body (PUT). The
/// content-addressed bytes go to Storage; the row carries the etag +
/// the RFC 4791/6352 query columns parsed by the caller (UID,
/// DTSTART/DTEND, FN) so REPORTs stay SQL-side.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DavItemPutReq {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection_id: Uuid,
    /// The kind of the OWNING collection (selects the action string).
    pub kind: String,
    pub path: String,
    pub content_type: String,
    /// base64 of the item body.
    pub blob_b64: String,
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub start_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub end_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub fn_text: Option<String>,
    #[serde(default)]
    pub dead_properties: Option<serde_json::Value>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DavItemPutResp {
    pub item_id: Uuid,
    pub blob_hash: String,
    pub etag: String,
    pub created: bool,
}

/// `POST /v1/internal/dav/item/put`.
#[utoipa::path(
    post,
    path = "/v1/internal/dav/item/put",
    request_body = DavItemPutReq,
    responses(
        (status = 200, description = "Item stored", body = DavItemPutResp),
        (status = 403, description = "DAV action denied"),
        (status = 404, description = "Collection not found"),
    ),
    security(),
    tag = "store",
)]
pub async fn put_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DavItemPutReq>,
) -> Result<Json<DavItemPutResp>, (StatusCode, String)> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(req.blob_b64.as_bytes())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad blob_b64: {e}")))?;
    if bytes.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty item body".into()));
    }
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        action_for(&req.kind),
    )
    .await?;

    // The owning collection must exist and belong to this account/env.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let owner: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM email8.dav_collections \
         WHERE id = $1 AND env_id = $2 AND account_id = $3",
    )
    .bind(req.collection_id)
    .bind(req.env_id)
    .bind(req.account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    let Some(_) = owner else {
        tx.commit().await.map_err(err_db)?;
        return Err((StatusCode::NOT_FOUND, "collection not found".into()));
    };

    // Content-addressed bytes (the same `email8/blobs/{hash}` namespace
    // email uses; the etag rides the row so GETs answer If-Match).
    let hash = blake3_hash(&bytes);
    let bytes_len = bytes.len();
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
            &req.content_type,
            bytes,
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

    // ETag: strong form derived from the row revision (hash suffix keeps
    // it content-stable across equal-body rewrites).
    let etag = format!("\"{hash}\"");
    let path = req.path.trim().trim_matches('/').to_string();
    let row: (Uuid, bool) = sqlx::query_as(
        "INSERT INTO email8.dav_items \
             (env_id, account_id, collection_id, path, blob_hash, content_type, \
              size, etag, uid, start_at, end_at, fn_text, dead_properties) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         ON CONFLICT (account_id, collection_id, path) DO UPDATE SET \
             blob_hash = EXCLUDED.blob_hash, content_type = EXCLUDED.content_type, \
             size = EXCLUDED.size, etag = EXCLUDED.etag, uid = EXCLUDED.uid, \
             start_at = EXCLUDED.start_at, end_at = EXCLUDED.end_at, \
             fn_text = EXCLUDED.fn_text, updated_at = now() \
         RETURNING id, (xmax = 0) AS inserted",
    )
    .bind(req.env_id)
    .bind(req.account_id)
    .bind(req.collection_id)
    .bind(&path)
    .bind(&hash)
    .bind(&req.content_type)
    .bind(bytes_len as i64)
    .bind(&etag)
    .bind(req.uid.clone())
    .bind(req.start_at)
    .bind(req.end_at)
    .bind(req.fn_text.clone())
    .bind(req.dead_properties.clone().unwrap_or_else(|| serde_json::json!({})))
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(DavItemPutResp {
        item_id: row.0,
        blob_hash: hash,
        etag,
        created: row.1,
    }))
}

/// `POST /v1/internal/dav/item/get` - fetch an item body + metadata.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DavItemReq {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection_id: Uuid,
    pub path: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DavItemResp {
    pub item_id: Uuid,
    pub blob_b64: String,
    pub content_type: String,
    pub etag: String,
    pub uid: Option<String>,
    pub fn_text: Option<String>,
    pub start_at: Option<chrono::DateTime<chrono::Utc>>,
    pub end_at: Option<chrono::DateTime<chrono::Utc>>,
    pub dead_properties: serde_json::Value,
}

#[utoipa::path(
    post,
    path = "/v1/internal/dav/item/get",
    request_body = DavItemReq,
    responses(
        (status = 200, description = "Item fetched", body = DavItemResp),
        (status = 403, description = "DAV action denied"),
        (status = 404, description = "Item not found"),
    ),
    security(),
    tag = "store",
)]
pub async fn get_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DavItemReq>,
) -> Result<Json<DavItemResp>, (StatusCode, String)> {
    use base64::Engine as _;
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:groupware:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let path = req.path.trim().trim_matches('/').to_string();
    let row: Option<(
        Uuid, String, String, String, Option<String>, Option<String>, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>, serde_json::Value,
    )> = sqlx::query_as(
            "SELECT id, blob_hash, content_type, etag, uid, fn_text, start_at, end_at, dead_properties \
             FROM email8.dav_items WHERE collection_id = $1 AND path = $2",
        )
        .bind(req.collection_id)
        .bind(&path)
        .fetch_optional(&mut *tx)
        .await
        .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    let Some((item_id, hash, content_type, etag, uid, fn_text, start_at, end_at, dead)) = row
    else {
        return Err((StatusCode::NOT_FOUND, "item not found".into()));
    };
    // Read through the caller's action permit - reads ride the same
    // kind action the write used, but ANY DAV read is fine for the
    // authenticated owner; the scope-mirror grants groupware:read
    // broadly (contacts/calendar write holders included).
    let bytes = fetch_dav_blob(&state, &hash).await?;
    Ok(Json(DavItemResp {
        item_id,
        blob_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        content_type,
        etag,
        uid,
        fn_text,
        start_at,
        end_at,
        dead_properties: dead,
    }))
}

/// `POST /v1/internal/dav/item/delete` - RFC 4918 §9.6 DELETE.
#[utoipa::path(
    post,
    path = "/v1/internal/dav/item/delete",
    request_body = DavItemReq,
    responses(
        (status = 200, description = "Deleted item id (or null when already gone)"),
        (status = 403, description = "DAV action denied"),
    ),
    security(),
    tag = "store",
)]
pub async fn delete_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DavItemReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:files:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;
    let path = req.path.trim().trim_matches('/').to_string();
    let id: Option<(Uuid,)> = sqlx::query_as(
        "DELETE FROM email8.dav_items \
         WHERE collection_id = $1 AND path = $2 RETURNING id",
    )
    .bind(req.collection_id)
    .bind(&path)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({ "deleted": id.map(|r| r.0) })))
}

/// A child of a DAV listing: path relative to the collection, the etag
/// and the DAV content class.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DavItemSummary {
    pub item_id: Uuid,
    pub path: String,
    pub etag: String,
    pub content_type: String,
    pub size: i64,
    pub uid: Option<String>,
    pub fn_text: Option<String>,
    pub start_at: Option<chrono::DateTime<chrono::Utc>>,
    pub end_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `POST /v1/internal/dav/item/list` - children of a collection (a
/// REPORT/PROPFIND depth-1 listing or a calendar/addressbook query uses
/// this with its kind + optional filters).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DavListReq {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection_id: Uuid,
    /// Optional RFC 4791 time-range filter (calendar collections).
    #[serde(default)]
    pub start_after: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub end_before: Option<chrono::DateTime<chrono::Utc>>,
    /// Optional vCard FN substring filter (case-insensitive contains,
    /// RFC 6352 §9.5 text-match).
    #[serde(default)]
    pub fn_contains: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DavListResp {
    pub items: Vec<DavItemSummary>,
    /// The collection-level watermark RFC 6578 §3.3 sync tokens derive
    /// from: the newest updated_at in the collection.
    pub sync_watermark: Option<chrono::DateTime<chrono::Utc>>,
    pub sync_count: i64,
}

#[utoipa::path(
    post,
    path = "/v1/internal/dav/item/list",
    request_body = DavListReq,
    responses(
        (status = 200, description = "Item list", body = DavListResp),
        (status = 403, description = "DAV action denied"),
    ),
    security(),
    tag = "store",
)]
pub async fn list_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DavListReq>,
) -> Result<Json<DavListResp>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:groupware:read",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;

    let rows: Vec<(
        Uuid, String, String, String, i64,
        Option<String>, Option<String>, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>,
    )> = sqlx::query_as(
        "SELECT id, path, etag, content_type, size, uid, fn_text, start_at, end_at \
         FROM email8.dav_items WHERE collection_id = $1 \
         AND ($2::timestamptz IS NULL OR start_at >= $2) \
         AND ($3::timestamptz IS NULL OR (end_at IS NOT NULL AND end_at <= $3)) \
         AND ($4::text IS NULL OR fn_text ILIKE '%' || $4::text || '%') \
         ORDER BY path",
    )
    .bind(req.collection_id)
    .bind(req.start_after)
    .bind(req.end_before)
    .bind(req.fn_contains)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;

    // The sync watermark: the collection's newest item update plus the
    // collection's own (PROPPATCH touches it).
    let wm: (Option<chrono::DateTime<chrono::Utc>>, i64) = sqlx::query_as(
        "SELECT max(updated_at), count(*) FROM email8.dav_items \
         WHERE collection_id = $1",
    )
    .bind(req.collection_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(DavListResp {
        items: rows
            .iter()
            .map(|(id, path, etag, ct, size, uid, fn_text, sa, ea)| DavItemSummary {
                item_id: *id,
                path: path.clone(),
                etag: etag.clone(),
                content_type: ct.clone(),
                size: *size,
                uid: uid.clone(),
                fn_text: fn_text.clone(),
                start_at: *sa,
                end_at: *ea,
            })
            .collect(),
        sync_watermark: wm.0,
        sync_count: wm.1,
    }))
}

/// `POST /v1/internal/dav/collection/update` - collection-level dead
/// property writes (PROPPATCH on a collection; displayname lives in its
/// own column).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DavCollectionUpdateReq {
    pub env_id: Uuid,
    pub account_id: Uuid,
    pub collection_id: Uuid,
    #[serde(default)]
    pub display_name: Option<String>,
    /// Merge-set of dead properties; nulls remove keys.
    pub dead_properties: serde_json::Value,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DavCollectionUpdateResp {
    pub display_name: String,
    pub dead_properties: serde_json::Value,
}

#[utoipa::path(
    post,
    path = "/v1/internal/dav/collection/update",
    request_body = DavCollectionUpdateReq,
    responses(
        (status = 200, description = "Collection updated", body = DavCollectionUpdateResp),
        (status = 403, description = "DAV action denied"),
        (status = 404, description = "Collection not found"),
    ),
    security(),
    tag = "store",
)]
pub async fn update_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DavCollectionUpdateReq>,
) -> Result<Json<DavCollectionUpdateResp>, (StatusCode, String)> {
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:calendar:write",
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, req.env_id, req.account_id).await;

    // Merge the dead-property set over the current one (null removes).
    let merged: serde_json::Value = {
        let cur: (serde_json::Value,) = sqlx::query_as(
            "SELECT dead_properties FROM email8.dav_collections WHERE id = $1",
        )
        .bind(req.collection_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(err_db)?
        .ok_or((StatusCode::NOT_FOUND, "collection not found".to_string()))?;
        let mut obj = match cur.0 {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        if let serde_json::Value::Object(set) = req.dead_properties.clone() {
            for (k, v) in set {
                if v.is_null() {
                    obj.remove(&k);
                } else {
                    obj.insert(k, v);
                }
            }
        }
        serde_json::Value::Object(obj)
    };
    let row: (String,) = sqlx::query_as(
        "UPDATE email8.dav_collections SET \
             display_name = COALESCE($2, display_name), \
             dead_properties = $3, updated_at = now() \
         WHERE id = $1 RETURNING display_name",
    )
    .bind(req.collection_id)
    .bind(req.display_name.clone())
    .bind(&merged)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(DavCollectionUpdateResp {
        display_name: row.0,
        dead_properties: merged,
    }))
}

/// Fetch DAV item bytes from Storage (content-addressed; M2M-authed).
pub(crate) async fn fetch_dav_blob(
    state: &AppState,
    blob_hash: &str,
) -> Result<Vec<u8>, (StatusCode, String)> {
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
