// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! Admin data endpoints (SDUI data sources) - `POST /v1/admin/{page}`.
//!
//! Every admin handler enforces the §5.1 hardening: `target_env_id`
//! REQUIRED (no fallback to the token's env), RLS context set on the same
//! connection, explicit `WHERE env_id` clauses.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use sentin8::sdui::policy_pages::AdminDataRows;
use uuid::Uuid;

use crate::auth;

#[derive(Debug, serde::Deserialize)]
pub struct AdminQuery {
    /// REQUIRED - the env being administered (§5.1 hardening).
    pub target_env_id: Option<Uuid>,
    #[serde(default)]
    pub account_id: Option<Uuid>,
}

/// `GET /v1/admin/domains` - the same row data the SDUI page dispatch
/// serves for the domains page. The literal route carries a GET arm because
/// Axum 0.8 prefers a literal over the `{*page}` catch-all: without one the
/// domain page alone answered 405 and the admin page sweep failed.
#[utoipa::path(
    get,
    path = "/v1/admin/domains",
    params(
        ("target_env_id" = Option<Uuid>, Query, description = "REQUIRED target env"),
        ("account_id" = Option<Uuid>, Query, description = "Optional account scope"),
    ),
    responses(
        (status = 200, description = "Domain rows", body = AdminDataRows),
        (status = 400, description = "Missing target_env_id"),
        (status = 403, description = "Missing email8 admin scope"),
    ),
    tag = "email8-store",
)]
pub async fn domains_page(
    State(state): State<StateHack>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
    let env_id = q
        .target_env_id
        .ok_or((StatusCode::BAD_REQUEST, "missing target_env_id".into()))?;
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:admin:domains",
    )
    .await?;

    // explicit transaction - the context stamp is transaction-local and
    // would evaporate before the data query on an autocommit connection.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, env_id, q.account_id.unwrap_or(Uuid::nil()))
        .await;
    let domains: Vec<(Uuid, String, bool, Option<String>)> = sqlx::query_as(
        "SELECT id, name, is_enabled, catch_all_account_id::text \
         FROM email8.domains WHERE env_id = $1 ORDER BY name",
    )
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(AdminDataRows::Items {
        items: domains
            .into_iter()
            .map(|(id, name, enabled, catch_all)| {
                serde_json::json!({
                    "id": id, "name": name, "is_enabled": enabled,
                    "catch_all": catch_all,
                })
            })
            .collect::<Vec<_>>(),
    }))
}

/// `GET /v1/admin/groups` - the same row data the SDUI page dispatch serves
/// for the groups page; same literal-route-GET reasoning as `domains_page`.
#[utoipa::path(
    get,
    path = "/v1/admin/groups",
    params(
        ("target_env_id" = Option<Uuid>, Query, description = "REQUIRED target env"),
        ("account_id" = Option<Uuid>, Query, description = "Optional account scope"),
    ),
    responses(
        (status = 200, description = "Group rows", body = AdminDataRows),
        (status = 400, description = "Missing target_env_id"),
        (status = 403, description = "Missing email8 admin scope"),
    ),
    tag = "email8-store",
)]
pub async fn groups_page(
    State(state): State<StateHack>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
    let env_id = q
        .target_env_id
        .ok_or((StatusCode::BAD_REQUEST, "missing target_env_id".into()))?;
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:admin:groups",
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, env_id, q.account_id.unwrap_or(Uuid::nil()))
        .await;
    let groups: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT id, address, description FROM email8.groups WHERE env_id = $1 ORDER BY address",
    )
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(AdminDataRows::Items {
        items: groups
            .into_iter()
            .map(|(id, address, description)| {
                serde_json::json!({
                    "id": id, "address": address, "description": description,
                })
            })
            .collect::<Vec<_>>(),
    }))
}

/// `POST /v1/admin/{page}` - data for the admin viewer pages.
#[utoipa::path(
    post,
    path = "/v1/admin/{page}",
    params(
        ("page" = String, Path, description = "Admin page id: users|overview|domains|groups|quotas"),
        ("target_env_id" = Option<Uuid>, Query, description = "REQUIRED target env"),
        ("account_id" = Option<Uuid>, Query, description = "Optional account scope"),
    ),
    responses(
        (status = 200, description = "Page data", body = AdminDataRows),
        (status = 400, description = "Missing target_env_id"),
        (status = 403, description = "Missing email8 admin scope"),
        (status = 404, description = "Unknown page"),
    ),
    tag = "email8-store",
)]
pub async fn admin_data(
    State(state): State<StateHack>,
    headers: HeaderMap,
    Path(page): Path<String>,
    Query(q): Query<AdminQuery>,
) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
    let env_id = q
        .target_env_id
        .ok_or((StatusCode::BAD_REQUEST, "missing target_env_id".into()))?;
    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:admin:users",
    )
    .await?;

    // explicit transaction - the context stamp is
    // transaction-local (set_config(..., true)) and would evaporate
    // before the data query on an autocommit connection.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, env_id, q.account_id.unwrap_or(Uuid::nil())).await;

    let result = match page.as_str() {
        "users" | "overview" => {
            let principals: Vec<(Uuid, String, Option<String>, chrono::DateTime<chrono::Utc>)> =
                sqlx::query_as(
                    "SELECT id, name, display_name, created_at FROM email8.principals \
                     WHERE env_id = $1 ORDER BY created_at DESC LIMIT 200",
                )
                .bind(env_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(err_db)?;
            let quotas: Vec<(Uuid, i64, i64)> = sqlx::query_as(
                "SELECT account_id, used_bytes, used_objects FROM email8.quota_counters WHERE env_id = $1",
            )
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(err_db)?;
            let rows: Vec<serde_json::Value> = principals
                .into_iter()
                .map(|(id, name, display, created)| {
                    let used = quotas
                        .iter()
                        .find(|(acc, _, _)| *acc == id)
                        .map(|(_, b, _)| *b)
                        .unwrap_or(0);
                    serde_json::json!({
                        "id": id, "name": name, "display_name": display,
                        "used_bytes": used, "created_at": created.to_rfc3339(),
                    })
                })
                .collect();
            Ok(Json(AdminDataRows::Items { items: rows }))
        }
        "domains" => {
            let domains: Vec<(Uuid, String, bool, Option<String>)> = sqlx::query_as(
                "SELECT id, name, is_enabled, catch_all_account_id::text \
                 FROM email8.domains WHERE env_id = $1 ORDER BY name",
            )
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(err_db)?;
            Ok(Json(AdminDataRows::Items {
                items: domains
                    .into_iter()
                    .map(|(id, name, enabled, catch_all)| {
                        serde_json::json!({
                            "id": id, "name": name, "is_enabled": enabled,
                            "catch_all": catch_all,
                        })
                    })
                    .collect::<Vec<_>>(),
            }))
        }
        "groups" => {
            let groups: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
                "SELECT id, address, description FROM email8.groups WHERE env_id = $1 ORDER BY address",
            )
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(err_db)?;
            Ok(Json(AdminDataRows::Items {
                items: groups
                    .into_iter()
                    .map(|(id, address, description)| {
                        serde_json::json!({
                            "id": id, "address": address, "description": description,
                        })
                    })
                    .collect::<Vec<_>>(),
            }))
        }
        "quotas" => {
            let policy: Option<i64> = sqlx::query_scalar(
                "SELECT default_account_quota_bytes FROM email8.quota_policy WHERE env_id = $1",
            )
            .bind(env_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?;
            Ok(Json(AdminDataRows::Items {
                items: vec![serde_json::json!({
                    "default_account_quota_bytes":
                        policy.unwrap_or(10_737_418_240),
                })],
            }))
        }
        other => Err((
            StatusCode::NOT_FOUND,
            format!("Unknown admin data page: {other}"),
        )),
    };
    tx.commit().await.map_err(err_db)?;
    result
}

/// Alias so the router (typed on `AppState`) accepts the handler.
type StateHack = crate::data_api::AppState;

fn err_db(e: sqlx::Error) -> (StatusCode, String) {
    tracing::error!(error = %e, "email8:store: admin database error");
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

// ── Domain write API ──────────────────────────────────────────────────────
//
// `email8.domains` is the mail plane's tenant registry (the MTA resolves an
// inbound recipient domain to its env through it). Until now the only way to
// register a domain was a direct database write, which forced every end-to-end
// suite to reach into Postgres - the exact backdoor the platform's e2e rule
// forbids (engine DESIGN.md §1 "product gaps a suite uncovers are fixed in the
// owning service"). These endpoints are that fix: the e2e suite and the admin
// UI both go through them.

/// A domain-registration request body.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct DomainWrite {
    /// The domain name, e.g. `example.test`.
    pub name: String,
    /// Optional human description.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether the domain accepts mail (default true).
    #[serde(default = "default_true")]
    pub is_enabled: bool,
    /// Whether the domain relays outbound mail (default false).
    #[serde(default)]
    pub allow_relaying: bool,
    /// Optional DMARC/report address.
    #[serde(default)]
    pub report_address: Option<String>,
    /// Optional catch-all account id (a principal in the same env).
    #[serde(default)]
    pub catch_all_account_id: Option<Uuid>,
}

fn default_true() -> bool {
    true
}

/// `POST /v1/admin/domains` - register (or update) a tenant mail domain.
///
/// Idempotent on `(env_id, lower(name))`: a re-post updates the mutable fields
/// rather than failing, so a re-run of a provisioning step converges.
#[utoipa::path(
    post,
    path = "/v1/admin/domains",
    params(
        ("target_env_id" = Uuid, Query, description = "REQUIRED target env"),
    ),
    request_body = DomainWrite,
    responses(
        (status = 201, description = "Domain registered"),
        (status = 400, description = "Missing target_env_id or invalid name"),
        (status = 403, description = "Missing email8 admin scope"),
    ),
    tag = "email8-store",
)]
pub async fn register_domain(
    State(state): State<StateHack>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
    Json(body): Json<DomainWrite>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    write_domain(state, headers, q, body, true).await
}

/// `PUT /v1/admin/domains` - the update alias (same contract as POST).
#[utoipa::path(
    put,
    path = "/v1/admin/domains",
    params(
        ("target_env_id" = Uuid, Query, description = "REQUIRED target env"),
    ),
    request_body = DomainWrite,
    responses(
        (status = 201, description = "Domain updated"),
        (status = 400, description = "Missing target_env_id or invalid name"),
        (status = 403, description = "Missing email8 admin scope"),
    ),
    tag = "email8-store",
)]
pub async fn update_domain(
    State(state): State<StateHack>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
    Json(body): Json<DomainWrite>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    write_domain(state, headers, q, body, false).await
}

/// Shared register/update path.
async fn write_domain(
    state: StateHack,
    headers: HeaderMap,
    q: AdminQuery,
    body: DomainWrite,
    _create: bool,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let env_id = q
        .target_env_id
        .ok_or((StatusCode::BAD_REQUEST, "missing target_env_id".into()))?;
    let name = body.name.trim().to_lowercase();
    if name.is_empty() || !name.contains('.') {
        return Err((
            StatusCode::BAD_REQUEST,
            "domain name must be a fully qualified name".into(),
        ));
    }

    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:admin:domains",
    )
    .await?;

    // Explicit transaction: the tenant-context stamp is transaction-local
    // (set_config(..., true)), so it must share the connection with the write.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, env_id, Uuid::nil()).await;

    let row: (Uuid, String, bool, bool) = sqlx::query_as(
        "INSERT INTO email8.domains \
             (env_id, name, description, is_enabled, allow_relaying, report_address, \
              catch_all_account_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (env_id, lower(name)) DO UPDATE SET \
             description = COALESCE(EXCLUDED.description, email8.domains.description), \
             is_enabled = EXCLUDED.is_enabled, \
             allow_relaying = EXCLUDED.allow_relaying, \
             report_address = COALESCE(EXCLUDED.report_address, email8.domains.report_address), \
             catch_all_account_id = COALESCE(EXCLUDED.catch_all_account_id, \
                                             email8.domains.catch_all_account_id), \
             updated_at = now() \
         RETURNING id, name, is_enabled, allow_relaying",
    )
    .bind(env_id)
    .bind(&name)
    .bind(&body.description)
    .bind(body.is_enabled)
    .bind(body.allow_relaying)
    .bind(&body.report_address)
    .bind(body.catch_all_account_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;

    tx.commit().await.map_err(err_db)?;

    tracing::info!(env = %env_id, domain = %row.1, "email8:store: domain registered");
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": row.0, "name": row.1,
            "is_enabled": row.2, "allow_relaying": row.3,
        })),
    ))
}

// ── Group write API ───────────────────────────────────────────────────────
//
// `email8.groups` / `email8.group_members` back the suite's mailing-list
// scenarios. Like domains, they were DB-write-only; this closes the second half
// so no suite needs a database credential (engine DESIGN.md §1).

/// A mailing-list registration request.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct GroupWrite {
    /// The list address, e.g. `team@example.test`.
    pub address: String,
    /// Optional human description.
    #[serde(default)]
    pub description: Option<String>,
    /// Member addresses (stored lower-cased; duplicates collapse).
    #[serde(default)]
    pub members: Vec<String>,
}

/// `POST /v1/admin/groups` - register a mailing list and its members.
///
/// Idempotent on the list address: a re-post ensures the row and its members.
#[utoipa::path(
    post,
    path = "/v1/admin/groups",
    params(
        ("target_env_id" = Uuid, Query, description = "REQUIRED target env"),
    ),
    request_body = GroupWrite,
    responses(
        (status = 201, description = "Group registered"),
        (status = 400, description = "Missing target_env_id or invalid address"),
        (status = 403, description = "Missing email8 admin scope"),
    ),
    tag = "email8-store",
)]
pub async fn register_group(
    State(state): State<StateHack>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
    Json(body): Json<GroupWrite>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let env_id = q
        .target_env_id
        .ok_or((StatusCode::BAD_REQUEST, "missing target_env_id".into()))?;
    let address = body.address.trim().to_lowercase();
    if address.is_empty() || !address.contains('@') {
        return Err((StatusCode::BAD_REQUEST, "group address must be an email address".into()));
    }

    let _a = auth::require_mail_auth(
        &state.config,
        &state.workload_registry,
        &state.core.admin.policy,
        &headers,
        "email8:admin:groups",
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    auth::set_mail_tenant_context(&mut tx, &_a, env_id, Uuid::nil()).await;

    let group_id: Uuid = sqlx::query_scalar(
        "INSERT INTO email8.groups (env_id, address, description) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (env_id, lower(address)) DO UPDATE SET \
             description = COALESCE(EXCLUDED.description, email8.groups.description) \
         RETURNING id",
    )
    .bind(env_id)
    .bind(&address)
    .bind(&body.description)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;

    for member in &body.members {
        let member = member.trim().to_lowercase();
        if member.is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO email8.group_members (group_id, env_id, member_address) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(env_id)
        .bind(&member)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }

    tx.commit().await.map_err(err_db)?;
    tracing::info!(env = %env_id, group = %address, "email8:store: group registered");
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": group_id, "address": address, "members": body.members.len(),
        })),
    ))
}
