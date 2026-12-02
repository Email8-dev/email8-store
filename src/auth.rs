// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! Auth token verification + mail-account resolution for Email8:Store.
//!
//! Verifies the Sentin8:Auth bearer token, resolves the tenant context
//! (`env_id`), and binds the caller's Sentin8:Auth user `sub` to the
//! `principals` row - the "has mail in this env" mapping
//! (integration design §4). The resolved `MailAuth` is what handlers
//! thread into RLS context setters (`app.account_id`).

use axum::http::{HeaderMap, StatusCode};
use uuid::Uuid;

use sentin8::auth::client::AuthContext;
use sqlx::PgConnection;

use crate::config::StoreConfig;

/// The authenticated mail context: the platform AuthContext plus the
/// resolved Email8 principal id for the caller's user.
#[derive(Debug, Clone)]
pub struct MailAuth {
    pub auth: AuthContext,
    /// `principals.id` for (env_id, auth sub). 0 = none (the user
    /// has no mailbox in this env yet).
    pub account_id: Uuid,
    /// The caller's raw bearer token, when the request authenticated with
    /// one. Needed to FORWARD the call to a peer service that re-verifies
    /// the user's own scopes (the MTA submission gate) - a service token
    /// would carry the wrong subject. `None` on the certificate path.
    pub raw_token: Option<String>,
}

impl MailAuth {
    pub fn env_id(&self) -> Uuid {
        self.auth.env_id()
    }

    /// The Sentin8:Auth user id (token `sub`) parsed as a UUID.
    pub fn user_sub(&self) -> Option<Uuid> {
        Uuid::parse_str(self.auth.sub()).ok()
    }
}

/// Verify the bearer token and make the step-5 Sentin8:Policy decision
/// for the primary action. The scope list is gone - the Shield scope-mirror
/// set seeded by `vertical enroll` (registration.rs) IS the authorization
/// (policy design §4.3: step 5 is THE decision; no post-verify JWT scope
/// check remains). The mail-account binding is deferred to [`bind_account`]
/// - it needs a tenant-context connection (the principals table is
/// RLS-protected).
///
/// CERTIFICATE-FIRST (CERTFREE-4V, auth DESIGN §4.3f): when the TLS
/// handshake presented an enrolled platform-workload certificate (the
/// internal email8 callers - access/mta), the resolved identity is the
/// authentication and the scope check runs against the registry map row;
/// otherwise the request falls through to the bearer path (user/delegated
/// JWT flows unchanged).
pub async fn require_mail_auth(
    config: &StoreConfig,
    workload_registry: &sentin8::auth::workload_registry::WorkloadMap,
    engine: &sentin8::shield::PolicyEngine,
    headers: &HeaderMap,
    action: &str,
) -> Result<MailAuth, (StatusCode, String)> {
    if let Some(auth) = require_workload_auth(workload_registry, engine, headers, action).await? {
        return Ok(auth);
    }
    let auth =
        sentin8::auth::client::verify_bearer_token(&config.sentin8_auth_client, headers).await?;
    sentin8::shell::policy::require(
        engine,
        &auth,
        headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;
    if Uuid::parse_str(auth.sub()).is_err() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "token subject is not a user id".into(),
        ));
    }
    Ok(MailAuth {
        auth,
        account_id: Uuid::nil(),
        raw_token: headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(|s| s.trim().to_string()),
    })
}

/// The certificate path of [`require_mail_auth`]: resolve the presented
/// workload certificate against the boot-loaded registry map (the
/// authorization record - scopes + enabled), run the same step-5 policy
/// decision, and build the mail context WITHOUT a user binding (the
/// internal callers carry the account ids in their request bodies -
/// `bind_account` is a user-flow concept).
///
/// # Errors
/// Returns the rejection (status + message) for an unenrolled/disabled
/// workload or a failed policy decision; `Ok(None)` when no client
/// certificate was presented (the caller falls through to bearer).
async fn require_workload_auth(
    workload_registry: &sentin8::auth::workload_registry::WorkloadMap,
    engine: &sentin8::shield::PolicyEngine,
    headers: &HeaderMap,
    action: &str,
) -> Result<Option<MailAuth>, (StatusCode, String)> {
    let Some(identity) =
        sentin8::auth::client::resolve_workload_identity(workload_registry, headers).await?
    else {
        return Ok(None); // no client certificate presented → bearer path
    };
    let auth = sentin8::auth::client::AuthContext::from_workload(
        identity,
        sentin8::middleware::context::TLSContext::from_headers(headers).env_id,
    );
    sentin8::shell::policy::require(
        engine,
        &auth,
        headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;
    Ok(Some(MailAuth {
        auth,
        account_id: Uuid::nil(),
        // Certificate path: no bearer to forward.
        raw_token: None,
    }))
}

/// Complete the account binding on a connection that already has the
/// standard tenant context set. Returns the (possibly zero) principal id.
///
/// the caller stamps the auth-user id in the same
/// transaction, so the `principals` holder-match SELECT branch
/// (`sentin8_auth_user_id = sentin8_current_sentin8_auth_user_id()`)
/// admits the row - the binding is not circular.
pub async fn bind_account(
    conn: &mut PgConnection,
    mail: &MailAuth,
) -> Result<Uuid, (StatusCode, String)> {
    let sub = mail.user_sub().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            "token subject is not a user id".into(),
        )
    })?;
    let row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM email8.principals WHERE env_id = $1 AND sentin8_auth_user_id = $2",
    )
    .bind(mail.env_id())
    .bind(sub)
    .fetch_optional(conn)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(row.map(|r| r.0).unwrap_or(Uuid::nil()))
}

/// Set the extended mail tenant context on a connection the caller has
/// ALREADY put inside an explicit transaction (the context is
/// `set_config(..., true)` - transaction-local; on an autocommit
/// connection it evaporates before the next statement and RLS rejects
/// the query - design §1.1 defect 2, §4.3d same-connection rule).
///
/// Stamps the caller's full claim set - including the auth-user id,
/// which admits the `principals` holder-match policy branch
/// (`sentin8_auth_user_id = sentin8_current_sentin8_auth_user_id()`) -
/// and binds `app.account_id` for the holder-scoped child-table
/// policies. MUST be awaited on the same connection as the data query.
pub async fn set_mail_tenant_context(
    tx: &mut PgConnection,
    m: &MailAuth,
    env_id: Uuid,
    account_id: Uuid,
) {
    let sub = m.auth.claims.sub.clone();
    let token_tp = m.auth.claims.token_tp.clone();
    let scope = m.auth.claims.scope.clone();
    let is_platform_admin = m.auth.is_platform_admin();
    let is_env_admin = m.auth.claims.is_env_admin();
    let _ = sqlx::query(
        // The CURRENT platform contract (public_helpers.sql): the 8th
        // param is `p_sentin8_auth_user_id` as UUID (position 8), NOT a
        // repeated subject-id text - the former 8-arg text form resolved
        // to NO overload and aborted every JMAP transaction with
        // "function ... does not exist" (E2E-CTX-1, found by the
        // lifecycle suite).
        "SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, false, $6, $7)",
    )
        .bind(env_id)
        .bind(&sub)
        .bind(&token_tp)
        .bind(&scope)
        .bind(is_platform_admin)
        .bind(is_env_admin)
        .bind(sentin8_auth_user_id_uuid(m))
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("SELECT set_config('app.account_id', $1::text, true)")
        .bind(account_id.to_string())
        .execute(&mut *tx)
        .await;
}

/// The caller's auth sub parsed as the UUID the context contract's 8th
/// parameter expects (`p_sentin8_auth_user_id`); NULL when the sub is
/// not a UUID (M2M/actor tokens).
fn sentin8_auth_user_id_uuid(m: &MailAuth) -> Option<Uuid> {
    Uuid::parse_str(&m.auth.claims.sub).ok()
}
