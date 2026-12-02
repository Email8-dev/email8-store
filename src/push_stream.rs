// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! SSE push stream - the `email8:push:state:changed` bus consumer that
//! feeds `GET /jmap/eventsource` subscribers.
//!
//! P1 polls the changelog head per subscriber (cheap: one indexed MAX per
//! account); Epic 4.8 upgrades this to the bus consumer group.
use uuid::Uuid;

use std::time::Duration;

use futures_util::Stream;
use tokio::sync::mpsc;

/// The changelog-head query shared by the SSE stream and the RFC 8887
/// WebSocket StateChange push.
const SQL_HEAD_STATE: &str = "SELECT \
    COALESCE((SELECT MAX(change_id) FROM email8.changelog WHERE account_id = $1 AND collection = 0), 0), \
    COALESCE((SELECT MAX(change_id) FROM email8.changelog WHERE account_id = $1 AND collection = 1), 0)";

/// The current `{Type: changeId}` state map for an account (JMAP RFC
/// 8620 §7.1) - the payload both the SSE `event: state` and the RFC
/// 8887 WebSocket `StateChange` push consume.
pub async fn current_state(
    conn: &mut sqlx::PgConnection,
    account_id: Uuid,
) -> Option<serde_json::Value> {
    let (email_state, mailbox_state) = sqlx::query_as::<_, (i64, i64)>(SQL_HEAD_STATE)
        .bind(account_id)
        .fetch_optional(&mut *conn)
        .await
        .ok()
        .flatten()?;
    Some(serde_json::json!({
        "@type": "StateChange",
        "changed": { account_id.to_string(): {
            "Email": email_state.to_string(),
            "Mailbox": mailbox_state.to_string(),
        }}
    }))
}

/// Produce the SSE body stream for a subscriber. Emits `state` events with
/// the current `{Type: changeId}` map on change, plus `ping` keepalives.
pub fn state_stream(
    pool: sqlx::PgPool,
    env_id: uuid::Uuid,
    sub: String,
) -> impl Stream<Item = Result<Vec<u8>, std::io::Error>> + Send + 'static {
    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, std::io::Error>>(16);
    tokio::spawn(async move {
        let mut last_state: Option<String> = None;
        let mut ticks: u64 = 0;
        loop {
            // Resolve the account binding for this subscriber (re-resolve
            // cheaply each tick - the row is indexed and this paces at
            // 1 Hz).
            //
            // The context and every read MUST share one transaction:
            // `sentin8_set_tenant_context` writes its GUCs with
            // `is_local => true`, so each committed statement discards
            // them. Setting the context on a pooled connection and then
            // running the SELECT on that same connection still returned
            // zero rows.
            let Ok(mut tx_conn) = pool.acquire().await else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let sub_uuid = uuid::Uuid::parse_str(&sub).ok();
            #[allow(unused_imports)]
            use sqlx::Acquire as _;
            let mut txn = match (&mut *tx_conn).begin().await {
                Ok(t) => t,
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };
            // Stamp the SAME tenant context the request path uses. The
            // `principals` policy admits a row on
            // `sentin8_current_sentin8_auth_user_id() IS NOT NULL`, so
            // setting only the env (as this stream used to) made every
            // lookup return zero rows.
            //
            // Argument order is the DB contract - p_bypass_rls AND
            // p_is_env_admin both precede the auth-user uuid, so a short
            // bind list silently drops the uuid and no overload matches:
            // (env, subject, token_tp, scopes, is_platform_admin,
            //  bypass_rls, is_env_admin, sentin8_auth_user_id).
            let _ = sqlx::query(
                "SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(env_id)
            .bind(&sub)
            .bind("user")
            .bind("")
            .bind(false)
            .bind(false)
            .bind(false)
            .bind(sub_uuid)
            .execute(&mut *txn)
            .await;
            // The principal id is a UUID. Decoding it as an integer always
            // failed, which silently sent every subscriber down the
            // "unknown account" path: pings forever, never a `state` frame.
            let account: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM email8.principals WHERE env_id = $1 AND sentin8_auth_user_id = $2",
            )
            .bind(env_id)
            .bind(sub_uuid.unwrap_or_default())
            .fetch_optional(&mut *txn)
            .await
            .ok()
            .flatten();
            let row: Option<(i64, i64)> = if account.is_some() {
                sqlx::query_as(SQL_HEAD_STATE)
                    .bind(account)
                    .fetch_optional(&mut *txn)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            let _ = txn.commit().await;
            let Some(account_id) = account else {
                let _ = tx.send(Ok(b"event: ping\ndata: {}\n\n".to_vec())).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            };
            if let Some((email_state, mailbox_state)) = row {
                let state = format!("Email:{email_state},Mailbox:{mailbox_state}");
                if last_state.as_deref() != Some(state.as_str()) {
                    last_state = Some(state.clone());
                    let payload = format!(
                        "event: state\ndata: {{\"changed\": {{\"{account_id}\": {{\"Email\": \"{email_state}\", \"Mailbox\": \"{mailbox_state}\"}}}}}}\n\n"
                    );
                    if tx.send(Ok(payload.into_bytes())).await.is_err() {
                        break; // subscriber went away
                    }
                }
            }
            // Keepalive ping roughly every 10 s between checks; the head
            // poll itself runs at ~1 Hz so a new delivery reaches an open
            // webmail within a second.
            ticks += 1;
            if ticks % 10 == 0 {
                let _ = tx.send(Ok(b"event: ping\ndata: {}\n\n".to_vec())).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    // Wrap the mpsc receiver in a `futures_util` stream via a poll adapter.
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}
