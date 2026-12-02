// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! Sieve at ingest - the user's active script decides where the message
//! is filed (RFC 5228 §2.7.3.1 implicit keep, RFC 5232 fileinto).
//!
//! Store design §2 owns filtering: the ManageSieve session (Access) only
//! compiles and stores scripts via `/v1/internal/sieve/*`; the delivery
//! path applies them. Before this module nothing ran a script at all, so
//! every rule a user wrote silently did nothing - mail always landed in
//! the INBOX (SIEVE-01).
//!
//! The evaluation is deliberately split in two:
//!
//! 1. [`load_plan`] runs BEFORE ingest: it reads the account's active
//!    script, compiles it, runs it against the message and resolves the
//!    resulting `fileinto` names to mailbox ids (creating the mailbox if
//!    the user's rule names one that does not exist yet). All the I/O
//!    happens here so `ingest_email` keeps a pure-SQL shape.
//! 2. [`plan_mailboxes`] turns the plan into the ingest's target mailbox
//!    list - `None` means "no decision, keep the default filing".

use sqlx::PgConnection;
use uuid::Uuid;

use crate::store_ops::{self, StoreResult};

/// What the active Sieve script says to do with one message.
#[derive(Debug, Clone, Default)]
pub struct FilingPlan {
    /// `fileinto` targets, already resolved to mailbox ids.
    pub fileinto: Vec<Uuid>,
    /// A `redirect` target (one copy leaves the account).
    pub redirect: Option<String>,
    /// `discard`/`reject` - file nowhere at all.
    pub drop: bool,
    /// `keep` - file into the INBOX even when `fileinto` also fired.
    pub keep: bool,
}

impl FilingPlan {
    /// `true` when the plan decided nothing (no active script, no match).
    pub fn is_empty(&self) -> bool {
        self.fileinto.is_empty() && self.redirect.is_none() && !self.drop && !self.keep
    }

    /// The ingest target list, or `None` when the plan has no opinion.
    ///
    /// RFC 5228 §2.7.3.1: `fileinto` SUPPRESSES the implicit keep, so a
    /// message filed by a rule must not also appear in the INBOX;
    /// an explicit `keep` restores it.
    pub fn plan_mailboxes(&self, inbox_id: Uuid) -> Option<Vec<Uuid>> {
        if self.is_empty() {
            return None;
        }
        if self.drop {
            // An empty list would fall back to the INBOX in ingest_email;
            // the caller must handle `drop` before asking for targets.
            return Some(Vec::new());
        }
        let mut out = self.fileinto.clone();
        if self.keep && !out.contains(&inbox_id) {
            out.push(inbox_id);
        }
        Some(out)
    }
}

/// Load the account's active Sieve script and evaluate it against this
/// message. `None` = no active script, or the script errored (a broken
/// filter must never block delivery - the message is filed normally).
pub async fn load_plan(
    conn: &mut PgConnection,
    storage: &sentin8_storage_sdk::client::StorageClient,
    env_id: Uuid,
    account_id: Uuid,
    raw: &[u8],
) -> StoreResult<Option<FilingPlan>> {
    // The active script's source. `principals.active_script_id` is the
    // authoritative binding (ManageSieve SETACTIVE writes it inside the
    // same transaction it flips `is_active` in); fall back to the
    // `is_active` flag for rows written before that column existed.
    let script: Option<String> = sqlx::query_scalar(
        "SELECT s.blob_hash FROM email8.sieve_scripts s \
         WHERE s.account_id = $1 AND ( \
             s.id = (SELECT active_script_id FROM email8.principals WHERE id = $1) \
             OR s.is_active) \
         ORDER BY s.is_active DESC, s.created_at DESC LIMIT 1",
    )
    .bind(account_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(blob_hash) = script else {
        return Ok(None);
    };
    let source = match load_script_source(storage, &blob_hash).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "email8:store: sieve script source unavailable - filing normally");
            return Ok(None);
        }
    };
    let compiled = match email8::sieve::compile(&source) {
        Ok(s) => s,
        Err(e) => {
            // A script that no longer compiles must not break delivery -
            // the ManageSieve CHECKSCRIPT is where the user sees this.
            tracing::warn!(error = %e, account = %account_id, "email8:store: active sieve script does not compile");
            return Ok(None);
        }
    };
    let mail = build_mail(raw);
    let actions = match email8::sieve::run(&compiled, &mail) {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, account = %account_id, "email8:store: sieve evaluation failed");
            return Ok(None);
        }
    };
    let mut plan = FilingPlan::default();
    for action in actions {
        match action {
            email8::sieve::Action::FileInto(name) => {
                // Resolve (or create) the named mailbox.
                match resolve_mailbox(conn, env_id, account_id, &name).await {
                    Ok(id) => {
                        if !plan.fileinto.contains(&id) {
                            plan.fileinto.push(id);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, mailbox = %name, "email8:store: fileinto target unusable");
                    }
                }
            }
            email8::sieve::Action::Redirect(target) => {
                if !target.trim().is_empty() {
                    plan.redirect = Some(target.trim().to_string());
                }
            }
            email8::sieve::Action::Discard | email8::sieve::Action::Reject(_) => {
                plan.drop = true;
            }
            email8::sieve::Action::Keep => plan.keep = true,
            // `vacation` needs autoresponder state; `stop` is honoured by
            // the interpreter itself. Neither changes the filing.
            email8::sieve::Action::Vacation { .. } | email8::sieve::Action::Stop => {}
        }
    }
    Ok(Some(plan))
}

/// Resolve a Sieve mailbox name to an id, creating the mailbox when the
/// user's rule names one they never created (RFC 5232 §2.4.2.2 allows
/// creating the target folder).
async fn resolve_mailbox(
    conn: &mut PgConnection,
    env_id: Uuid,
    account_id: Uuid,
    name: &str,
) -> StoreResult<Uuid> {
    let name = name.trim().trim_matches('"');
    if name.eq_ignore_ascii_case("inbox") {
        return store_ops::role_mailbox_id(conn, env_id, account_id, "inbox").await;
    }
    if let Some(id) = store_ops::mailbox_id_by_name(conn, env_id, account_id, name).await? {
        return Ok(id);
    }
    store_ops::create_mailbox(conn, env_id, account_id, name).await
}

/// Fetch the script source from Storage (`email8/sieve/{hash}`).
async fn load_script_source(
    storage: &sentin8_storage_sdk::client::StorageClient,
    blob_hash: &str,
) -> anyhow::Result<String> {
    let bytes = storage
        .get("", "", &format!("email8/sieve/{blob_hash}"))
        .await?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Build the interpreter's `Mail` view of the message.
fn build_mail(raw: &[u8]) -> email8::sieve::Mail {
    let parsed = email8::mail_core::ParsedMessage::parse(raw).ok();
    let from = parsed
        .as_ref()
        .and_then(|p| p.from_address())
        .unwrap_or_default();
    let to: Vec<String> = parsed
        .as_ref()
        .map(|p| p.to_addresses())
        .unwrap_or_default();
    // Unfolded `(lowercase-name, value)` header list - header tests are
    // case-insensitive on the name and see the unfolded value.
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(split) = memchr::memmem::find(raw, b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&raw[..split]);
        let mut current: Option<(String, String)> = None;
        for line in head.split("\r\n") {
            if line.starts_with(' ') || line.starts_with('\t') {
                // Folded continuation.
                if let Some((_, v)) = current.as_mut() {
                    v.push(' ');
                    v.push_str(line.trim());
                }
                continue;
            }
            if let Some(entry) = current.take() {
                headers.push(entry);
            }
            if let Some((name, value)) = line.split_once(':') {
                current = Some((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        if let Some(entry) = current.take() {
            headers.push(entry);
        }
    }
    let body = memchr::memmem::find(raw, b"\r\n\r\n")
        .map(|p| raw[p + 4..].to_vec())
        .unwrap_or_else(|| raw.to_vec());
    email8::sieve::Mail {
        from,
        to,
        headers,
        body,
        size: raw.len() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers_and_body_for_the_interpreter() {
        let raw = b"From: alice@example.com\r\nTo: bob@example.net\r\nSubject: [list]\r\n  folded\r\n\r\nBody.\r\n";
        let mail = build_mail(raw);
        assert_eq!(mail.from, "alice@example.com");
        assert_eq!(mail.to, vec!["bob@example.net".to_string()]);
        // Folded headers are unfolded into one value.
        let subject = mail
            .headers
            .iter()
            .find(|(n, _)| n == "subject")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(subject, "[list] folded");
        assert!(String::from_utf8_lossy(&mail.body).contains("Body."));
    }

    #[test]
    fn fileinto_suppresses_the_implicit_keep() {
        let inbox = Uuid::new_v4();
        let folder = Uuid::new_v4();
        let plan = FilingPlan {
            fileinto: vec![folder],
            ..Default::default()
        };
        assert_eq!(plan.plan_mailboxes(inbox), Some(vec![folder]));
    }

    #[test]
    fn an_explicit_keep_restores_the_inbox_copy() {
        let inbox = Uuid::new_v4();
        let folder = Uuid::new_v4();
        let plan = FilingPlan {
            fileinto: vec![folder],
            keep: true,
            ..Default::default()
        };
        assert_eq!(plan.plan_mailboxes(inbox), Some(vec![folder, inbox]));
    }

    #[test]
    fn a_plan_with_no_opinion_leaves_the_default_filing() {
        assert!(FilingPlan::default().is_empty());
        assert_eq!(FilingPlan::default().plan_mailboxes(Uuid::new_v4()), None);
    }
}
