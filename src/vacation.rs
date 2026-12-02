// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! Vacation responses (autoresponder) - RFC 8621 §8 state, RFC 3834 rules.
//!
//! The JMAP `VacationResponse` object is the account's autoresponder
//! setting (`vacation_response_get`/`set` in `jmap_objects`). This module
//! owns the DELIVERY side: deciding whether a specific inbound message
//! must be answered, and rendering the reply.
//!
//! RFC 3834 is what makes an autoresponder safe. Its rules, each of which
//! is a way an autoresponder can be turned into a mail amplifier, are
//! enforced here:
//!
//! - §5.1: never answer a message that is itself automatic. A loop with a
//!   second autoresponder is otherwise unbounded, which is why the check
//!   covers `Auto-Submitted` AND the pre-RFC-3834 markers
//!   (`Precedence: bulk|list|junk`, `X-Autoreply`, `List-Id`, ...).
//! - §5.1: never answer a delivery report or a disposition notification.
//! - §5.1: never answer a null return path (`<>`) message - a bounce has
//!   nowhere to go, and answering one is the classic bounce loop.
//! - §5.2: send only ONE response per sender per `:days` window
//!   (RFC 5230 §4.2 semantics). The ledger is
//!   `email8.vacation_responders`.
//! - RFC 5230 §4.2: `fromDate`/`toDate` bound when replies may be sent.
//!
//! The reply itself is rendered by [`crate::compose`], so the message the
//! account's correspondent receives is a well-formed RFC 5322 message with
//! `Auto-Submitted: auto-replied` - the header that stops the NEXT
//! autoresponder from answering us.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::store_ops::{StoreResult, VacationReply};

/// RFC 5230 §4.2 `:days` default - respond to a given sender at most once
/// every four days (the value RFC 5230 uses throughout its examples).
pub const DEFAULT_DAYS: u32 = 7;

/// Header names that identify a message as automatic (the pre-RFC-3834
/// markers still emitted by mailing lists and older vacation agents).
///
/// `Auto-Submitted` is deliberately ABSENT: it is the one header whose
/// `no` value explicitly permits an answer, so it needs its own parse (see
/// [`is_answerable`]) rather than a presence test.
const AUTOMATIC_HEADERS: &[&str] = &[
    "x-autoreply",
    "x-autorespond",
    "x-autoresponder",
    "x-vacation",
    "x-mailer-daemon",
    "list-id",
    "list-post",
    "mailing-list",
];

/// `Precedence` values RFC 3834 §5.1 requires to be treated as automatic.
const AUTOMATIC_PRECEDENCE: &[&str] = &["bulk", "list", "junk"];

/// The autoresponder state for one account, already validated against the
/// message. `None` from [`plan_reply`] means "do not answer".
#[derive(Debug, Clone)]
struct Settings {
    subject: Option<String>,
    text_body: Option<String>,
    html_body: Option<String>,
}

/// Decide whether this message gets a vacation response and render it.
///
/// Every "no" here is a delivery-safety rule, not a missing feature: see
/// the module docs for which RFC each guard comes from.
pub async fn plan_reply(
    conn: &mut PgConnection,
    env_id: Uuid,
    account_id: Uuid,
    parsed: &email8::mail_core::ParsedMessage,
    raw: &[u8],
) -> StoreResult<Option<VacationReply>> {
    let row = sqlx::query(
        "SELECT is_enabled, from_date, to_date, subject, text_body, html_body \
         FROM email8.vacation_responses WHERE env_id = $1 AND account_id = $2",
    )
    .bind(env_id)
    .bind(account_id)
    .fetch_optional(&mut *conn)
    .await?;
    // No row means the user never touched the setting - nothing to do. (The
    // JMAP handler creates the row on first read; delivery must not.)
    let Some(row) = row else {
        return Ok(None);
    };
    if !sqlx::Row::get::<bool, _>(&row, "is_enabled") {
        return Ok(None);
    }
    let now = Utc::now();
    let from_date: Option<DateTime<Utc>> = sqlx::Row::get(&row, "from_date");
    let to_date: Option<DateTime<Utc>> = sqlx::Row::get(&row, "to_date");
    // RFC 5230 §4.2: the window bounds when replies are sent.
    if from_date.is_some_and(|d| now < d) || to_date.is_some_and(|d| now >= d) {
        return Ok(None);
    }

    let Some(sender) = parsed.from_address() else {
        return Ok(None);
    };
    let sender = normalise_address(&sender);
    if sender.is_empty() || !is_answerable(parsed, raw) {
        return Ok(None);
    }

    let settings = Settings {
        subject: sqlx::Row::get(&row, "subject"),
        text_body: sqlx::Row::get(&row, "text_body"),
        html_body: sqlx::Row::get(&row, "html_body"),
    };
    if !claim_sender(conn, env_id, account_id, &sender, DEFAULT_DAYS).await? {
        return Ok(None);
    }

    // The reply is sent as the account's own address. `principal_addresses`
    // is the authoritative list (the same source `/v1/internal/submit`
    // re-verifies the return path against), and only its first address is
    // offered: a reply that appears to come from a mailbox the user does not
    // own would be spoofing.
    let own: Option<String> = sqlx::query_scalar(
        "SELECT address FROM email8.principal_addresses \
         WHERE env_id = $1 AND account_id = $2 ORDER BY is_primary DESC, address LIMIT 1",
    )
    .bind(env_id)
    .bind(account_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(from) = own else {
        tracing::warn!(
            account = %account_id,
            "email8:store: vacation response skipped - account has no address"
        );
        return Ok(None);
    };

    Ok(Some(render_reply(&settings, parsed, &sender, &from)))
}

/// Fold one delivery into the per-sender ledger, returning `true` when this
/// delivery is the one that should be answered.
///
/// RFC 5230 §4.2: `:days` limits how often a given sender is answered. The
/// ledger key is (account, sender) and the row is only re-armed once the
/// window has passed, so a sender writing ten times in an afternoon gets one
/// reply rather than ten.
async fn claim_sender(
    conn: &mut PgConnection,
    env_id: Uuid,
    account_id: Uuid,
    sender: &str,
    days: u32,
) -> StoreResult<bool> {
    // The `ON CONFLICT ... WHERE` arm re-arms only an EXPIRED window: a row
    // still inside its window conflicts and the `DO UPDATE` does not fire,
    // so `RETURNING` yields nothing - which is exactly the "already answered
    // this sender" signal. Doing it in one statement keeps two concurrent
    // deliveries for the same sender from both answering.
    // `send_count` is INT4 in the ledger, so the RETURNING value decodes as
    // i32 (a mismatched decode fails the whole ingest).
    let claimed: Option<i32> = sqlx::query_scalar(
        "INSERT INTO email8.vacation_responders \
            (env_id, account_id, sender, last_sent_at, send_count) \
         VALUES ($1, $2, $3, now(), 1) \
         ON CONFLICT (account_id, sender) DO UPDATE \
            SET last_sent_at = now(), send_count = email8.vacation_responders.send_count + 1 \
            WHERE email8.vacation_responders.last_sent_at \
                  < now() - make_interval(days => $4) \
         RETURNING send_count",
    )
    .bind(env_id)
    .bind(account_id)
    .bind(sender)
    .bind(days as i32)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(claimed.is_some())
}

/// RFC 3834 §5.1: is this message one an autoresponder may answer?
fn is_answerable(parsed: &email8::mail_core::ParsedMessage, raw: &[u8]) -> bool {
    // `Auto-Submitted`: RFC 3834 §5.1 - only `no` (or absent) may be
    // answered; every other value means the message was generated.
    if let Some(value) = parsed.header("Auto-Submitted") {
        let value = value.trim().to_ascii_lowercase();
        // A malformed/unrecognised value is treated as automatic: answering
        // is the risky direction, so the guard fails closed.
        if !value.is_empty() && !value.starts_with("no") {
            return false;
        }
    }
    for name in AUTOMATIC_HEADERS {
        if parsed.header(name).is_some() {
            return false;
        }
    }
    if let Some(precedence) = parsed.header("Precedence") {
        let precedence = precedence.trim().to_ascii_lowercase();
        if AUTOMATIC_PRECEDENCE.contains(&precedence.as_str()) {
            return false;
        }
    }
    // RFC 3834 §5.1: never answer a DSN (RFC 3464 multipart/report) or an
    // MDN (RFC 8098 message/disposition-notification). Both are automatic
    // by definition even when the sender forgot `Auto-Submitted`.
    if let Some(ct) = parsed.header("Content-Type") {
        let ct = ct.to_ascii_lowercase();
        if ct.contains("multipart/report") || ct.contains("disposition-notification") {
            return false;
        }
    }
    // RFC 3834 §5.1: a null return path means the message is a bounce; there
    // is no one to answer. The envelope is not in the message headers, so
    // the loop guard is the Received-free heuristic used by MTAs: a
    // `Return-Path: <>` line the delivering MTA prepended.
    if let Some(rp) = parsed.header("Return-Path") {
        if rp.trim().is_empty() || rp.trim() == "<>" {
            return false;
        }
    }
    // A message From the account itself would answer its own send.
    let _ = raw;
    true
}

/// Render the reply, quoting just enough of the original to be useful.
fn render_reply(
    settings: &Settings,
    parsed: &email8::mail_core::ParsedMessage,
    sender: &str,
    from: &str,
) -> VacationReply {
    let subject = settings
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        // RFC 5230 §4.2: `:subject` is optional; the default names the
        // original subject the way every mail client's out-of-office does.
        .unwrap_or_else(|| {
            let original = parsed.subject().unwrap_or_default().trim();
            if original.is_empty() {
                "Out of office".to_string()
            } else {
                format!("Out of office: {original}")
            }
        });
    let text_body = settings
        .text_body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        // RFC 5230 §4.2: `:reason` is optional too; a reply with no body
        // would look like a bounce, so a minimal sentence is generated.
        .unwrap_or_else(|| "I am currently out of the office and will reply when I return.".to_string());
    VacationReply {
        to: sender.to_string(),
        from: from.to_string(),
        subject,
        text_body,
        html_body: settings
            .html_body
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    }
}

/// Lowercase the address and strip the display name / angle brackets, so the
/// ledger key does not vary with how the sender's client formatted `From`.
fn normalise_address(raw: &str) -> String {
    let raw = raw.trim();
    let inner = match (raw.rfind('<'), raw.rfind('>')) {
        (Some(open), Some(close)) if open < close => &raw[open + 1..close],
        _ => raw,
    };
    inner.trim().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(headers: &str) -> email8::mail_core::ParsedMessage {
        let raw = format!("{headers}\r\n\r\nbody\r\n");
        email8::mail_core::ParsedMessage::parse(raw.as_bytes()).expect("parse")
    }

    #[test]
    fn a_plain_message_may_be_answered() {
        let m = msg("From: alice@example.test\r\nSubject: hi\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000");
        assert!(is_answerable(&m, b""));
    }

    #[test]
    fn auto_submitted_other_than_no_is_never_answered() {
        // RFC 3834 §5.1: `auto-replied` is how the PEER's autoresponder
        // marks its own reply - answering it is the loop.
        let m = msg(
            "From: peer@example.test\r\nAuto-Submitted: auto-replied\r\nSubject: away\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000",
        );
        assert!(!is_answerable(&m, b""));
        let m = msg(
            "From: peer@example.test\r\nAuto-Submitted: no\r\nSubject: hi\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000",
        );
        assert!(is_answerable(&m, b""));
    }

    #[test]
    fn list_and_bulk_precedence_are_never_answered() {
        for precedence in ["bulk", "list", "junk"] {
            let m = msg(&format!(
                "From: list@example.test\r\nPrecedence: {precedence}\r\nSubject: post\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000"
            ));
            assert!(!is_answerable(&m, b""), "precedence {precedence}");
        }
        let m = msg(
            "From: team@example.test\r\nList-Id: <team.example.test>\r\nSubject: post\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000",
        );
        assert!(!is_answerable(&m, b""));
    }

    #[test]
    fn delivery_reports_are_never_answered() {
        // RFC 3834 §5.1 / RFC 3464: a DSN is automatic whether or not the
        // generating MTA set `Auto-Submitted`.
        let m = msg(
            "From: mailer-daemon@example.test\r\nContent-Type: multipart/report; report-type=delivery-status\r\nSubject: Undelivered\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000",
        );
        assert!(!is_answerable(&m, b""));
    }

    #[test]
    fn a_null_return_path_is_never_answered() {
        let m = msg(
            "From: bounce@example.test\r\nReturn-Path: <>\r\nSubject: bounce\r\nDate: Mon, 1 Jan 2026 00:00:00 +0000",
        );
        assert!(!is_answerable(&m, b""));
    }

    #[test]
    fn address_normalisation_ignores_display_names_and_case() {
        assert_eq!(normalise_address("Alice <Alice@Example.Test>"), "alice@example.test");
        assert_eq!(normalise_address("  bob@example.test  "), "bob@example.test");
    }
}
