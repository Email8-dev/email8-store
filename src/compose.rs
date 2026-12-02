// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Store
// SPDX-License-Identifier: Apache-2.0

//! RFC 5322 message composition - the inverse of the parser ingest uses.
//!
//! A JMAP client creates mail by DESCRIBING it (`Email/set create`): the
//! addresses, subject and body text. The store has to turn that description
//! into the raw RFC 5322 bytes it persists as a blob, because every
//! downstream reader - IMAP `FETCH BODY[]`, POP3 `RETR`, MIME parsing, the
//! webmail - works on raw bytes, never on the JMAP object.
//!
//! This lives store-side rather than in `email8-mail-core` because the
//! services pin the SDK by release tag; composing is the store's own
//! write-path concern and must not wait for an SDK release to ship.

use chrono::{DateTime, Utc};

/// One address in a composition request.
#[derive(Debug, Clone, Default)]
pub struct Address {
    pub email: String,
    pub name: Option<String>,
}

impl Address {
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            name: None,
        }
    }

    /// Render for a header: `Name <addr>` when a name is present, else the
    /// bare address. Display-name quoting follows RFC 5322 §3.2.5.
    fn render(&self) -> String {
        match self.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            Some(name) => format!("{} <{}>", quote_phrase(name), self.email),
            None => self.email.clone(),
        }
    }
}

/// A phrase must be a run of atoms to be written bare; anything else
/// becomes a quoted-string with `\` and `"` escaped.
fn quote_phrase(name: &str) -> String {
    let is_atom_phrase = name.split_whitespace().all(|w| {
        w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c))
    });
    if is_atom_phrase {
        return name.to_string();
    }
    let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// A message to compose.
#[derive(Debug, Clone, Default)]
pub struct ComposeMessage {
    /// The sender - becomes the `From` header.
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub subject: String,
    /// The plain-text body. Header-injecting lines are neutralised.
    pub body: String,
    /// `Message-Id` contents WITHOUT the angle brackets; generated if None.
    pub message_id: Option<String>,
    /// `In-Reply-To` contents without brackets.
    pub in_reply_to: Option<String>,
    /// `References` contents without brackets, in order.
    pub references: Vec<String>,
}

impl ComposeMessage {
    /// Render the message as RFC 5322 bytes with CRLF line endings.
    ///
    /// `Bcc` is deliberately NOT written: the message must not disclose the
    /// blind copies - only the envelope carries them.
    pub fn render(&self, date: DateTime<Utc>) -> Vec<u8> {
        let mut out = String::new();
        let push = |out: &mut String, name: &str, value: &str| {
            if !value.is_empty() {
                out.push_str(name);
                out.push_str(": ");
                out.push_str(value);
                out.push_str("\r\n");
            }
        };

        push(&mut out, "Date", &date.to_rfc2822());
        push(&mut out, "From", &render_list(&self.from));
        push(&mut out, "To", &render_list(&self.to));
        push(&mut out, "Cc", &render_list(&self.cc));
        push(&mut out, "Reply-To", &render_list(&self.reply_to));
        push(&mut out, "Subject", &sanitise_header_text(&self.subject));

        let message_id = match &self.message_id {
            Some(id) => id.trim_matches(['<', '>']).to_string(),
            None => generate_message_id(),
        };
        push(&mut out, "Message-ID", &format!("<{message_id}>"));
        if let Some(parent) = self.in_reply_to.as_deref() {
            let parent = parent.trim_matches(['<', '>']);
            if !parent.is_empty() {
                push(&mut out, "In-Reply-To", &format!("<{parent}>"));
            }
        }
        if !self.references.is_empty() {
            let refs = self
                .references
                .iter()
                .map(|r| format!("<{}>", r.trim_matches(['<', '>'])))
                .collect::<Vec<_>>()
                .join(" ");
            push(&mut out, "References", &refs);
        }

        push(&mut out, "MIME-Version", "1.0");
        push(
            &mut out,
            "Content-Type",
            "text/plain; charset=utf-8; format=flowed",
        );
        push(&mut out, "Content-Transfer-Encoding", "8bit");

        out.push_str("\r\n");
        out.push_str(&normalise_body(&self.body));
        out.into_bytes()
    }

    /// The envelope recipients: everyone who receives a copy.
    pub fn envelope_recipients(&self) -> Vec<String> {
        self.to
            .iter()
            .chain(self.cc.iter())
            .chain(self.bcc.iter())
            .map(|a| a.email.clone())
            .filter(|e| !e.is_empty())
            .collect()
    }
}

fn render_list(list: &[Address]) -> String {
    list.iter()
        .filter(|a| !a.email.is_empty())
        .map(Address::render)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Make arbitrary text safe as a single header value.
///
/// A header value may not contain a bare CR or LF (RFC 5322 §2.2): an
/// attacker-controlled subject with an embedded newline would otherwise
/// inject headers - or a whole second message. Newlines collapse to a
/// single space.
fn sanitise_header_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut last_was_space = false;
    for ch in value.chars() {
        if ch == '\r' || ch == '\n' {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }
        last_was_space = ch == ' ';
        out.push(ch);
    }
    out.trim_end().to_string()
}

/// Normalise the body: CRLF line endings, no lone CR.
fn normalise_body(body: &str) -> String {
    let unified = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = unified.replace('\n', "\r\n");
    if !out.is_empty() && !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out
}

/// `<{nanos}.{mixed}@email8>` - unique without an RNG dependency. Callers
/// that care about the domain supply their own `message_id`.
fn generate_message_id() -> String {
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let mixed = (nanos as u64 ^ ((nanos as u64) >> 17)) as u32;
    format!("{nanos:x}.{mixed:x}@email8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_minimal_message() {
        let msg = ComposeMessage {
            from: vec![Address::new("alice@example.test")],
            to: vec![Address::new("bob@example.test")],
            subject: "Hello".into(),
            body: "Body line one\nBody line two\n".into(),
            ..Default::default()
        };
        let raw = String::from_utf8(msg.render(Utc::now())).unwrap();
        assert!(raw.contains("From: alice@example.test\r\n"));
        assert!(raw.contains("To: bob@example.test\r\n"));
        assert!(raw.contains("Subject: Hello\r\n"));
        assert!(raw.contains("Message-ID: <"));
        // Header/body separator plus CRLF-normalised body.
        assert!(raw.contains("\r\n\r\nBody line one\r\nBody line two\r\n"));
        // Round-trips through the parser the store already uses.
        let parsed = email8::mail_core::ParsedMessage::parse(raw.as_bytes()).unwrap();
        assert_eq!(parsed.subject(), Some("Hello"));
        assert_eq!(parsed.from_address().as_deref(), Some("alice@example.test"));
        assert_eq!(parsed.to_addresses(), vec!["bob@example.test".to_string()]);
    }

    #[test]
    fn a_newline_in_the_subject_cannot_inject_a_header() {
        let msg = ComposeMessage {
            from: vec![Address::new("a@example.test")],
            to: vec![Address::new("b@example.test")],
            subject: "hi\r\nBcc: victim@example.test".into(),
            body: "x\r\n".into(),
            ..Default::default()
        };
        let raw = String::from_utf8(msg.render(Utc::now())).unwrap();
        assert!(!raw.contains("\r\nBcc:"));
        assert!(raw.contains("Subject: hi Bcc: victim@example.test"));
    }

    #[test]
    fn display_names_are_quoted_when_needed() {
        assert_eq!(
            Address {
                email: "a@example.test".into(),
                name: Some("Alice Example".into())
            }
            .render(),
            "Alice Example <a@example.test>"
        );
        assert_eq!(
            Address {
                email: "b@example.test".into(),
                name: Some("Doe, Jane".into())
            }
            .render(),
            "\"Doe, Jane\" <b@example.test>"
        );
        assert_eq!(
            Address {
                email: "c@example.test".into(),
                name: Some("He said \"hi\"".into())
            }
            .render(),
            "\"He said \\\"hi\\\"\" <c@example.test>"
        );
    }

    #[test]
    fn bcc_is_never_written_to_the_message() {
        let msg = ComposeMessage {
            from: vec![Address::new("a@example.test")],
            to: vec![Address::new("b@example.test")],
            bcc: vec![Address::new("secret@example.test")],
            subject: "s".into(),
            body: "x\r\n".into(),
            ..Default::default()
        };
        let raw = String::from_utf8(msg.render(Utc::now())).unwrap();
        assert!(!raw.contains("secret@example.test"));
        assert_eq!(msg.envelope_recipients().len(), 2);
    }
}
