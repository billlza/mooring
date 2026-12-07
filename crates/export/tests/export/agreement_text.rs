// SPDX-License-Identifier: GPL-3.0-or-later

//! The user agreement's text is bound to its revision (decision F9): users
//! accept a revision, so any change to the text they read must come with a
//! new `AgreementVersion::CURRENT`, which new users accept and earlier ones
//! may, keeping the service under theirs until they do (F9 as the operator
//! amended it on 2026-11-15). A Level 1 drift check: it detects an
//! accidental edit, not a malicious one.

use mooring_model::{
    ABUSE_GUARD_SINCE, AgreementVersion, EXPIRY_REVOCATION_SINCE, PortalAgreement,
};
use sha2::{Digest as _, Sha256};

const AGREEMENT: &str = include_str!("../../../../docs/runbooks/user-agreement.md");

/// SHA-256 of the user-visible text of revision 2.
const REVISION_2_SHA256: &str = "108d7489a30e2f41b92ed527a964dfe0da430381b876bd85bc785145305b5154";

/// The text the user reads: everything after the operator notes, a comment
/// whose closing `-->` stands on its own line (the licence comment before it
/// closes on its first line). The notes may change without a new revision.
fn user_visible(text: &str) -> &str {
    assert!(
        !text.contains('\r'),
        "the agreement must use LF line endings"
    );
    let (_, visible) = text
        .split_once("\n-->\n")
        .expect("the agreement starts with the operator notes comment");
    assert!(
        visible.starts_with("# "),
        "the user-visible text starts with the title"
    );
    visible
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn the_agreement_text_is_bound_to_its_revision() {
    let expected = match AgreementVersion::CURRENT.get() {
        2 => REVISION_2_SHA256,
        revision => panic!("record the digest of agreement revision {revision} here"),
    };
    assert_eq!(
        sha256_hex(user_visible(AGREEMENT)),
        expected,
        "the user-visible agreement text changed: bump AgreementVersion::CURRENT and record \
         the new digest, or revert the edit"
    );
    // Both the title and the sentence the user says name the revision the
    // build ships.
    let name = format!("《Mooring 使用约定》第 {} 版", AgreementVersion::CURRENT);
    let visible = user_visible(AGREEMENT);
    assert!(visible.starts_with(&format!("# {name}\n")), "{name}");
    assert!(
        visible.contains(&format!("\n> 我已阅读并同意{name}\n")),
        "{name}"
    );
}

/// The portal's gate (design §9.5) opens only with a text that names the
/// portal (门户): a revision that covers it says what the portal's host
/// keeps and how its subscription links are used, and revision 1, which
/// does not cover it, never mentions it. Like the digest, a Level 1 check:
/// it catches the gate opened on a text that was not revised for it, or a
/// revised text shipped with the gate still closed.
#[test]
fn the_portal_gate_opens_only_with_a_text_that_names_the_portal() {
    let names_the_portal = user_visible(AGREEMENT).contains("门户");
    assert_eq!(
        PortalAgreement::SHIPPED.required().is_ok(),
        names_the_portal,
        "the agreement text and PORTAL_AGREEMENT_SINCE disagree about the portal"
    );
}

/// The abuse guard's gate (design §11.8) opens only with a text that names
/// the abuse records (滥用记录): a revision that states the guard says what
/// it records, and for how long, and revision 1, which does not state it,
/// never mentions them. Like the digest, a Level 1 check: it catches the
/// gate opened on a text that was not revised for it, or a revised text
/// shipped with the gate still closed.
#[test]
fn the_abuse_guard_gate_opens_only_with_a_text_that_names_its_records() {
    let names_the_guard = user_visible(AGREEMENT).contains("滥用记录");
    assert_eq!(
        ABUSE_GUARD_SINCE.is_some(),
        names_the_guard,
        "the agreement text and ABUSE_GUARD_SINCE disagree about the abuse guard"
    );
}

/// The gate on revoking a user three months after its service expired
/// (design §13.6) opens only with a text that states it: revision 2's
/// clause 6 says 「服务到期 3 个月后仍未续费，运营者会作废你的账户」, and
/// revision 1, under which an expired service stays suspended until the
/// operator resumes it, says nothing of the kind. Like the portal's, a Level
/// 1 check: it catches the gate opened on a text that was not revised for
/// it, or a revised text shipped with the gate still closed.
#[test]
fn the_expiry_revocation_gate_opens_only_with_a_text_that_states_it() {
    let states_it = user_visible(AGREEMENT).contains("服务到期 3 个月后仍未续费");
    let open = EXPIRY_REVOCATION_SINCE.is_some_and(|since| since <= AgreementVersion::CURRENT);
    assert_eq!(
        open, states_it,
        "the agreement text and EXPIRY_REVOCATION_SINCE disagree about revoking a user three months after expiry"
    );
}

/// The licence line and the operator notes are outside the hashed text, and
/// every byte from the title on is inside it.
#[test]
fn only_the_text_from_the_title_on_is_hashed() {
    let document = |notes: &str, body: &str| {
        format!("<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\n<!--\n  {notes}\n-->\n{body}")
    };
    let body = "# 《Mooring 使用约定》第 1 版\n\n正文。\n";
    assert_eq!(user_visible(&document("Operator notes.", body)), body);
    assert_eq!(
        user_visible(&document("Other notes.", body)),
        user_visible(&document("Operator notes.", body))
    );
    assert_ne!(
        sha256_hex(user_visible(&document("Operator notes.", body))),
        sha256_hex(user_visible(&document(
            "Operator notes.",
            "# 《Mooring 使用约定》第 1 版\n\n正文！\n"
        )))
    );
}

/// A checkout with CRLF line endings would change every byte of the digest;
/// it is refused with a message that says so.
#[test]
#[should_panic(expected = "the agreement must use LF line endings")]
fn crlf_line_endings_are_refused_by_name() {
    let _ = user_visible("<!--\r\n  notes\r\n-->\r\n# title\r\n");
}
