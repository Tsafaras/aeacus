use serde_json::json;

use super::*;

#[test]
fn an_entry_names_a_user_by_its_id_or_by_its_address_never_both() {
    let entry = |who: Who, reason| AuditEntry {
        at: Timestamp::now(),
        action: "sign_in_refused",
        who,
        reason,
        details: Trail::default().with("method", "email_link").details,
        address: None,
    };
    let id = Uuid::nil();
    assert_eq!(
        entry(Who::User(id), Some("expired")).payload(),
        json!({"action": "sign_in_refused", "user_id": id.to_string(), "reason": "expired", "method": "email_link"})
    );
    assert_eq!(
        entry(Who::Address("a@b.c".to_owned()), None).payload(),
        json!({"action": "sign_in_refused", "email": "a@b.c", "method": "email_link"})
    );
    assert_eq!(
        entry(Who::Unknown, None).payload(),
        json!({"action": "sign_in_refused", "method": "email_link"})
    );
    let mut trail = Trail::of(id);
    assert_eq!(trail.refuse("banned", 403), 403);
    assert_eq!((trail.who, trail.reason), (Who::User(id), Some("banned")));
}

#[test]
fn a_device_is_named_by_fixed_words_and_never_by_the_clients_text() {
    let name = |user_agent: &str| Device::of(user_agent).name();
    let named = |user_agent: &str, expected: &str| assert_eq!(name(user_agent).as_deref(), Some(expected));
    named(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0",
        "Firefox on macOS",
    );
    // A browser built on another names that one too: the first known is its own.
    named(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 \
         Safari/537.36 Edg/140.0.0.0",
        "Edge on Windows",
    );
    named(
        "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36",
        "Chrome on Android",
    );
    named(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
         Version/18.5 Mobile/15E148 Safari/604.1",
        "Safari on iOS",
    );
    // One of the two alone: a web view that names no browser, a client that names no system.
    named(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)",
        "macOS",
    );
    named("Firefox/140.0", "Firefox");
    // Nothing known, nothing kept: not the text, however long it is.
    assert_eq!(name("<script>alert(1)</script>"), None);
    assert_eq!(name(""), None);
    let long = format!("{} Firefox/1 Linux", "x".repeat(100_000));
    named(&long, "Firefox on Linux");
    // The longest name there is fits what a store holds.
    let longest = |known: &[(&str, &str)]| known.iter().map(|(_, name)| name.len()).max().unwrap();
    assert!(longest(&BROWSERS) + " on ".len() + longest(&SYSTEMS) <= 64);
}
