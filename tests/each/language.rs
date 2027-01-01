//! The language of a user's e-mails: what a sign-in teaches, what the user chooses, and which e-mail is in
//! which. The tests' English e-mails are a code, a link or a few words alone (`common::emails`); the Greek
//! are the crate's own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use serde_json::{Value, json};

use crate::common::*;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

const GREEK: (&str, &str) = ("accept-language", "el-CY,el;q=0.9,en;q=0.8");
const ENGLISH: (&str, &str) = ("accept-language", "en-GB,en;q=0.9,el;q=0.1");
const GERMAN: (&str, &str) = ("accept-language", "de-DE,de;q=0.9");

/// A code asked for with a header, and the e-mail it came in.
async fn asked(h: &Harness, email: &str, header: (&str, &str)) -> String {
    let body = json!({"email": email, "request": h.request_of(email)}).to_string();
    let answer = h.send("POST", "/email-code", &[header], Some(&body)).await;
    h.kept(email, answer).ok();
    h.last_to(email).html.expose().clone()
}

/// The digits of an e-mail in either language.
fn code_in(html: &str) -> &str {
    let at = html
        .as_bytes()
        .windows(6)
        .position(|digits| digits.iter().all(u8::is_ascii_digit));
    let at = at.expect("no code");
    // The Greek body's style has none of six.
    &html[at..at + 6]
}

/// A session, its admin's link posted with these headers.
async fn sign_in_with(h: &Harness, user: &User, headers: &[(&str, &str)]) -> Value {
    let body = json!({"token": h.generate(user).await["token"]}).to_string();
    h.send("POST", "/magic-link/verify", headers, Some(&body))
        .await
        .ok()
        .clone()
}

async fn language_of(h: &Harness, user: &User) -> Value {
    let found = h.admin("GET", &format!("/admin/users/{}", user.id), Value::Null).await;
    found.ok()["language"].clone()
}

#[tokio::test]
async fn a_code_is_in_the_user_s_language_else_the_request_s_else_the_default_one() {
    let Some(h) = Harness::with(BACKEND, |_| {}, None).await else {
        return;
    };
    let user = h.user(json!({})).await;

    // Whoever asks for a code teaches nothing, in whatever language it comes.
    let greek = asked(&h, &user.email, GREEK).await;
    assert!(greek.contains("Ο κωδικός σας είναι:"), "{greek}");
    assert_eq!(language_of(&h, &user).await, Value::Null);
    h.advance(61);
    // The test's English e-mail is the code alone. A language there is none of is the default's.
    assert_eq!(asked(&h, &user.email, GERMAN).await.len(), 6);
    h.advance(61);

    // The proof does.
    let greek = asked(&h, &user.email, GREEK).await;
    let typed = h.typed(&user.email, code_in(&greek)).to_string();
    let session = h.send("POST", "/email-code/verify", &[GREEK], Some(&typed)).await;
    assert_eq!(session.ok()["user"]["language"], "el");

    // Kept: the next sign-in, in another language, changes nothing, and is sent the user's.
    let greek = asked(&h, &user.email, ENGLISH).await;
    assert!(greek.contains("Ο κωδικός σας"), "{greek}");
    let typed = h.typed(&user.email, code_in(&greek)).to_string();
    let session = h.send("POST", "/email-code/verify", &[ENGLISH], Some(&typed)).await;
    assert_eq!(session.ok()["user"]["language"], "el");

    // No language the service has, no language kept.
    let other = h.user(json!({})).await;
    let session = sign_in_with(&h, &other, &[GERMAN]).await;
    assert_eq!(session["user"]["language"], Value::Null);
    let session = sign_in_with(&h, &other, &[]).await;
    assert_eq!(session["user"]["language"], Value::Null);
}

/// A notice may be about whoever makes the request: it never speaks the request's language, not even one
/// that the same sign-in leaves the user.
#[tokio::test]
async fn a_notice_is_never_in_the_language_of_the_sign_in_it_tells_of() {
    let away = |config: &mut aeacus::AuthConfig| config.notify_after_away = Some(Duration::from_hours(24));
    let Some(h) = Harness::with(BACKEND, away, None).await else {
        return;
    };
    let user = h.user(json!({})).await;
    sign_in_with(&h, &user, &[]).await;
    h.advance(2 * 86_400);
    // The user has no language, and the sign-in teaches one: the notice is in the default.
    let session = sign_in_with(&h, &user, &[GREEK]).await;
    assert_eq!(session["user"]["language"], "el");
    assert_eq!(
        h.attempts_to(&user.email),
        ["It was the first sign-in in a long time. E-mailed link"]
    );

    // From then on the user's own, whoever signs in.
    h.advance(2 * 86_400);
    sign_in_with(&h, &user, &[ENGLISH]).await;
    let notice = h.last_to(&user.email);
    assert_eq!(notice.subject, "Test: απόπειρα σύνδεσης");
    let html = notice.html.expose();
    assert!(
        html.contains("Ήταν η πρώτη σύνδεση μετά από πολύ καιρό.")
            && html.contains("Τρόπος σύνδεσης: Σύνδεσμος μέσω e-mail."),
        "{html}"
    );
}

#[tokio::test]
async fn a_user_chooses_its_language_among_those_there_are() {
    let Some(h) = Harness::with(BACKEND, |_| {}, None).await else {
        return;
    };
    let settings = h.call("GET", "/settings", Value::Null).await;
    assert_eq!(settings.ok()["languages"], json!(["en", "el"]));

    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    let me = |body: Value| h.as_user(token, "PATCH", "/me", body);

    // With metadata, in one change and one entry; what is saved is the tag there is.
    let changed = me(json!({"language": "EL-cy", "user_metadata": {"a": 1}}))
        .await
        .ok()
        .clone();
    assert_eq!(
        (&changed["language"], &changed["user_metadata"]),
        (&json!("el"), &json!({"a": 1}))
    );
    // One there is none of, and no tag at all, save nothing, the metadata neither.
    for none in ["de", "*", "", "el_GR", "not a tag"] {
        let refused = me(json!({"language": none, "user_metadata": {"a": 2}})).await;
        assert!(
            refused.refused(400, "invalid_request").contains("GET /settings"),
            "{none}"
        );
    }
    me(json!({"language": 1})).await.refused(400, "invalid_json");
    // Left out, it stays; null forgets it, and the next sign-in says it again.
    let kept = me(json!({"user_metadata": {"a": 3}})).await.ok().clone();
    assert_eq!(
        (&kept["language"], &kept["user_metadata"]),
        (&json!("el"), &json!({"a": 3}))
    );
    assert_eq!(me(json!({"language": null})).await.ok()["language"], Value::Null);
    let session = sign_in_with(&h, &user, &[ENGLISH]).await;
    assert_eq!(session["user"]["language"], "en");

    let entries = h.audit(&user.id).await;
    let changes: Vec<(Value, Value)> = entries
        .iter()
        .filter(|entry| entry["action"] == "user_changed")
        .map(|entry| (entry["changed"].clone(), entry["language"].clone()))
        .collect();
    assert_eq!(changes.len(), 3);
    for change in [
        (json!(["user_metadata", "language"]), json!("el")),
        (json!(["user_metadata"]), Value::Null),
        (json!(["language"]), Value::Null),
    ] {
        assert!(changes.contains(&change), "{change:?} is not in {changes:?}");
    }
}
