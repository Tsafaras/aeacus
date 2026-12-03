//! What is never written down. In a test binary of its own: it listens to everything the process logs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use common::*;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything the library and its dependencies log and record in spans, at the most verbose level,
/// across a sign-in, a renewal, a sign-out and every kind of refusal: no token, code, link, key or
/// password of the run is in it.
#[tokio::test]
async fn no_secret_reaches_a_log_line_or_a_span() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let h = harness!();
    let mut secrets: Vec<String> = vec![ADMIN_SECRET.to_owned(), PRIVATE_PART.to_owned(), h.admin_key()];
    let user = h.user(json!({"password": "the-password-of-this-test"})).await;
    secrets.push("the-password-of-this-test".to_owned());

    // By e-mail, with PKCE.
    let (verifier, challenge) = pkce();
    h.ask_link(&user.email, &challenge).await.ok();
    let message = h.outbox.sent.lock().unwrap().last().unwrap().clone();
    let link = h.link_to(&user.email);
    let (_, query, _) = h.open(&link).await.landing();
    let code = query["code"].clone();
    h.exchange(&code, &pkce().0).await.refused(401, "verifier_mismatch");
    let session = h.exchange(&code, &verifier).await.ok().clone();
    secrets.extend([verifier, challenge, code, link, message.html.expose().clone()]);
    let token = message
        .html
        .expose()
        .split("token=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    secrets.push(token.trim_start_matches("pkce_").to_owned());
    // By an admin's link, in a browser and by its hash.
    for _ in 0..2 {
        let generated = h.generate(&user).await;
        let path = generated["link"].as_str().unwrap().strip_prefix(ISSUER).unwrap();
        let (_, _, fragment) = h.open(path).await.landing();
        assert_eq!(h.open(path).await.landing().2["error"], "link_invalid");
        secrets.extend([fragment["access_token"].clone(), fragment["refresh_token"].clone()]);
        secrets.extend(["link", "token"].map(|name| generated[name].as_str().unwrap().to_owned()));
        h.verify_link(&generated["token"]).await.refused(401, "link_invalid");
    }
    // Renewed, reused, used, signed out; and refused in every way.
    let token = session["access_token"].as_str().unwrap().to_owned();
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    let again = h.refresh(&renewed["refresh_token"]).await.ok().clone();
    h.advance(11);
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_reused");
    h.as_user(
        &token,
        "PATCH",
        "/me",
        json!({"user_metadata": {"account_role": "student"}}),
    )
    .await
    .ok();
    h.as_user(
        &token,
        "PATCH",
        "/me",
        json!({"user_metadata": {"first_name": "x".repeat(201)}}),
    )
    .await;
    let forged = hs256(ADMIN_SECRET, &claims_of(&token));
    h.as_user(&forged, "PATCH", "/me", json!({}))
        .await
        .refused(401, "token_invalid");
    h.as_user(&token, "DELETE", "/session?scope=this", Value::Null).await;
    h.as_user(&token, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.outbox.broken.store(true, Ordering::SeqCst);
    h.advance(61);
    h.ask_link(&user.email, &pkce().1).await.ok();
    for answer in [&session, &renewed, &again] {
        secrets.extend(["access_token", "refresh_token"].map(|name| answer[name].as_str().unwrap().to_owned()));
    }
    secrets.push(forged);
    let deleted = h
        .admin("DELETE", &format!("/admin/users/{}", user.id), Value::Null)
        .await;
    assert_eq!(deleted.status.as_u16(), 204);

    // By an e-mailed code, on a server with codes alone: asked for, mistyped, typed.
    let coded = harness!(|_| {}, Some("public.token_hook"), Methods::CODE);
    let typist = coded.user(json!({})).await;
    coded.ask_code(&typist.email).await.ok();
    let code = coded.code_to(&typist.email);
    let mistyped = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    coded
        .verify_code(&typist.email, &mistyped)
        .await
        .refused(401, "code_invalid");
    let by_code = coded.verify_code(&typist.email, &code).await.ok().clone();
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM email_codes WHERE user_id = $1::uuid")
        .bind(&typist.id)
        .fetch_one(&coded.pool)
        .await
        .unwrap();
    assert_eq!(kept, 0);
    secrets.extend(["access_token", "refresh_token"].map(|name| by_code[name].as_str().unwrap().to_owned()));
    // The code, and the one mistyped: as a log line or a span would have them, after a quote, an equals
    // sign, a colon or a space (six digits alone are in any timestamp).
    for code in [code, mistyped] {
        secrets.extend([
            format!("\"{code}\""),
            format!("={code}"),
            format!(" {code} "),
            format!(": {code}"),
        ]);
    }

    // The audit log is held to the same: it says what happened, with no secret of the run in it.
    let audited: Vec<String> = sqlx::query_scalar("SELECT payload::text || ' ' || ip_address FROM audit_log_entries")
        .fetch_all(&h.pool)
        .await
        .unwrap();
    assert!(audited.len() > 10, "{audited:?}");
    let audited = audited.join("\n");
    for secret in &secrets {
        assert!(
            !audited.contains(secret.as_str()),
            "a secret of the run is in the audit log"
        );
    }
    assert!(!audited.contains("eyJ") && !audited.contains(&user.email), "{audited}");

    let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    // The run was recorded: what happened and to whom is there.
    let expected = [
        "code sent",
        "link sent",
        "signed in",
        "refresh token reused",
        "link refused",
        "user created",
        "sending a link failed",
    ];
    for expected in expected.into_iter().chain([user.id.as_str()]) {
        assert!(logged.contains(expected), "{expected:?} is not in the log");
    }
    for secret in &secrets {
        assert!(secret.len() >= 6, "{secret:?}");
        assert!(
            !logged.contains(secret.as_str()),
            "a secret of the run is in the log: {secret:?}"
        );
        // Nor the part of a token that is its signature or payload alone.
        for part in secret.split('.').filter(|part| part.len() > 40) {
            assert!(!logged.contains(part), "part of a token is in the log");
        }
    }
    assert!(!logged.contains("eyJ"), "a token is in the log");
}
