//! What is never written down. In a test binary of its own: it listens to everything the process logs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::atomic::Ordering;

use crate::common::*;
use serde_json::{Value, json};

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

/// Everything the library and its dependencies log and record in spans, at the most verbose level,
/// across a sign-in, a renewal, a sign-out and every kind of refusal: no token, code, link, key or
/// password of the run is in it.
#[tokio::test]
async fn no_secret_reaches_a_log_line_or_a_span() {
    let captured = captured_log();

    let h = harness!();
    let mut secrets: Vec<String> = vec![ADMIN_PRIVATE_PART.to_owned(), PRIVATE_PART.to_owned(), h.admin_key()];
    let user = h.user(json!({"password": "the-password-of-this-test"})).await;
    secrets.push("the-password-of-this-test".to_owned());

    // By e-mail, with PKCE.
    let (verifier, challenge) = pkce();
    h.ask_link(&user.email, &challenge).await.ok();
    let message = h.outbox.sent.lock().unwrap().last().unwrap().clone();
    let link = h.link_to(&user.email);
    let (_, query, _) = h.open(&link).await.landing();
    let code = query["code"].clone();
    let session = h.exchange(&code, &verifier).await.ok().clone();
    // A second link, whose code is tried with another browser's verifier.
    h.advance(61);
    h.ask_link(&user.email, &challenge).await.ok();
    let second = h.link_to(&user.email);
    let (_, query, _) = h.open(&second).await.landing();
    h.exchange(&query["code"], &pkce().0)
        .await
        .refused(400, "invalid_grant");
    secrets.extend([verifier, challenge, code, link, message.html.expose().clone()]);
    secrets.extend([second, query["code"].clone()]);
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
    // By an admin's link: opened in a browser (refused: it has no PKCE flow), then posted, twice.
    let mut by_admin = Value::Null;
    for _ in 0..2 {
        let generated = h.generate(&user).await;
        let token = generated["token"].as_str().unwrap().to_owned();
        let opened = h.open(&format!("/magic-link/open?token={token}")).await.landing();
        assert_eq!(opened.1["error_code"], "link_without_flow");
        by_admin = h.verify_link(&generated["token"]).await.ok().clone();
        h.verify_link(&generated["token"]).await.refused(401, "link_invalid");
        secrets.push(token);
        secrets.extend(["access_token", "refresh_token"].map(|name| by_admin[name].as_str().unwrap().to_owned()));
    }
    // Renewed, reused, used, signed out; and refused in every way.
    let token = session["access_token"].as_str().unwrap().to_owned();
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    let again = h.refresh(&renewed["refresh_token"]).await.ok().clone();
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
    let forged = admin_signed(&claims_of(&token));
    h.as_user(&forged, "PATCH", "/me", json!({}))
        .await
        .refused(401, "token_invalid");
    h.advance(11);
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_reused");
    h.as_user(&token, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    let other = by_admin["access_token"].as_str().unwrap();
    h.revoke(&format!("token={other}")).await;
    h.as_user(other, "PATCH", "/me", json!({}))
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
    let kept = coded.db.count("email_codes", "user_id", &typist.id).await;
    assert_eq!(kept, 0);
    // The request that tries its code.
    secrets.push(coded.request_of(&typist.email));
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

    // The mailer of a host with no mail server: it logs that an e-mail was dropped, by its subject, never
    // its body or its address.
    let dropped = aeacus::core::ports::Email {
        to: "nobody-mailed@example.test".to_owned(),
        subject: "A subject of a dropped e-mail".to_owned(),
        html: aeacus::Secret::new("the body of a dropped e-mail".to_owned()),
    };
    aeacus::core::ports::Mailer::send(&aeacus::core::ports::LogMailer, dropped)
        .await
        .unwrap();
    secrets.extend(["the body of a dropped e-mail", "nobody-mailed@example.test"].map(str::to_owned));

    // A host that fails to say who is invited: nobody else would know why no e-mail came.
    let unsaid = harness!(|config| config.sign_up = SignUp::Invitation, None);
    unsaid.db.host_says("unsaid@example.test", None).await;
    unsaid.ask_code("unsaid@example.test").await.ok();

    #[cfg(feature = "totp")]
    second_step(&mut secrets).await;
    #[cfg(feature = "oidc")]
    provider(&mut secrets).await;
    #[cfg(feature = "oidc")]
    misplaced(&mut secrets).await;
    #[cfg(feature = "clients")]
    clients(&mut secrets).await;

    // The audit log is held to the same: it says what happened, with no secret of the run in it.
    let audited: Vec<String> = h.db.audit_log().await.iter().map(Value::to_string).collect();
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
        "A subject of a dropped e-mail",
        "Error asking whether an address is invited",
        "the invitations broke",
    ];
    for expected in expected.into_iter().chain([user.id.as_str()]) {
        assert!(logged.contains(expected), "{expected:?} is not in the log");
    }
    // A provider's sign-in, answered and refused, was recorded too.
    #[cfg(feature = "oidc")]
    // And each call to it was a span, by its method and where it went, its query left out.
    #[cfg(feature = "oidc")]
    for expected in ["http.request{", "http.request.method=\"POST\"", "url.full=https://"] {
        assert!(logged.contains(expected), "{expected:?} is not in the log");
    }
    #[cfg(feature = "oidc")]
    for expected in ["a provider answered", "a provider's answer was refused", "wrong_nonce"] {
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

/// The second step, through each of its routes: turned on, asked at sign-in, a code refused, a code and
/// a recovery code taken, new recovery codes, turned off. Its secret, codes and recovery codes, its key
/// and the tickets are secrets of the run.
#[cfg(feature = "totp")]
async fn second_step(secrets: &mut Vec<String>) {
    use crate::common::totp::{KEY, code_at, totp, unbase32};
    use aeacus::core::ports::Clock;
    let methods = Methods {
        second: |store| Some(totp(store.clone(), false)),
        ..Methods::BOTH
    };
    let Some(h) = Harness::with_methods(BACKEND, |_| {}, None, methods).await else {
        return;
    };
    let strings = |codes: &Value| -> Vec<String> {
        let codes = codes.as_array().unwrap().iter();
        codes.map(|code| code.as_str().unwrap().to_owned()).collect()
    };
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    h.advance(61);
    let link = h.generate(&user).await;
    let again = json!({"token": link["token"]});
    h.as_user(&token, "POST", "/magic-link/verify", again).await.ok();
    let enrolled = h.as_user(&token, "POST", "/totp/enroll", json!({})).await.ok().clone();
    let text = enrolled["secret"].as_str().unwrap().to_owned();
    let secret = unbase32(&text);
    let code = || code_at(&secret, h.clock.now().as_second());
    let first = code();
    let on = h.as_user(&token, "POST", "/totp/verify", json!({"code": first})).await;
    let mut recovery = strings(&on.ok()["recovery_codes"]);
    let bearer = format!("Bearer {token}");
    h.send("GET", "/totp", &[("authorization", &bearer)], None).await.ok();

    // Signed in again: a ticket, a wrong code, the right one.
    h.advance(61);
    let asked = h.sign_in(&user).await;
    let wrong = format!("{:06}", (first.parse::<u32>().unwrap() + 1) % 1_000_000);
    let trade = |ticket: &Value, field: &str, code: &str| {
        let mut body = json!({"ticket": ticket});
        body[field] = json!(code);
        h.call("POST", "/totp/verify", body)
    };
    trade(&asked["ticket"], "code", &wrong)
        .await
        .refused(401, "second_step_invalid");
    let second = code();
    let by_code = trade(&asked["ticket"], "code", &second).await.ok().clone();
    // A recovery code at the next sign-in, then new ones by a code, and turned off by one of them.
    h.advance(61);
    let recovered = h.sign_in(&user).await;
    let by_recovery = trade(&recovered["ticket"], "recovery_code", &recovery[0])
        .await
        .ok()
        .clone();
    h.advance(30);
    let third = code();
    let renewed = h
        .as_user(&token, "POST", "/totp/recovery-codes", json!({"code": third}))
        .await;
    let renewed = strings(&renewed.ok()["recovery_codes"]);
    let off = json!({"recovery_code": renewed[0]});
    let done = h.as_user(&token, "POST", "/totp/disable", off).await;
    assert_eq!(done.status.as_u16(), 204);

    recovery.extend(renewed);
    for code in recovery {
        secrets.extend([code.replace('-', ""), code]);
    }
    for code in [first, wrong, second, third] {
        secrets.extend([
            format!("\"{code}\""),
            format!("={code}"),
            format!(" {code} "),
            format!(": {code}"),
        ]);
    }
    for answer in [&session, &by_code, &by_recovery] {
        secrets.extend(["access_token", "refresh_token"].map(|name| answer[name].as_str().unwrap().to_owned()));
    }
    for ticket in [&asked["ticket"], &recovered["ticket"]] {
        secrets.push(ticket.as_str().unwrap().to_owned());
    }
    let key: String = KEY.1.iter().map(|byte| format!("{byte:02x}")).collect();
    let uri = enrolled["uri"].as_str().unwrap().to_owned();
    secrets.extend([text, uri, key, "7, 7, 7, 7".to_owned()]);
}

/// Signing in with a provider, through each of its routes: at an OpenID Connect provider, with the
/// address in the ID token and at UserInfo, two refused answers, a code traded twice, and at GitHub. The
/// client secret, each `state`, browser key (the cookie and the provider's PKCE verifier), nonce, the
/// provider's codes and tokens, its ID tokens, the codes issued and the app's verifiers are secrets of
/// the run.
#[cfg(feature = "oidc")]
async fn provider(secrets: &mut Vec<String>) {
    use crate::common::provider::*;
    let Some(h) = Harness::with_methods(BACKEND, |_| {}, None, PROVIDERS).await else {
        return;
    };
    let user = h.user(json!({})).await;
    secrets.push(CLIENT_SECRET.to_owned());
    let flows = [
        ("good", Twist::None),
        ("good", Twist::ClaimsAtUserInfo),
        ("good", Twist::WrongNonce),
        ("good", Twist::AccessTokenWith("\n")),
        ("github", Twist::None),
    ];
    for (n, (provider, twist)) in flows.into_iter().enumerate() {
        let started = start(&h, provider).await;
        let sub = (1000 + n).to_string();
        let code = at_provider(&started, provider, &sub, &[(&user.email, true, true)], twist);
        let mut query = format!("code={code}&state={}", started.asked["state"]);
        if provider == "good" {
            query = answer(&started, &code, provider);
        }
        let landed = callback(&h, provider, &query, &started.cookie).await;
        let (_, landed, _) = landed.landing();
        let key = started.cookie.trim_start_matches("aeacus_oidc=").to_owned();
        secrets.extend([code, started.cookie.clone(), key, started.verifier.clone()]);
        secrets.extend(
            ["state", "nonce"]
                .iter()
                .filter_map(|name| started.asked.get(*name).cloned()),
        );
        let Some(issued) = landed.get("code") else {
            assert!(matches!(twist, Twist::WrongNonce | Twist::AccessTokenWith(_)));
            continue;
        };
        let session = trade(&h, issued, &started.verifier).await.ok().clone();
        // Traded again: refused, and the session it made ends.
        trade(&h, issued, &started.verifier).await.refused(400, "invalid_grant");
        secrets.push(issued.clone());
        secrets.extend(["access_token", "refresh_token"].map(|name| session[name].as_str().unwrap().to_owned()));
    }
    // A link by the user signed in: started, its start opened twice, answered, finished twice. The start
    // token and the user's token are secrets too.
    let token = proved(&h, &user).await;
    let (asked, verifier) = ask_link(&h, &token, "good").await;
    let url = asked.ok()["url"].as_str().unwrap().to_owned();
    let started = sent_to(&open_link(&h, &url).await, "good", verifier);
    open_link(&h, &url).await.landing();
    let sub = uuid::Uuid::new_v4().to_string();
    let code = at_provider(&started, "good", &sub, &[(&user.email, true, false)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (_, landed, _) = landed.landing();
    let issued = landed["code"].clone();
    finish_link(&h, &token, &issued, &started.verifier).await.ok();
    finish_link(&h, &token, &issued, &started.verifier)
        .await
        .refused(400, "invalid_grant");
    let start = url::Url::parse(&url).unwrap();
    let start = start
        .query_pairs()
        .find(|(name, _)| name == "start")
        .unwrap()
        .1
        .into_owned();
    let key = started.cookie.trim_start_matches("aeacus_oidc=").to_owned();
    secrets.extend([
        start,
        token,
        code,
        issued,
        started.cookie.clone(),
        key,
        started.verifier.clone(),
    ]);
    secrets.extend(
        ["state", "nonce"]
            .iter()
            .filter_map(|name| started.asked.get(*name).cloned()),
    );
    secrets.extend(server().issued.lock().unwrap().iter().cloned());
}

/// A token where the token endpoint's answer, and an ID token's claims, have something else: refused, and
/// what reads them does not quote it.
#[cfg(feature = "oidc")]
async fn misplaced(secrets: &mut Vec<String>) {
    use crate::common::provider::*;
    fn tenant() -> String {
        format!(
            "misplaced-{}",
            if BACKEND.is_postgres() { "postgres" } else { "sqlite" }
        )
    }
    let methods = Methods {
        others: |store| at_tenant(store, &tenant()),
        ..PROVIDERS
    };
    let Some(h) = Harness::with_methods(BACKEND, |_| {}, None, methods).await else {
        return;
    };
    let token = "a-token-that-is-misplaced";
    let said = json!({"iss": issuer(&tenant()), "sub": "x", "aud": CLIENT_ID, "exp": 1, "iat": 1, "auth_time": token});
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    let id_token = jsonwebtoken::encode(&header, &said, &signing_key(JWKS)).unwrap();
    for answered in [
        json!(token),
        json!({"access_token": "x", "token_type": "Bearer", "id_token": id_token}),
    ] {
        server().play(&tenant(), "token", good(&answered));
        let started = start(&h, &tenant()).await;
        let query = answer(&started, "a-code", &tenant());
        let (_, landed, _) = callback(&h, &tenant(), &query, &started.cookie).await.landing();
        assert_eq!(landed["error_code"], "provider_invalid");
    }
    secrets.push(token.to_owned());
}

/// Clients: one made with a key, a private key sent by mistake, an assertion traded and traded again, one
/// of another key; with a provider, a CI job's token traded and one refused. The private keys, the
/// assertions, the job's tokens and the tokens issued are secrets of the run.
#[cfg(feature = "clients")]
async fn clients(secrets: &mut Vec<String>) {
    use crate::common::clients::*;
    let Some(h) = Harness::with_methods(BACKEND, |_| {}, None, CLIENTS).await else {
        return;
    };
    let user = h.user(json!({})).await;
    let path = format!("/admin/users/{}/clients", user.id);
    let private = serde_json::from_str::<Vec<Value>>(STRANGER_JWKS).unwrap().remove(0);
    h.admin("POST", &path, json!({"name": "a", "jwk": private}))
        .await
        .refused(400, "invalid_request");
    secrets.push(private["d"].as_str().unwrap().to_owned());
    let made = h
        .admin("POST", &path, json!({"name": "a", "jwk": public(STRANGER_JWKS)}))
        .await;
    let id = made.ok()["id"].as_str().unwrap().to_owned();
    let assertion = signed(STRANGER_JWKS, &claims(&h, &id), None);
    let issued = by_key(&h, &assertion).await.ok().clone();
    by_key(&h, &assertion).await.refused(400, "invalid_client");
    let wrong = signed(JWKS, &claims(&h, &id), None);
    by_key(&h, &wrong).await.refused(400, "invalid_client");
    secrets.extend([assertion, wrong, issued["access_token"].as_str().unwrap().to_owned()]);
    #[cfg(feature = "oidc")]
    {
        use aeacus::core::ports::Clock;
        let body = json!({"name": "CI", "issuer": ci(), "subject": "the-job"});
        let job = h.admin("POST", &path, body).await.ok()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let now = h.clock.now().as_second();
        let said = json!({"iss": ci(), "sub": "the-job", "aud": ISSUER, "exp": now + 600});
        let (good, other) = (signed(JWKS, &said, None), signed(STRANGER_JWKS, &said, None));
        for (subject_token, code) in [(&good, None), (&other, Some("invalid_request"))] {
            let pairs = [
                ("grant_type", aeacus::methods::clients::TOKEN_EXCHANGE),
                ("client_id", job.as_str()),
                ("subject_token", subject_token.as_str()),
                ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ];
            let answer = token(&h, &form(&pairs)).await;
            match code {
                None => secrets.push(answer.ok()["access_token"].as_str().unwrap().to_owned()),
                Some(code) => _ = answer.refused(400, code),
            }
        }
        secrets.extend([good, other]);
    }
}
