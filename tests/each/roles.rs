//! A user's roles, and the one the crate knows, `admin`: a user made an admin uses the admin's routes
//! with its own session, and no longer the moment it is one no more; a change asks it a fresh proof;
//! no admin removes the last, of two at once neither; the first is the one the settings name, once
//! its address is proved.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common::*;
use aeacus::AuthConfig;
use serde_json::{Value, json};
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

/// Who is an admin is one fact of the whole database, which the run's tests share: these go one at
/// a time, each from a database with no admin.
static ALONE: Mutex<()> = Mutex::const_new(());

async fn alone(
    configure: impl FnOnce(&mut AuthConfig),
    methods: Methods,
) -> Option<(MutexGuard<'static, ()>, Harness)> {
    let alone = ALONE.lock().await;
    let h = Harness::with_methods(BACKEND, configure, None, methods).await?;
    let (postgres, sqlite) = (
        "UPDATE auth.users SET roles = '{}'",
        "UPDATE auth_users SET roles = '[]'",
    );
    h.db.execute(postgres, sqlite, &[]).await;
    Some((alone, h))
}

fn path(user: &User) -> String {
    format!("/admin/users/{}", user.id)
}

/// A user signed in: its access token.
async fn signed_in(h: &Harness, user: &User) -> String {
    h.sign_in(user).await["access_token"].as_str().unwrap().to_owned()
}

/// A user the admin key made an admin, signed in.
async fn admin(h: &Harness) -> (User, String) {
    let user = h.user(json!({"roles": ["admin"]})).await;
    let token = signed_in(h, &user).await;
    (user, token)
}

async fn roles_of(h: &Harness, user: &User) -> Value {
    h.admin("GET", &path(user), Value::Null).await.ok()["roles"].clone()
}

#[tokio::test]
async fn a_user_made_an_admin_is_one_with_its_own_session_until_it_is_one_no_longer() {
    let Some((_alone, h)) = alone(|_| {}, Methods::BOTH).await else {
        return;
    };
    let user = h.user(json!({})).await;
    let other = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    // A host that names no role has none: a user holds an empty list, and its token no `roles`.
    assert_eq!(session["user"]["roles"], json!([]));
    assert!(claims_of(token).get("roles").is_none());
    // An ordinary user is refused the same whether or not the user it asks for is there.
    let nobody = format!("/admin/users/{}", Uuid::new_v4());
    let refusals = [
        h.as_user(token, "GET", &path(&other), Value::Null).await,
        h.as_user(token, "GET", &nobody, Value::Null).await,
        h.as_user(token, "DELETE", &path(&other), Value::Null).await,
        h.as_user(token, "DELETE", &nobody, Value::Null).await,
    ];
    for refusal in &refusals {
        assert_eq!(refusal.refused(403, "not_admin"), "Only an admin may do this");
        assert_eq!(refusal.text, refusals[0].text);
    }
    // A user gives itself no role: `PATCH /me` writes its metadata only.
    let own = json!({"roles": ["admin"], "user_metadata": {"roles": ["admin"]}, "app_metadata": {"roles": ["admin"]}});
    assert_eq!(h.as_user(token, "PATCH", "/me", own).await.ok()["roles"], json!([]));
    h.as_user(token, "GET", "/admin/users", Value::Null)
        .await
        .refused(403, "not_admin");

    // An admin gives it: names a few plain words, each once, in order.
    for bad in [json!(["Admin"]), json!([""]), json!("admin"), json!(vec!["a"; 17])] {
        let refused = h.admin("PATCH", &path(&user), json!({"roles": bad})).await;
        assert_eq!(refused.status.as_u16(), 400, "{}", refused.text);
    }
    let given = json!({"roles": ["editor", "admin", "editor"]});
    let changed = h.admin("PATCH", &path(&user), given).await.ok().clone();
    assert_eq!(changed["roles"], json!(["admin", "editor"]));
    // At once, with the token it had: the role is read from the user, not from the token.
    let listed = h.as_user(token, "GET", "/admin/users?per_page=1", Value::Null).await;
    assert_eq!(listed.ok()["users"].as_array().unwrap().len(), 1);
    assert_eq!(
        h.as_user(token, "GET", &path(&other), Value::Null).await.ok()["id"],
        other.id
    );
    let identities = format!("{}/identities", path(&other));
    h.as_user(token, "GET", &identities, Value::Null).await.ok();
    // Its next token says so, as RFC 9068 section 2.2.3.1 and RFC 7643 section 4.1.2 have it.
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    let claims = claims_of(renewed["access_token"].as_str().unwrap());
    assert_eq!(claims["roles"], json!([{"value": "admin"}, {"value": "editor"}]));

    // A change asks a proof made again: without one, each is refused as RFC 9470 section 3 says.
    let made = json!({"email": format!("made-{}@example.test", Uuid::new_v4().simple())});
    let changes = [
        ("POST", "/admin/users".to_owned(), made.clone()),
        ("PATCH", path(&other), json!({"confirmed": true})),
        ("DELETE", path(&other), Value::Null),
        ("DELETE", format!("{}/sessions", path(&other)), Value::Null),
        ("DELETE", "/admin/sessions".to_owned(), Value::Null),
        ("DELETE", format!("{identities}/{}", Uuid::new_v4()), Value::Null),
        ("POST", "/admin/magic-links".to_owned(), json!({"email": other.email})),
    ];
    for (method, path, body) in &changes {
        let stale = h.as_user(token, method, path, body.clone()).await;
        stale.refused(401, "insufficient_user_authentication");
        let challenge = stale.headers["www-authenticate"].to_str().unwrap();
        assert!(challenge.contains("max_age=\"300\""), "{method} {path}: {challenge}");
    }
    let refused = h.reasons(|entry| entry["action"] == "admin_refused" && entry["user_id"] == user.id);
    assert_eq!(
        refused.await[..5],
        ["not_admin", "not_admin", "not_admin", "not_admin", "not_admin"]
    );
    // With one, it is made, and the audit log says which admin made it; the admin key's names none.
    h.prove_again(token, &user).await;
    let created = h.as_user(token, "POST", "/admin/users", made).await.ok().clone();
    let entry = h.audit(created["id"].as_str().unwrap()).await.remove(0);
    assert_eq!(
        (&entry["action"], &entry["by"]),
        (&json!("user_created"), &json!("admin"))
    );
    assert_eq!(entry["admin_id"], user.id);
    h.as_user(token, "PATCH", &path(&other), json!({"roles": ["editor"]}))
        .await
        .ok();
    let link = json!({"email": other.email});
    h.as_user(token, "POST", "/admin/magic-links", link).await.ok();
    let entries = h.audit(&other.id).await;
    let by = |action: &str| entries.iter().find(|entry| entry["action"] == action).unwrap().clone();
    assert_eq!(by("user_created").get("admin_id"), None);
    assert_eq!(by("user_changed")["admin_id"], user.id);
    assert_eq!(by("user_changed")["roles"], json!(["editor"]));
    assert_eq!(by("link_generated")["admin_id"], user.id);

    // No longer an admin, it is refused at once, with the same token and its fresh proof.
    h.admin("PATCH", &path(&user), json!({"roles": ["editor"]})).await.ok();
    for (method, path) in [("GET", "/admin/users".to_owned()), ("DELETE", path(&other))] {
        h.as_user(token, method, &path, Value::Null)
            .await
            .refused(403, "not_admin");
    }
    // An admin banned is none: the ban ends its sessions, and its token is no admin's.
    h.admin("PATCH", &path(&user), json!({"roles": ["admin"]})).await.ok();
    h.as_user(token, "GET", "/admin/users", Value::Null).await.ok();
    h.admin("PATCH", &path(&user), json!({"banned": true})).await.ok();
    let banned = h.as_user(token, "GET", "/admin/users", Value::Null).await;
    assert_eq!(banned.text, refusals[0].text);
    let last = h.reasons(|entry| entry["action"] == "admin_refused" && entry["user_id"] == user.id);
    assert_eq!(last.await.last().unwrap(), "session_ended");
}

/// A client of an admin's acts for it within its scope, never as an admin: its token has no role.
#[cfg(feature = "clients")]
#[tokio::test]
async fn a_client_s_token_is_never_an_admin_s() {
    use crate::common::clients::*;
    let Some((_alone, h)) = alone(|_| {}, CLIENTS).await else {
        return;
    };
    let (user, token) = admin(&h).await;
    h.as_user(&token, "GET", "/admin/users", Value::Null).await.ok();
    let body = json!({"name": "deploys", "scope": "deploy", "jwk": public(STRANGER_JWKS)});
    let made = h.admin("POST", &format!("{}/clients", path(&user)), body).await;
    let id = made.ok()["id"].as_str().unwrap().to_owned();
    let issued = by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &id), None)).await;
    let client = issued.ok()["access_token"].as_str().unwrap().to_owned();
    let claims = claims_of(&client);
    assert_eq!((&claims["sub"], claims.get("roles")), (&json!(user.id), None));
    for (method, path) in [("GET", "/admin/users".to_owned()), ("DELETE", path(&user))] {
        let refused = h.as_user(&client, method, &path, Value::Null).await;
        assert_eq!(refused.refused(403, "not_admin"), "Only an admin may do this");
    }
    let reasons = h.reasons(|entry| entry["action"] == "admin_refused" && entry["user_id"] == user.id);
    assert_eq!(reasons.await, ["client_token", "client_token"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_admin_removes_the_last_admin_and_of_two_at_once_one_stays() {
    let Some((_alone, h)) = alone(|_| {}, Methods::BOTH).await else {
        return;
    };
    let (one, token) = admin(&h).await;
    h.prove_again(&token, &one).await;
    // The last admin keeps its role, is not banned and is not deleted, by itself or by another.
    for change in [
        json!({"roles": []}),
        json!({"roles": ["editor"]}),
        json!({"banned": true}),
    ] {
        let kept = h.as_user(&token, "PATCH", &path(&one), change).await;
        assert_eq!(kept.refused(409, "last_admin"), "The last admin stays one");
    }
    let kept = h.as_user(&token, "DELETE", &path(&one), Value::Null).await;
    kept.refused(409, "last_admin");
    assert_eq!(roles_of(&h, &one).await, json!(["admin"]));
    let said = h.audited(&one.id).await;
    assert!(said.contains(&"user_change_refused:last_admin".to_owned()), "{said:?}");
    assert!(said.contains(&"user_delete_refused:last_admin".to_owned()), "{said:?}");
    // What leaves it an admin is changed.
    let more = json!({"roles": ["admin", "editor"], "banned": false});
    h.as_user(&token, "PATCH", &path(&one), more).await.ok();

    // Two admins take each other's role at once: one stays.
    let other = h.user(json!({})).await;
    let other_token = signed_in(&h, &other).await;
    for round in 0..5 {
        h.admin("PATCH", &path(&one), json!({"roles": ["admin"]})).await.ok();
        h.admin("PATCH", &path(&other), json!({"roles": ["admin"]})).await.ok();
        h.advance(61);
        h.prove_again(&token, &one).await;
        h.prove_again(&other_token, &other).await;
        let (one_path, other_path, none) = (path(&one), path(&other), json!({"roles": []}));
        let (first, second) = tokio::join!(
            h.as_user(&token, "PATCH", &other_path, none.clone()),
            h.as_user(&other_token, "PATCH", &one_path, none.clone()),
        );
        let done = [&first, &second].iter().filter(|answer| answer.status == 200).count();
        assert_eq!(done, 1, "{} {}", first.text, second.text);
        let left = [
            h.admin("GET", &path(&one), Value::Null).await,
            h.admin("GET", &path(&other), Value::Null).await,
        ];
        let admins = left
            .iter()
            .filter(|user| user.ok()["roles"] == json!(["admin"]) && user.ok()["banned"] == false);
        assert_eq!(admins.count(), 1, "round {round}");
    }

    // The admin key is held to no role: it removes the last admin.
    h.admin("PATCH", &path(&other), json!({"roles": []})).await.ok();
    h.admin("DELETE", &path(&one), Value::Null).await;
    assert_eq!(roles_of(&h, &other).await, json!([]));
}

#[tokio::test]
async fn the_first_admin_is_the_one_the_settings_name_once_its_address_is_proved() {
    let first = format!("first-{}@example.test", Uuid::new_v4().simple());
    let named = first.to_uppercase();
    let configure = |config: &mut AuthConfig| {
        config.sign_up = true;
        config.first_admin = Some(named);
    };
    let Some((_alone, h)) = alone(configure, Methods::BOTH).await else {
        return;
    };
    let found = |email: &str| format!("/admin/users?email={email}");
    // Whoever only claims the address makes a user for it, and no admin: nothing is proved yet.
    h.ask_code(&first).await.ok();
    let listed = h.admin("GET", &found(&first), Value::Null).await.ok().clone();
    assert_eq!(listed["users"][0]["roles"], json!([]));
    assert_eq!(listed["users"][0]["confirmed_at"], Value::Null);
    // The code e-mailed to it proves it: its user is the first admin, in the store and in its token.
    let session = h.verify_code(&first, &h.code_to(&first)).await.ok().clone();
    let token = session["access_token"].as_str().unwrap();
    assert_eq!(session["user"]["roles"], json!(["admin"]));
    assert_eq!(claims_of(token)["roles"], json!([{"value": "admin"}]));
    h.as_user(token, "GET", "/admin/users", Value::Null).await.ok();
    let id = session["user"]["id"].as_str().unwrap();
    let entries = h.audit(id).await;
    let signed_in = entries.iter().find(|entry| entry["action"] == "signed_in").unwrap();
    assert_eq!(signed_in["first_admin"], true);

    // While an admin is there, the settings make no other: only an admin does.
    let later = format!("later-{}@example.test", Uuid::new_v4().simple());
    let named = later.clone();
    let other = Harness::with(BACKEND, |config| config.first_admin = Some(named), None).await;
    let other = other.unwrap();
    let user = User {
        email: later.clone(),
        ..other.user(json!({"email": later})).await
    };
    let session = other.sign_in(&user).await;
    assert_eq!(session["user"]["roles"], json!([]));
    // With none left, they do again; and an address they do not name is never one.
    h.admin("PATCH", &format!("/admin/users/{id}"), json!({"roles": []}))
        .await
        .ok();
    let unnamed = other.user(json!({})).await;
    assert_eq!(other.sign_in(&unnamed).await["user"]["roles"], json!([]));
    let session = other.sign_in(&user).await;
    assert_eq!(session["user"]["roles"], json!(["admin"]));
    assert_eq!(roles_of(&h, &unnamed).await, json!([]));
}

/// Issue 43: a provider's sign-in that makes the user of the named address makes it the first admin.
#[tokio::test]
async fn the_first_admin_signed_up_by_a_provider_is_one_from_its_first_sign_in() {
    let first = format!("first-{}@example.test", Uuid::new_v4().simple());
    let named = first.clone();
    let configure = |config: &mut AuthConfig| {
        config.sign_up = true;
        config.first_admin = Some(named);
    };
    let Some((_alone, h)) = alone(configure, provider::PROVIDERS).await else {
        return;
    };
    let session = provider::sign_in(&h, &Uuid::new_v4().to_string(), &first, true).await;
    let session = session.ok().clone();
    let token = session["access_token"].as_str().unwrap();
    assert_eq!(session["user"]["roles"], json!(["admin"]));
    assert_eq!(claims_of(token)["roles"], json!([{"value": "admin"}]));
    h.as_user(token, "GET", "/admin/users", Value::Null).await.ok();
    let id = session["user"]["id"].as_str().unwrap();
    let entries = h.audit(id).await;
    let signed_in = entries.iter().find(|entry| entry["action"] == "signed_in").unwrap();
    assert_eq!(signed_in["first_admin"], true);

    // Beside it, another address named signs up: the step that would make it one makes nothing, and
    // the sign-in made again makes the user, no admin.
    let another = format!("another-{}@example.test", Uuid::new_v4().simple());
    let named = another.clone();
    let configure = |config: &mut AuthConfig| {
        config.sign_up = true;
        config.first_admin = Some(named);
    };
    let other = Harness::with_methods(BACKEND, configure, None, provider::PROVIDERS).await;
    let other = other.unwrap();
    let session = provider::sign_in(&other, &Uuid::new_v4().to_string(), &another, true).await;
    let session = session.ok().clone();
    assert_eq!(session["user"]["roles"], json!([]));
    let id = session["user"]["id"].as_str().unwrap();
    let entries = other.audit(id).await;
    let signed_in = entries.iter().find(|entry| entry["action"] == "signed_in").unwrap();
    assert!(signed_in.get("first_admin").is_none());
}

/// OWASP ASVS 5.0, 7.4.5: an admin, by the key or signed in, sees a user's sessions and ends one, the
/// laptop's and not the phone's; signed in, it lists with its session alone and ends after a fresh
/// proof. Another user's session is no session, by whichever path, and stays.
#[tokio::test]
async fn an_admin_sees_a_user_s_sessions_and_ends_one() {
    let Some((_alone, h)) = alone(|_| {}, Methods::BOTH).await else {
        return;
    };
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let laptop = h.sign_in(&user).await;
    // Made a minute apart, so the newest is first whatever the ids.
    h.advance(60);
    let (phone, theirs) = (h.sign_in(&user).await, h.sign_in(&other).await);
    let token = |session: &Value| session["access_token"].as_str().unwrap().to_owned();
    let sid = |session: &Value| claims_of(&token(session))["sid"].as_str().unwrap().to_owned();
    let list = format!("{}/sessions", path(&user));
    let one = |user: &User, session: &str| format!("{}/sessions/{session}", path(user));

    // Not an admin: refused, the user's own sessions too.
    for (method, path) in [("GET", list.clone()), ("DELETE", one(&user, &sid(&phone)))] {
        h.as_user(&token(&laptop), method, &path, Value::Null)
            .await
            .refused(403, "not_admin");
    }

    // As `GET /session` answers them, the newest made first; none is the admin key's.
    let listed = h.admin("GET", &list, Value::Null).await.ok()["sessions"].clone();
    let ids: Vec<&Value> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|session| &session["id"])
        .collect();
    assert_eq!(ids, [&json!(sid(&phone)), &json!(sid(&laptop))]);
    let own = h.as_user(&token(&laptop), "GET", "/session", Value::Null).await;
    let mut own = own.ok()["sessions"].clone();
    own[1]["current"] = json!(false);
    assert_eq!(listed, own);

    // Another user's session, or none, is the same 404 by the wrong user's path; nothing ends.
    let refusals = [
        h.admin("DELETE", &one(&user, &sid(&theirs)), Value::Null).await,
        h.admin("DELETE", &one(&other, &sid(&laptop)), Value::Null).await,
        h.admin("DELETE", &one(&user, &Uuid::new_v4().to_string()), Value::Null)
            .await,
        h.admin("DELETE", &one(&user, "not-an-id"), Value::Null).await,
    ];
    for refusal in &refusals {
        refusal.refused(404, "session_not_found");
        assert_eq!(refusal.text, refusals[0].text);
    }
    for session in [&laptop, &phone, &theirs] {
        h.as_user(&token(session), "PATCH", "/me", json!({})).await.ok();
    }
    let nobody = format!("/admin/users/{}/sessions", Uuid::new_v4());
    h.admin("GET", &nobody, Value::Null)
        .await
        .refused(404, "user_not_found");

    // A user signed in as an admin lists with its session alone, and ends one after a fresh proof.
    let (admin_user, admin_token) = admin(&h).await;
    let seen = h.as_user(&admin_token, "GET", &list, Value::Null).await;
    assert_eq!(seen.ok()["sessions"], listed);
    let stale = h
        .as_user(&admin_token, "DELETE", &one(&user, &sid(&laptop)), Value::Null)
        .await;
    stale.refused(401, "insufficient_user_authentication");
    assert!(
        stale.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("max_age=\"300\"")
    );
    h.prove_again(&admin_token, &admin_user).await;
    let ended = h
        .as_user(&admin_token, "DELETE", &one(&user, &sid(&laptop)), Value::Null)
        .await;
    assert_eq!(ended.status, 204, "{}", ended.text);

    // The laptop's tokens are what `DELETE /session/{id}` leaves of them; the phone's stay good.
    h.as_user(&token(&laptop), "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&laptop["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    h.as_user(&token(&phone), "PATCH", "/me", json!({})).await.ok();
    h.admin("DELETE", &one(&user, &sid(&laptop)), Value::Null)
        .await
        .refused(404, "session_not_found");

    // The key ends the phone's.
    assert_eq!(
        h.admin("DELETE", &one(&user, &sid(&phone)), Value::Null).await.status,
        204
    );
    let left = h.admin("GET", &list, Value::Null).await;
    assert_eq!(left.ok()["sessions"], json!([]));
    h.as_user(&token(&theirs), "PATCH", "/me", json!({})).await.ok();

    // The audit log says which session, whose, and by whom; never a token.
    let entries = h.audit(&user.id).await;
    let ended = |session: &Value| {
        let entry = entries
            .iter()
            .find(|entry| entry["action"] == "signed_out" && entry["session_id"] == sid(session));
        entry.unwrap().clone()
    };
    assert_eq!(
        (&ended(&laptop)["by"], &ended(&laptop)["admin_id"]),
        (&json!("admin"), &json!(admin_user.id))
    );
    assert_eq!(ended(&phone)["by"], "admin");
    assert_eq!(ended(&phone).get("admin_id"), None);
    let refused = entries
        .iter()
        .filter(|entry| entry["action"] == "sign_out_refused")
        .count();
    assert!(refused >= 3, "{entries:?}");
    let written = serde_json::to_string(&entries).unwrap();
    for session in [&laptop, &phone] {
        assert!(!written.contains(&token(session)));
        assert!(!written.contains(session["refresh_token"].as_str().unwrap()));
    }
}
