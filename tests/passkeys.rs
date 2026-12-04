//! Passkeys, with a software authenticator: one added after a proof made again, listed, named and
//! removed as a way in; a sign-in that names nobody, two factors by itself; every refusal of an answer
//! the same, a replayed one, one for another origin or site, a counter gone backwards; and what none of
//! it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use aeacus::core::error::StoreError;
use aeacus::core::model::{Identity, User as Account};
use aeacus::core::ports::Mailer;
use aeacus::methods::passkeys::store::{Challenge, Found, Listed, NewPasskey, PasskeyStore, Use};
use aeacus::methods::totp::{Totp, TotpSettings};
use aeacus::store::Grant;
use aeacus::store::postgres::PgStore;
use aeacus::{PasskeySettings, Passkeys, Secret, SignInMethod, TotpKeys};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use common::leaks::{Part, Probe, Recording, Rule, Situation, check};
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;
use webauthn_authenticator_rs::AuthenticatorBackend;
use webauthn_authenticator_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RequestChallengeResponse, Url, WebauthnAuthenticator,
};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

// --- a server with passkeys --------------------------------------------------------------------------------

/// The test site: its id is `localhost`, its one origin the test server's.
fn settings() -> PasskeySettings {
    PasskeySettings::new("localhost", &[SITE])
}

fn passkeys(store: &Arc<PgStore>) -> Vec<Arc<dyn SignInMethod>> {
    vec![Arc::new(Passkeys::new(store.clone(), settings()).unwrap())]
}

const PASSKEYS: Methods = Methods {
    others: passkeys,
    ..Methods::BOTH
};

/// With a second step every user must have.
const REQUIRED: Methods = Methods {
    others: passkeys,
    second: |store| {
        let settings = TotpSettings {
            required: true,
            ..TotpSettings::new("Test App")
        };
        Some(Arc::new(
            Totp::new(
                store.clone(),
                TotpKeys::new(vec![("test".to_owned(), Secret::new([7; 32]))]).unwrap(),
                settings,
            )
            .unwrap(),
        ))
    },
    ..Methods::BOTH
};

/// The one refusal of an answer.
const REFUSED: &str = "passkey_invalid";

// --- a device ----------------------------------------------------------------------------------------------

/// A software authenticator that says it verified its user, as a device's fingerprint or PIN would.
fn device() -> SoftPasskey {
    SoftPasskey::new(true)
}

fn site() -> Url {
    Url::parse(SITE).unwrap()
}

/// A passkey on a device: its credential's id, and the user handle it keeps.
struct Key {
    id: Vec<u8>,
    user: Uuid,
}

// --- what the tests share --------------------------------------------------------------------------------

/// The same from a user signed in: the user proving itself again, by an admin's link.
async fn again(h: &Harness, user: &User, token: &str) {
    h.advance(61);
    let link = h.generate(user).await;
    let body = json!({"token": link["token"]});
    h.as_user(token, "POST", "/magic-link/verify", body).await.ok();
}

/// A user signed in who has just proved itself again: its access token.
async fn fresh(h: &Harness, user: &User) -> String {
    h.advance(61);
    let session = h.sign_in(user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    again(h, user, &token).await;
    token
}

/// A registration's challenge, as the device is given it: the soft authenticator keeps no credential, so
/// it is told a server-side one will do (a browser would be given what the server answered).
async fn to_register(h: &Harness, token: &str) -> (Value, CreationChallengeResponse) {
    let asked = h.as_user(token, "POST", "/passkeys/register", json!({})).await;
    assert!(asked.not_stored());
    let asked = asked.ok().clone();
    let mut options = asked["options"].clone();
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    assert_eq!(selection["userVerification"], "required");
    selection["requireResidentKey"] = false.into();
    (asked["challenge_id"].clone(), serde_json::from_value(options).unwrap())
}

/// A passkey made on the device for the user signed in, and the server's answer to it.
async fn add(h: &Harness, user: &User, token: &str, device: &mut SoftPasskey, name: &str) -> (Answer, Key) {
    let (id, options) = to_register(h, token).await;
    let made = device.do_registration(site(), options).unwrap();
    let key = Key {
        id: made.raw_id.clone(),
        user: user.id.parse().unwrap(),
    };
    let body = json!({"challenge_id": id, "credential": made, "name": name});
    (h.as_user(token, "POST", "/passkeys", body).await, key)
}

/// A sign-in's challenge, asked by anyone: its id, and the options for the device.
async fn ask(h: &Harness) -> (Value, Value) {
    let asked = h.call("POST", "/passkeys/challenge", json!({})).await;
    assert!(asked.not_stored());
    let asked = asked.ok().clone();
    (asked["challenge_id"].clone(), asked["options"].clone())
}

/// The device's answer, made at an origin. A discoverable credential is found by the device itself and
/// answers with the user handle it keeps; the soft authenticator is told which, and given it.
fn answer_at(device: &mut SoftPasskey, options: &Value, key: &Key, origin: &str) -> PublicKeyCredential {
    let mut options = options.clone();
    assert_eq!(options["publicKey"]["allowCredentials"], json!([]));
    options["publicKey"]["allowCredentials"] = json!([{"type": "public-key", "id": URL_SAFE_NO_PAD.encode(&key.id)}]);
    let options: RequestChallengeResponse = serde_json::from_value(options).unwrap();
    let mut answer = device.do_authentication(Url::parse(origin).unwrap(), options).unwrap();
    answer.response.user_handle = Some(key.user.as_bytes().to_vec());
    answer
}

fn answer(device: &mut SoftPasskey, options: &Value, key: &Key) -> PublicKeyCredential {
    answer_at(device, options, key, SITE)
}

async fn verify(h: &Harness, id: &Value, answer: &PublicKeyCredential) -> Answer {
    let body = json!({"challenge_id": id, "credential": answer});
    h.call("POST", "/passkeys/verify", body).await
}

/// A sign-in with the passkey, start to end.
async fn sign_in_with(h: &Harness, device: &mut SoftPasskey, key: &Key) -> Answer {
    let (id, options) = ask(h).await;
    let made = answer(device, &options, key);
    verify(h, &id, &made).await
}

async fn sign_count(h: &Harness, key: &Key) -> i64 {
    sqlx::query_scalar(
        "SELECT sign_count FROM passkeys JOIN identities ON identities.id = identity_id WHERE subject = $1",
    )
    .bind(URL_SAFE_NO_PAD.encode(&key.id))
    .fetch_one(&h.pool)
    .await
    .unwrap()
}

fn notices(h: &Harness, email: &str) -> Vec<String> {
    let sent = h.outbox.sent.lock().unwrap();
    let notices = sent
        .iter()
        .filter(|message| message.to == email && message.subject == NOTICE_SUBJECT);
    notices.map(|message| message.html.expose().clone()).collect()
}

// --- adding one, and signing in ------------------------------------------------------------------------------

#[tokio::test]
async fn a_passkey_is_added_after_a_proof_made_again_and_signs_in_naming_nobody() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(settings["methods"]["passkeys"], json!({"lifetime": 300}));
    let user = h.user(json!({})).await;

    // Only for a user signed in who has just proved itself again (RFC 9470 section 3).
    h.call("POST", "/passkeys/register", json!({}))
        .await
        .refused(401, "token_missing");
    h.advance(61);
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    let stale = h.as_user(&token, "POST", "/passkeys/register", json!({})).await;
    stale.refused(401, "insufficient_user_authentication");
    assert!(stale.headers.contains_key("www-authenticate"));
    again(&h, &user, &token).await;

    let mut device = device();
    let (added, key) = add(&h, &user, &token, &mut device, "  Laptop ").await;
    let added = added.ok().clone();
    assert_eq!(added["name"], "Laptop");
    let listed = h.as_user(&token, "GET", "/passkeys", json!({})).await.ok().clone();
    assert_eq!(listed, json!({"passkeys": [added.clone()]}));
    let ways = h.as_user(&token, "GET", "/me/identities", json!({})).await.ok().clone();
    let way = &ways["identities"][1];
    assert_eq!(
        (&way["id"], &way["kind"], way["subject"].as_str().unwrap()),
        (
            &added["id"],
            &json!("passkeys"),
            URL_SAFE_NO_PAD.encode(&key.id).as_str()
        )
    );
    assert_eq!(notices(&h, &user.email), ["passkeys added"]);
    assert_eq!(sign_count(&h, &key).await, 0);

    // A sign-in names nobody: the challenge is anyone's, and the answer says whose.
    let (id, options) = ask(&h).await;
    assert_eq!(options["publicKey"]["userVerification"], "required");
    assert_eq!(options["publicKey"]["rpId"], "localhost");
    assert!(options.get("mediation").is_none());
    let made = answer(&mut device, &options, &key);
    let signed_in = verify(&h, &id, &made).await;
    assert!(signed_in.not_stored());
    let signed_in = signed_in.ok().clone();
    assert_eq!(signed_in["user"]["id"], user.id.as_str());
    let claims = claims_of(signed_in["access_token"].as_str().unwrap());
    // OpenID Connect EAP ACR Values 1.0 section 3's `pop`, and two factors in one: the class of a
    // second step.
    assert_eq!(claims["amr"], json!(["pop"]));
    assert_eq!(claims["acr"], format!("{ISSUER}/acr/second-step"));
    assert_eq!(sign_count(&h, &key).await, 1);
    assert_eq!(
        h.told(&user.id).await,
        [
            "identity_add_refused:insufficient_user_authentication",
            "identity_added",
            "link_generated",
            "link_generated",
            "proved_again",
            "signed_in",
            "signed_in"
        ]
    );
    let entries = h.audit(&user.id).await;
    let last = entries.last().unwrap();
    assert_eq!(
        (&last["action"], &last["method"]),
        (&json!("signed_in"), &json!("passkeys"))
    );
}

#[tokio::test]
async fn a_passkey_is_two_factors_and_asks_no_second_step() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = device();
    let (added, key) = add(&h, &user, &token, &mut device, "Phone").await;
    added.ok();

    // The same users, where every one must have a second step: a link's sign-in leaves a ticket, a
    // passkey's is the session.
    let required = harness!(|_| {}, None, REQUIRED);
    required.advance(61);
    let link = required.sign_in(&user).await;
    assert_eq!(link["enroll"], true, "{link}");
    let signed_in = sign_in_with(&required, &mut device, &key).await;
    assert!(signed_in.ok().get("access_token").is_some());
}

#[tokio::test]
async fn a_passkey_proves_its_user_again_and_no_other() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = device();
    let key = add(&h, &user, &token, &mut device, "Phone").await.1;

    // A session opened by a link, proved again by the passkey: a step, no new session.
    h.advance(400);
    let link = h.sign_in(&user).await;
    let token = link["access_token"].as_str().unwrap();
    let ways = h.as_user(token, "GET", "/me/identities", json!({})).await.ok().clone();
    let email = ways["identities"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("/me/identities/{email}");
    let stale = h.as_user(token, "DELETE", &path, json!({})).await;
    stale.refused(401, "insufficient_user_authentication");
    let (id, options) = ask(&h).await;
    let made = answer(&mut device, &options, &key);
    let bearer = format!("Bearer {token}");
    let body = json!({"challenge_id": id, "credential": made}).to_string();
    let proved = h
        .send("POST", "/passkeys/verify", &[("authorization", &bearer)], Some(&body))
        .await;
    assert!(proved.ok().get("auth_time").is_some());
    // Fresh now: the address is removed, and the passkey is the user's last way in.
    assert_eq!(h.as_user(token, "DELETE", &path, json!({})).await.status, 204);

    // Another user's token with this passkey's answer: not the caller's proof.
    let other = h.user(json!({})).await;
    h.advance(61);
    let theirs = h.sign_in(&other).await;
    let theirs = format!("Bearer {}", theirs["access_token"].as_str().unwrap());
    let (id, options) = ask(&h).await;
    let made = answer(&mut device, &options, &key);
    let body = json!({"challenge_id": id, "credential": made}).to_string();
    let refused = h
        .send("POST", "/passkeys/verify", &[("authorization", &theirs)], Some(&body))
        .await;
    refused.refused(403, "other_user");
}

#[tokio::test]
async fn a_passkey_is_named_and_removed_as_a_way_in_never_the_last() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = device();
    let (added, key) = add(&h, &user, &token, &mut device, "Phone").await;
    let id = added.ok()["id"].as_str().unwrap().to_owned();

    let path = format!("/passkeys/{id}");
    let renamed = h.as_user(&token, "PATCH", &path, json!({"name": "Old phone"})).await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);
    let listed = h.as_user(&token, "GET", "/passkeys", json!({})).await.ok().clone();
    assert_eq!(listed["passkeys"][0]["name"], "Old phone");
    h.as_user(&token, "PATCH", &path, json!({"name": ""}))
        .await
        .refused(400, "invalid_request");
    let nobody_s = "/passkeys/00000000-0000-4000-8000-000000000001";
    h.as_user(&token, "PATCH", nobody_s, json!({"name": "Mine"}))
        .await
        .refused(404, "identity_not_found");
    // Another user's is no passkey of the caller's.
    let other = h.user(json!({})).await;
    let theirs = fresh(&h, &other).await;
    h.as_user(&theirs, "PATCH", &path, json!({"name": "Mine"}))
        .await
        .refused(404, "identity_not_found");

    // The address removed, the passkey is the last way in and stays.
    let ways = h.as_user(&token, "GET", "/me/identities", json!({})).await.ok().clone();
    let email = ways["identities"][0]["id"].as_str().unwrap().to_owned();
    again(&h, &user, &token).await;
    let removed = h
        .as_user(&token, "DELETE", &format!("/me/identities/{email}"), json!({}))
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    h.as_user(&token, "DELETE", &format!("/me/identities/{id}"), json!({}))
        .await
        .refused(409, "last_identity");

    // With a second passkey, the first is removed, and signs in no more.
    let (second, second_key) = add(&h, &user, &token, &mut device, "Laptop").await;
    second.ok();
    let gone = h
        .as_user(&token, "DELETE", &format!("/me/identities/{id}"), json!({}))
        .await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    let listed = h.as_user(&token, "GET", "/passkeys", json!({})).await.ok().clone();
    assert_eq!(listed["passkeys"].as_array().unwrap().len(), 1);
    sign_in_with(&h, &mut device, &key).await.refused(401, REFUSED);
    sign_in_with(&h, &mut device, &second_key).await.ok();
    assert_eq!(
        notices(&h, &user.email),
        ["passkeys added", "email removed", "passkeys added", "passkeys removed"]
    );
    let told = h.told(&user.id).await;
    for said in [
        "passkey_renamed",
        "passkey_rename_refused:identity_not_found",
        "identity_remove_refused:last_identity",
        "identity_removed",
    ] {
        assert!(told.iter().any(|entry| entry == said), "{said}: {told:?}");
    }
}

// --- what is refused ------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_refusal_of_a_sign_in_is_the_same_to_the_byte() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = device();
    let key = add(&h, &user, &token, &mut device, "Phone").await.1;
    let mut refusals = Vec::new();
    let mut refuse = |answer: Answer| {
        answer.refused(401, REFUSED);
        assert!(answer.not_stored());
        refusals.push(answer.text);
    };

    // A counter gone backwards: two answers made, the later one sent first.
    let (early_id, early) = ask(&h).await;
    let (late_id, late) = ask(&h).await;
    let early = answer(&mut device, &early, &key);
    let late = answer(&mut device, &late, &key);
    verify(&h, &late_id, &late).await.ok();
    refuse(verify(&h, &early_id, &early).await);
    // The same answer again: its challenge is used up.
    refuse(verify(&h, &late_id, &late).await);

    // Made at another origin.
    let (id, options) = ask(&h).await;
    refuse(
        verify(
            &h,
            &id,
            &answer_at(&mut device, &options, &key, "http://localhost:9999"),
        )
        .await,
    );

    // For another site's id, past the browser's own check of it.
    let (id, options) = ask(&h).await;
    let mut options = options.clone();
    options["publicKey"]["allowCredentials"] = json!([{"type": "public-key", "id": URL_SAFE_NO_PAD.encode(&key.id)}]);
    options["publicKey"]["rpId"] = "example.test".into();
    let options: RequestChallengeResponse = serde_json::from_value(options).unwrap();
    let mut made = device.perform_auth(site(), options.public_key, 60_000).unwrap();
    made.response.user_handle = Some(key.user.as_bytes().to_vec());
    refuse(verify(&h, &id, &made).await);

    // Its signature changed.
    let (id, options) = ask(&h).await;
    let mut made = answer(&mut device, &options, &key);
    let last = made.response.signature.len() - 1;
    made.response.signature[last] ^= 1;
    refuse(verify(&h, &id, &made).await);

    // The user not verified by the device, only present.
    let (id, options) = ask(&h).await;
    let mut options = options.clone();
    options["publicKey"]["userVerification"] = "discouraged".into();
    refuse(verify(&h, &id, &answer(&mut device, &options, &key)).await);

    // Naming another user than the passkey's.
    let (id, options) = ask(&h).await;
    let mut made = answer(&mut device, &options, &key);
    made.response.user_handle = Some(Uuid::new_v4().as_bytes().to_vec());
    refuse(verify(&h, &id, &made).await);

    // After its challenge ran out.
    let (id, options) = ask(&h).await;
    let made = answer(&mut device, &options, &key);
    h.advance(301);
    refuse(verify(&h, &id, &made).await);

    // A credential nobody has, and a challenge nobody was given.
    let (id, options) = ask(&h).await;
    let mut made = answer(&mut device, &options, &key);
    made.raw_id = vec![9; 16];
    made.id = URL_SAFE_NO_PAD.encode(&made.raw_id);
    refuse(verify(&h, &id, &made).await);
    let (_, options) = ask(&h).await;
    refuse(verify(&h, &json!(Uuid::new_v4()), &answer(&mut device, &options, &key)).await);

    assert_eq!(refusals.len(), 10);
    assert!(refusals.iter().all(|text| text == &refusals[0]), "{refusals:?}");
    // The passkey still signs in, and the audit log says why each was refused.
    sign_in_with(&h, &mut device, &key).await.ok();
    let told = h.told(&user.id).await;
    for reason in [
        "counter_backwards",
        "no_challenge",
        "wrong_origin",
        "wrong_rp_id",
        "bad_signature",
        "user_not_verified",
        "other_user_handle",
        "expired",
    ] {
        let said = format!("sign_in_refused:{reason}");
        assert!(told.contains(&said), "{said}: {told:?}");
    }
    // The answer for a credential nobody has names nobody.
    assert!(
        !told.iter().any(|said| said.ends_with("unknown_credential")),
        "{told:?}"
    );
}

#[tokio::test]
async fn a_registration_s_answer_is_good_once_for_its_user_and_its_origin() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = device();

    // Sent twice: the challenge is used up by the first.
    let (id, options) = to_register(&h, &token).await;
    let made = device.do_registration(site(), options).unwrap();
    let body = json!({"challenge_id": id, "credential": made, "name": "Phone"});
    h.as_user(&token, "POST", "/passkeys", body.clone()).await.ok();
    h.as_user(&token, "POST", "/passkeys", body).await.refused(401, REFUSED);

    // Another user's challenge is none of the caller's.
    let other = h.user(json!({})).await;
    let theirs = fresh(&h, &other).await;
    let (id, options) = to_register(&h, &token).await;
    let made = device.do_registration(site(), options).unwrap();
    let body = json!({"challenge_id": id, "credential": made, "name": "Phone"});
    h.as_user(&theirs, "POST", "/passkeys", body)
        .await
        .refused(401, REFUSED);

    // Made at another origin.
    let (id, options) = to_register(&h, &token).await;
    let made = device
        .do_registration(Url::parse("http://localhost:9999").unwrap(), options)
        .unwrap();
    let body = json!({"challenge_id": id, "credential": made, "name": "Phone"});
    h.as_user(&token, "POST", "/passkeys", body).await.refused(401, REFUSED);

    // Run out, and the proof made again gone stale meanwhile.
    let (id, options) = to_register(&h, &token).await;
    let made = device.do_registration(site(), options).unwrap();
    h.advance(301);
    let body = json!({"challenge_id": id, "credential": made, "name": "Phone"});
    h.as_user(&token, "POST", "/passkeys", body.clone())
        .await
        .refused(401, "insufficient_user_authentication");
    again(&h, &user, &token).await;
    h.as_user(&token, "POST", "/passkeys", body).await.refused(401, REFUSED);

    let told = h.told(&user.id).await;
    for said in [
        "identity_added",
        "identity_add_refused:no_challenge",
        "identity_add_refused:wrong_origin",
        "identity_add_refused:insufficient_user_authentication",
        "identity_add_refused:expired",
    ] {
        assert!(told.iter().any(|entry| entry == said), "{said}: {told:?}");
    }
    let listed = h.as_user(&token, "GET", "/passkeys", json!({})).await.ok().clone();
    assert_eq!(listed["passkeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_challenge_that_ran_out_is_deleted() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let (id, _) = ask(&h).await;
    let count = || async {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM passkey_challenges WHERE id = $1::text::uuid")
            .bind(id.as_str().unwrap())
            .fetch_one(&h.pool)
            .await
            .unwrap();
        count
    };
    h.service.delete_expired(Duration::hours(1)).await.unwrap();
    assert_eq!(count().await, 1);
    // Aged rather than the clock moved: the tests share a database.
    sqlx::query("UPDATE passkey_challenges SET created_at = created_at - interval '2 days' WHERE id = $1::text::uuid")
        .bind(id.as_str().unwrap())
        .execute(&h.pool)
        .await
        .unwrap();
    let deleted = h.service.delete_expired(Duration::hours(1)).await.unwrap();
    assert!(deleted.methods["passkeys"] >= 1, "{deleted:?}");
    assert_eq!(count().await, 0);
}

// --- what none of it tells ------------------------------------------------------------------------------------

#[async_trait]
impl PasskeyStore for Recording {
    async fn save_challenge(
        &self,
        id: Uuid,
        user_id: Option<Uuid>,
        state: &Value,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.note("save_challenge");
        self.inner.save_challenge(id, user_id, state, now).await
    }

    async fn challenge(&self, id: Uuid) -> Result<Option<Challenge>, StoreError> {
        self.note("challenge");
        self.inner.challenge(id).await
    }

    async fn take_challenge(&self, id: Uuid, user_id: Uuid) -> Result<Option<Challenge>, StoreError> {
        self.note("take_challenge");
        self.inner.take_challenge(id, user_id).await
    }

    async fn passkey(&self, credential_id: &str) -> Result<Option<Found>, StoreError> {
        self.note("passkey");
        self.inner.passkey(credential_id).await
    }

    async fn passkeys(&self, user_id: Uuid) -> Result<Vec<Listed>, StoreError> {
        self.note("passkeys");
        self.inner.passkeys(user_id).await
    }

    async fn add_passkey(
        &self,
        user_id: Uuid,
        new: &NewPasskey,
        now: DateTime<Utc>,
    ) -> Result<Option<Identity>, StoreError> {
        self.note("add_passkey");
        self.inner.add_passkey(user_id, new, now).await
    }

    async fn rename_passkey(&self, user_id: Uuid, id: Uuid, name: &str) -> Result<bool, StoreError> {
        self.note("rename_passkey");
        self.inner.rename_passkey(user_id, id, name).await
    }

    async fn redeem(&self, used: Use, grant: Grant, now: DateTime<Utc>) -> Result<Option<Account>, StoreError> {
        self.note("redeem");
        PasskeyStore::redeem(&self.inner, used, grant, now).await
    }

    async fn delete_expired_challenges(&self, made_before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError> {
        self.note("delete_expired_challenges");
        self.inner.delete_expired_challenges(made_before, limit).await
    }
}

/// The challenge every situation's probe answers, made afresh in each.
const CHALLENGE: &str = "00000000-0000-4000-8000-00000000000c";
/// The credential every probe answers with: three zero bytes. The address's user has a passkey of
/// that id in each situation that has a user, and the answer must be refused the same.
const CREDENTIAL: &str = "AAAA";

/// Passkeys' part of the harness: their routes, probed by whoever holds no token, the sign-in's with an
/// answer for a challenge that exists and a credential the address's user has in some situations and
/// nobody has in the other.
struct PasskeysPart;

#[async_trait]
impl Part for PasskeysPart {
    fn method(&self, store: &Arc<Recording>, _: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        Arc::new(Passkeys::new(store.clone(), settings()).unwrap())
    }

    fn probes(&self, _: &str) -> Vec<Probe> {
        let credential = json!({"id": CREDENTIAL, "rawId": CREDENTIAL, "type": "public-key", "response":
            {"authenticatorData": "AAAA", "clientDataJSON": "AAAA", "signature": "AAAA", "userHandle": null}});
        let answer = json!({"challenge_id": CHALLENGE, "credential": credential});
        vec![
            Probe::new(Rule::Challenge("save_challenge"), "POST", "/passkeys/challenge", None)
                .varying(&["/challenge_id", "/options/publicKey/challenge"]),
            Probe::new(Rule::Proof, "POST", "/passkeys/verify", Some(answer)),
            Probe::new(Rule::Bearer, "POST", "/passkeys/register", None),
            Probe::new(Rule::Bearer, "GET", "/passkeys", None),
            Probe::new(Rule::Bearer, "POST", "/passkeys", Some(json!({}))),
            Probe::new(Rule::Bearer, "PATCH", "/passkeys/{id}", Some(json!({"name": "Phone"})))
                .at("/passkeys/00000000-0000-4000-8000-000000000001"),
        ]
    }

    async fn prepare(&self, _: Situation, user: Option<&Account>, store: &PgStore) {
        // A sign-in's challenge, made as the route makes one, then given the probe's id.
        let method = Passkeys::new(Arc::new(store.clone()), settings()).unwrap();
        let made = method.challenge(Utc::now()).await.unwrap();
        let made = made["challenge_id"].as_str().unwrap();
        let pool = aeacus::store::postgres::connect(database_url().unwrap(), 1)
            .await
            .unwrap();
        let moved = format!(
            "DELETE FROM passkey_challenges WHERE id = '{CHALLENGE}'; \
             UPDATE passkey_challenges SET id = '{CHALLENGE}' WHERE id = '{made}'"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(moved)).execute(&pool).await.unwrap();
        let Some(user) = user else { return };
        let record = json!({"cred": {
            "cred_id": CREDENTIAL,
            "cred": {"type_": "ES256", "key": {"EC_EC2": {"curve": "SECP256R1",
                "x": [194, 126, 127, 109, 252, 23, 131, 21, 252, 6, 223, 99, 44, 254, 140, 27, 230, 17, 94, 5, 133,
                    28, 104, 41, 144, 69, 171, 149, 161, 26, 200, 243],
                "y": [143, 123, 183, 156, 24, 178, 21, 248, 117, 159, 162, 69, 171, 52, 188, 252, 26, 59, 6, 47, 103,
                    92, 19, 58, 117, 103, 249, 0, 219, 8, 95, 196]}}},
            "counter": 0, "transports": null, "user_verified": true, "backup_eligible": false,
            "backup_state": false, "registration_policy": "required", "extensions": {},
            "attestation": {"data": "None", "metadata": "None"}, "attestation_format": "none"
        }});
        let new = NewPasskey {
            credential_id: CREDENTIAL.to_owned(),
            credential: record,
            sign_count: 0,
            name: "Phone".to_owned(),
        };
        assert!(store.add_passkey(user.id, &new, Utc::now()).await.unwrap().is_some());
    }
}

/// Nobody learns from a passkey's routes whether an address has a user, or whether a credential is
/// anyone's.
#[tokio::test]
async fn no_route_of_passkeys_tells_who_has_an_account() {
    if database_url().is_none() {
        return;
    }
    if let Err(failures) = check(&[&PasskeysPart]).await {
        panic!("{failures}");
    }
}
