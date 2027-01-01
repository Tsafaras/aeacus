//! Passkeys, with a software authenticator: one added after a proof made again, listed, named and
//! removed as a way in; a sign-in that names nobody, two factors by itself; every refusal of an answer
//! the same, a replayed one, one for another origin or site, a counter gone backwards; and what none of
//! it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::Arc;

use crate::common::leaks::{Part, Probe, Recording, Rule, Situation, check};
use crate::common::*;
use aeacus::core::model::User as Account;
use aeacus::core::ports::Mailer;
use aeacus::methods::passkeys::store::{NewPasskey, PasskeyStore};
use aeacus::methods::totp::{Totp, TotpSettings};
use aeacus::{PasskeySettings, Passkeys, Secret, SignInMethod, TotpKeys};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use rcgen::{KeyPair, PublicKeyData as _, SignatureAlgorithm, SigningKey as _};
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use webauthn_authenticator_rs::AuthenticatorBackend;
use webauthn_authenticator_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RequestChallengeResponse, Url, WebauthnAuthenticator,
};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

// --- a server with passkeys --------------------------------------------------------------------------------

/// The test site: its id is `localhost`, its one origin the test server's.
fn settings() -> PasskeySettings {
    PasskeySettings::new("localhost", &[SITE])
}

fn passkeys(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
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

/// With one page of another origin that may frame a sign-in.
const FRAMED: Methods = Methods {
    others: |store| {
        let settings = PasskeySettings {
            framed_by: vec![PARTNER.to_owned()],
            ..settings()
        };
        vec![Arc::new(Passkeys::new(store.clone(), settings).unwrap())]
    },
    ..Methods::BOTH
};
const PARTNER: &str = "https://partner.example.test";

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

// --- a device made by hand ---------------------------------------------------------------------------------

/// A device made by hand, for what the soft authenticator can't do: a key of another algorithm than ES256,
/// the backup flags, and what its browser says of the page it is on (section 5.8.1).
struct ByHand {
    key: KeyPair,
    page: Value,
    id: Vec<u8>,
    user: Uuid,
    count: u32,
}

/// The flags of the authenticator data (section 6.1): the user present and verified, as here always; a
/// passkey that may be backed up, and one that is; and a registration's, with its credential.
const USER: u8 = 0b0000_0101;
const ELIGIBLE: u8 = 0b0000_1000;
const BACKED_UP: u8 = 0b0001_0000;
const CREATED: u8 = 0b0100_0000;

impl ByHand {
    fn new(algorithm: &'static SignatureAlgorithm, user: &User) -> Self {
        Self {
            key: KeyPair::generate_for(algorithm).unwrap(),
            page: json!({"crossOrigin": false}),
            id: Uuid::new_v4().as_bytes().to_vec(),
            user: user.id.parse().unwrap(),
            count: 0,
        }
    }

    /// The public key as a COSE key (RFC 9053 section 7.1.1, RFC 8230 section 4).
    fn public_key(&self) -> Vec<u8> {
        let key = self.key.der_bytes();
        // An uncompressed point: a byte that says so, x and y.
        let point = |head: &[u8], half: u8| {
            let (x, y) = key[1..].split_at(half.into());
            [head, &[0x21, 0x58, half], x, &[0x22, 0x58, half], y].concat()
        };
        match key.len() {
            65 => point(&[0xa5, 1, 2, 3, 0x26, 0x20, 1], 32),
            97 => point(&[0xa5, 1, 2, 3, 0x38, 34, 0x20, 2], 48),
            // An RSAPublicKey (RFC 8017 appendix A.1.1): the modulus after nine bytes, then 65537.
            _ => {
                let head = [0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0];
                [&head[..], &key[9..265], &[0x21, 0x43, 1, 0, 1]].concat()
            }
        }
    }

    /// The authenticator data (section 6.1), without a credential.
    fn data(&self, flags: u8) -> Vec<u8> {
        [&Sha256::digest("localhost")[..], &[flags], &self.count.to_be_bytes()].concat()
    }

    /// The answer to a challenge, with what the authenticator says.
    fn says(&self, kind: &str, options: &Value, said: impl FnOnce(&[u8]) -> Value) -> Value {
        let mut client = self.page.clone();
        client["type"] = kind.into();
        client["challenge"] = options["publicKey"]["challenge"].clone();
        client["origin"] = SITE.into();
        let client = client.to_string();
        let mut response = said(client.as_bytes());
        response["clientDataJSON"] = URL_SAFE_NO_PAD.encode(client).into();
        let id = URL_SAFE_NO_PAD.encode(&self.id);
        json!({"id": id, "rawId": id, "type": "public-key", "response": response})
    }

    /// A registration's answer, with no attestation (section 8.7).
    fn made(&self, options: &Value, backup: u8) -> Value {
        let length = |bytes: &[u8]| u16::try_from(bytes.len()).unwrap().to_be_bytes();
        let id = [&[0; 16][..], &length(&self.id), &self.id].concat();
        let data = [self.data(USER | CREATED | backup), id, self.public_key()].concat();
        let head = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59";
        let object = [&head[..], &length(&data), &data].concat();
        self.says(
            "webauthn.create",
            options,
            |_| json!({"attestationObject": URL_SAFE_NO_PAD.encode(object)}),
        )
    }

    /// A sign-in's answer.
    fn answer(&mut self, options: &Value, backup: u8) -> Value {
        self.count += 1;
        let data = self.data(USER | backup);
        self.says("webauthn.get", options, |client| {
            let signed = [&data[..], &Sha256::digest(client)].concat();
            json!({"authenticatorData": URL_SAFE_NO_PAD.encode(&data), "userHandle": URL_SAFE_NO_PAD.encode(self.user),
                "signature": URL_SAFE_NO_PAD.encode(self.key.sign(&signed).unwrap())})
        })
    }

    /// Adds its passkey to its user, signed in with the token.
    async fn add(&self, h: &Harness, token: &str, backup: u8) -> Answer {
        let asked = h
            .as_user(token, "POST", "/passkeys/register", json!({}))
            .await
            .ok()
            .clone();
        let made = self.made(&asked["options"], backup);
        let body = json!({"challenge_id": asked["challenge_id"], "credential": made, "name": "By hand"});
        h.as_user(token, "POST", "/passkeys", body).await
    }

    /// A sign-in with it, its answer changed before it is sent.
    async fn sign_in(&mut self, h: &Harness, backup: u8, change: impl FnOnce(&mut Value)) -> Answer {
        let (id, options) = ask(h).await;
        let mut answer = self.answer(&options, backup);
        change(&mut answer);
        let body = json!({"challenge_id": id, "credential": answer});
        h.call("POST", "/passkeys/verify", body).await
    }
}

/// The signature of an answer changed in its last bit: as well formed as before, and wrong.
fn forge(answer: &mut Value) {
    let signature = answer["response"]["signature"].as_str().unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    *signature.last_mut().unwrap() ^= 1;
    answer["response"]["signature"] = URL_SAFE_NO_PAD.encode(signature).into();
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

/// What is kept of the passkey of a credential's id.
async fn kept(h: &Harness, column: &str, id: &[u8]) -> Value {
    let way =
        h.db.the_cell("identities", "id", "subject", &URL_SAFE_NO_PAD.encode(id))
            .await;
    h.db.the_cell("passkeys", column, "identity_id", way.as_str().unwrap())
        .await
}

async fn sign_count(h: &Harness, key: &Key) -> i64 {
    kept(h, "sign_count", &key.id).await.as_i64().unwrap()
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

/// A passkey of each algorithm that is offered, synced or not. One whose answer says otherwise than its
/// registration whether it may be backed up is refused (section 7.2 step 19), but not before its signature
/// is checked: nothing kept is told to who can't sign.
#[tokio::test]
async fn a_passkey_of_each_algorithm_signs_in_and_its_eligibility_for_backup_never_changes() {
    let h = harness!(|_| {}, None, PASSKEYS);
    const SYNCED: u8 = ELIGIBLE | BACKED_UP;
    for algorithm in [&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P384_SHA384, &PKCS_RSA_SHA256] {
        for (backup, changed) in [(0, SYNCED), (SYNCED, 0)] {
            let user = h.user(json!({})).await;
            let token = fresh(&h, &user).await;
            let mut device = ByHand::new(algorithm, &user);
            device.add(&h, &token, backup).await.ok();
            device.sign_in(&h, backup, |_| {}).await.ok();

            device.sign_in(&h, backup, forge).await.refused(401, REFUSED);
            device.sign_in(&h, changed, forge).await.refused(401, REFUSED);
            device.sign_in(&h, changed, |_| {}).await.refused(401, REFUSED);
            let entries = h.audit(&user.id).await;
            let reasons: Vec<&str> = entries.iter().filter_map(|entry| entry["reason"].as_str()).collect();
            assert_eq!(
                reasons,
                ["bad_signature", "bad_signature", "invalid_answer"],
                "{algorithm:?} {backup}"
            );

            // It still signs in, and what is kept is what its answers said: backed up no more, if it was.
            let state = |kept: &Value| {
                let flag = |name: &str| kept["cred"][name].as_bool().unwrap();
                (
                    flag("backup_eligible"),
                    flag("backup_state"),
                    kept["cred"]["counter"].as_u64().unwrap(),
                )
            };
            device.sign_in(&h, backup, |_| {}).await.ok();
            let synced = backup == SYNCED;
            assert_eq!(state(&kept(&h, "credential", &device.id).await), (synced, synced, 5));
            device.sign_in(&h, backup & ELIGIBLE, |_| {}).await.ok();
            assert_eq!(state(&kept(&h, "credential", &device.id).await), (synced, false, 6));
        }
    }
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

/// A sign-in is taken in a frame of another origin's only if the host named the origin of the outermost page
/// (section 7.2 steps 13 and 14); a registration in none (section 7.1 steps 10 and 11).
#[tokio::test]
async fn a_sign_in_may_be_framed_by_a_page_named_and_a_registration_by_none() {
    let framed = harness!(|_| {}, None, FRAMED);
    let user = framed.user(json!({})).await;
    let token = fresh(&framed, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    let named = json!({"crossOrigin": true, "topOrigin": PARTNER});
    let others = [
        json!({"crossOrigin": true, "topOrigin": "https://other.example.test"}),
        json!({"crossOrigin": true, "topOrigin": format!("{PARTNER}:8443")}),
        json!({"topOrigin": "https://other.example.test"}),
        // A browser that does not say whose the page is.
        json!({"crossOrigin": true}),
    ];

    for page in others.iter().chain([&named, &json!({"topOrigin": PARTNER})]) {
        device.page = page.clone();
        device.add(&framed, &token, 0).await.refused(401, REFUSED);
    }
    device.page = json!({"crossOrigin": false});
    device.add(&framed, &token, 0).await.ok();

    device.page = named.clone();
    device.sign_in(&framed, 0, |_| {}).await.ok();
    let forged = device.sign_in(&framed, 0, forge).await;
    forged.refused(401, REFUSED);
    for page in &others {
        device.page = page.clone();
        assert_eq!(device.sign_in(&framed, 0, |_| {}).await.text, forged.text);
    }
    // By default no page may.
    let h = harness!(|_| {}, None, PASSKEYS);
    for page in others.iter().chain([&named]) {
        device.page = page.clone();
        assert_eq!(device.sign_in(&h, 0, |_| {}).await.text, forged.text);
    }
    // Nor does the signature wait for it: who can't sign learns nothing by a page.
    device.sign_in(&h, 0, forge).await.refused(401, REFUSED);

    let told = framed.told(&user.id).await;
    let said = |entry: &str| told.iter().filter(|said| *said == entry).count();
    assert_eq!(said("identity_add_refused:wrong_origin"), 6);
    assert_eq!(said("sign_in_refused:wrong_origin"), 9);
    assert_eq!(said("sign_in_refused:bad_signature"), 2);
}

/// Each origin that may frame a sign-in is held to the rules of the site's own, but is of any site.
#[tokio::test]
async fn an_origin_that_may_frame_a_sign_in_is_secure_and_has_no_path() {
    let made = |page: &str| {
        let settings = PasskeySettings {
            framed_by: vec![PARTNER.to_owned(), page.to_owned()],
            ..settings()
        };
        Passkeys::new(Arc::new(unreached_store()), settings).is_ok()
    };
    assert!(made("https://other.example.test:8443") && made("http://localhost:9000"));
    for refused in [
        "http://other.example.test",
        "https://other.example.test/app",
        "other.example.test",
        "*",
    ] {
        assert!(!made(refused), "{refused}");
    }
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

    // Of a credential with no id.
    let mut nameless = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    nameless.id.clear();
    nameless.add(&h, &token, 0).await.refused(401, REFUSED);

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
    let count = || h.db.count("passkey_challenges", "id", id.as_str().unwrap());
    h.service.delete_expired(Duration::hours(1)).await.unwrap();
    assert_eq!(count().await, 1);
    // Aged rather than the clock moved: the tests share a database.
    h.db.age("passkey_challenges", "id", id.as_str().unwrap(), 2 * 86_400)
        .await;
    let deleted = h.service.delete_expired(Duration::hours(1)).await.unwrap();
    assert!(deleted.methods["passkeys"] >= 1, "{deleted:?}");
    assert_eq!(count().await, 0);
}

// --- what none of it tells ------------------------------------------------------------------------------------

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

    async fn prepare(&self, _: Situation, user: Option<&Account>, store: &TestStore) {
        // A sign-in's challenge, made as the route makes one, then given the probe's id.
        let method = Passkeys::new(Arc::new(store.clone()), settings()).unwrap();
        let made = method.challenge(Utc::now()).await.unwrap();
        let made = made["challenge_id"].as_str().unwrap();
        let db = store.db();
        db.delete("passkey_challenges", "id", CHALLENGE).await;
        let postgres = "UPDATE passkey_challenges SET id = $1::uuid WHERE id = $2::uuid";
        let sqlite = "UPDATE auth_passkey_challenges SET id = unhex(replace($1, '-', '')) \
                      WHERE id = unhex(replace($2, '-', ''))";
        db.execute(postgres, sqlite, &[CHALLENGE, made]).await;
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
        let added = store.add_passkey(user.id, &new, Utc::now(), entry("identity_added"));
        assert!(added.await.unwrap().is_some());
    }
}

/// Nobody learns from a passkey's routes whether an address has a user, or whether a credential is
/// anyone's.
#[tokio::test]
async fn no_route_of_passkeys_tells_who_has_an_account() {
    if let Some(Err(failures)) = check(BACKEND, &[&PasskeysPart]).await {
        panic!("{failures}");
    }
}
