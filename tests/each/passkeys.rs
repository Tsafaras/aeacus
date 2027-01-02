//! Passkeys, with an authenticator of the tests' own: one added after a proof made again, listed, named and
//! removed as a way in; a sign-in that names nobody, two factors by itself; every refusal of an answer
//! the same, a replayed one, one for another origin or site, a counter gone backwards, each thing wrong by
//! itself; the standard's own test vectors; and what none of it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::common::leaks::{Part, Probe, Recording, Rule, Situation, check};
use crate::common::totp::{code_at, totp, unbase32};
use crate::common::*;
use aeacus::core::model::User as Account;
use aeacus::core::ports::Clock;
use aeacus::methods::passkeys::store::{NewPasskey, PasskeyStore, Record};
use aeacus::methods::totp::{Totp, TotpSettings};
use aeacus::{PasskeySettings, Passkeys, Secret, SignInMethod, TotpKeys};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use rcgen::{KeyPair, PublicKeyData as _, SignatureAlgorithm, SigningKey as _};
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PKCS_RSA_SHA256, RsaKeySize};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, Url};
use webauthn_rs::{Webauthn, WebauthnBuilder};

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

/// With a second step for whoever turns it on.
const OFFERED: Methods = Methods {
    others: passkeys,
    second: |store| Some(totp(store.clone(), false)),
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

/// The site the standard's test vectors are made for, and the page that frames it in one (section 16).
const EXAMPLE: Methods = Methods {
    others: |store| {
        let settings = PasskeySettings {
            framed_by: vec!["https://example.com".to_owned()],
            ..PasskeySettings::new("example.org", &["https://example.org"])
        };
        vec![Arc::new(Passkeys::new(store.clone(), settings).unwrap())]
    },
    ..Methods::BOTH
};

/// The one refusal of an answer.
const REFUSED: &str = "passkey_invalid";

// --- a device ----------------------------------------------------------------------------------------------

/// A device made by hand, with its browser: a key of any algorithm, the user verified, and anything said
/// otherwise than it should be, and signed all the same.
#[derive(Clone)]
struct ByHand {
    key: Arc<KeyPair>,
    /// What its browser says of the page it is on (section 5.8.1), or in place of the right `type`,
    /// `challenge` or `origin`.
    page: Value,
    /// How its browser writes that down: as JSON, or otherwise than it should.
    writes: fn(Value) -> Vec<u8>,
    /// The site's id, as the device was told it.
    site: &'static str,
    id: Vec<u8>,
    user: Uuid,
    flags: u8,
    count: u32,
    /// Whether it attests a passkey it makes, by the passkey itself (section 6.5.3).
    attests: bool,
    /// What follows in the authenticator data: the extensions, where the flags say there are some.
    rest: Vec<u8>,
}

/// The flags of the authenticator data (section 6.1): the user present, and verified; a passkey that may be
/// backed up, and one that is; a registration's, with its credential; and extensions.
const PRESENT: u8 = 0b0000_0001;
const VERIFIED: u8 = 0b0000_0100;
const ELIGIBLE: u8 = 0b0000_1000;
const BACKED_UP: u8 = 0b0001_0000;
const CREATED: u8 = 0b0100_0000;
const EXTENDED: u8 = 0b1000_0000;

/// An attestation object as far as its authenticator data, with no attestation (section 8.7).
const UNATTESTED: &[u8] = b"\xa3\x63fmt\x64none\x67attStmt\xa0";

impl ByHand {
    fn new(algorithm: &'static SignatureAlgorithm, user: &User) -> Self {
        Self {
            key: Self::key(algorithm),
            page: json!({"crossOrigin": false}),
            writes: |client| client.to_string().into_bytes(),
            site: "localhost",
            id: Uuid::new_v4().as_bytes().to_vec(),
            user: user.id.parse().unwrap(),
            flags: PRESENT | VERIFIED,
            count: 0,
            attests: false,
            rest: Vec::new(),
        }
    }

    fn key(algorithm: &'static SignatureAlgorithm) -> Arc<KeyPair> {
        Arc::new(KeyPair::generate_for(algorithm).unwrap())
    }

    /// The public key as a COSE key (RFC 9053 sections 7.1.1 and 7.2, RFC 8230 section 4).
    fn public_key(&self) -> Vec<u8> {
        let key = self.key.der_bytes();
        // An uncompressed point: a byte that says so, x and y.
        let point = |head: &[u8], half: u8| {
            let (x, y) = key[1..].split_at(half.into());
            [head, &[0x21, 0x58, half], x, &[0x22, 0x58, half], y].concat()
        };
        match key.len() {
            32 => [b"\xa4\x01\x01\x03\x27\x20\x06\x21\x58\x20", key].concat(),
            65 => point(&[0xa5, 1, 2, 3, 0x26, 0x20, 1], 32),
            97 => point(&[0xa5, 1, 2, 3, 0x38, 34, 0x20, 2], 48),
            // An RSAPublicKey (RFC 8017 appendix A.1.1): the modulus after nine bytes, then 65537.
            _ => {
                let modulus = &key[9..key.len() - 5];
                let head = b"\xa4\x01\x03\x03\x39\x01\x00\x20\x59";
                [head, &length(modulus)[..], modulus, &[0x21, 0x43, 1, 0, 1]].concat()
            }
        }
    }

    /// The authenticator data (section 6.1), its flags the device's own with these turned.
    fn data(&self, flags: u8, credential: &[u8]) -> Vec<u8> {
        let (site, count) = (Sha256::digest(self.site), self.count.to_be_bytes());
        [&site[..], &[self.flags ^ flags], &count, credential, &self.rest].concat()
    }

    /// The answer to a challenge, with what the authenticator says.
    fn says(&self, kind: &str, options: &Value, said: impl FnOnce(&[u8]) -> Value) -> Value {
        let mut client = json!({"type": kind, "challenge": options["publicKey"]["challenge"], "origin": SITE});
        client
            .as_object_mut()
            .unwrap()
            .extend(self.page.as_object().unwrap().clone());
        let client = (self.writes)(client);
        let mut response = said(&client);
        response["clientDataJSON"] = URL_SAFE_NO_PAD.encode(client).into();
        let id = URL_SAFE_NO_PAD.encode(&self.id);
        json!({"id": id, "rawId": id, "type": "public-key", "response": response})
    }

    /// A registration's answer.
    fn made(&self, options: &Value, backup: u8) -> Value {
        let key = self.public_key();
        let credential = [&[0; 16][..], &length(&self.id), &self.id, &key].concat();
        let data = self.data(CREATED | backup, &credential);
        self.says("webauthn.create", options, |client| {
            let attested = || {
                // `alg` as the key has it, after its type: an integer of one byte, or of three.
                let algorithm = if key[4] == 0x39 { &key[4..7] } else { &key[4..5] };
                let signature = self.sign(&data, client);
                let head = b"\xa3\x63fmt\x66packed\x67attStmt\xa2\x63alg";
                [head, algorithm, b"\x63sig", &string(&signature)].concat()
            };
            let head = if self.attests { attested() } else { UNATTESTED.to_vec() };
            let object = [&head, &b"\x68authData"[..], &string(&data)].concat();
            json!({"attestationObject": URL_SAFE_NO_PAD.encode(object)})
        })
    }

    /// Its signature of what it says and what its browser does.
    fn sign(&self, data: &[u8], client: &[u8]) -> Vec<u8> {
        self.key.sign(&[data, &Sha256::digest(client)].concat()).unwrap()
    }

    /// A sign-in's answer.
    fn answer(&mut self, options: &Value, backup: u8) -> Value {
        self.count = self.count.wrapping_add(1);
        let data = self.data(backup, &[]);
        self.says("webauthn.get", options, |client| {
            json!({"authenticatorData": URL_SAFE_NO_PAD.encode(&data), "userHandle": URL_SAFE_NO_PAD.encode(self.user),
                "signature": URL_SAFE_NO_PAD.encode(self.sign(&data, client))})
        })
    }

    /// Adds its passkey to its user, signed in with the token, its answer changed before it is sent.
    async fn add(&self, h: &Harness, token: &str, backup: u8, change: impl FnOnce(&mut Value)) -> Answer {
        let (id, options) = enrol(h, token).await;
        let mut made = self.made(&options, backup);
        change(&mut made);
        add(h, token, &id, &made).await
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

/// A length, in two bytes.
fn length(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(bytes.len()).unwrap().to_be_bytes()
}

/// A byte string in CBOR, its length in as few bytes as may be.
fn string(bytes: &[u8]) -> Vec<u8> {
    let head = match (bytes.len(), length(bytes)) {
        (..=23, [_, length]) => vec![0x40 | length],
        (..=255, [_, length]) => vec![0x58, length],
        (_, [high, low]) => vec![0x59, high, low],
    };
    [&head, bytes].concat()
}

/// A field of an answer changed, its signature made already.
fn change(answer: &mut Value, field: &str, change: impl FnOnce(&mut Vec<u8>)) {
    let field = &mut answer["response"][field];
    let mut bytes = URL_SAFE_NO_PAD.decode(field.as_str().unwrap()).unwrap();
    change(&mut bytes);
    *field = URL_SAFE_NO_PAD.encode(bytes).into();
}

/// The signature of an answer changed in its last bit: as well formed as before, and wrong.
fn forge(answer: &mut Value) {
    change(answer, "signature", |signature| *signature.last_mut().unwrap() ^= 1);
}

/// What is wrong with an answer: what its device says and signs, or what is changed once it is signed.
type Said = fn(&mut ByHand);
type Sent = fn(&mut Value);

/// Client data with the site's origin after another.
fn twice(client: Value) -> Vec<u8> {
    let client = client.to_string();
    format!(r#"{{"origin":"https://example.test",{}"#, &client[1..]).into()
}

/// Nothing: the device says what it should, or its answer is sent as it is.
fn right<T>(_: &mut T) {}

// --- webauthn-rs, beside it ------------------------------------------------------------------------------------

/// What is refused here, and let in by `webauthn-rs`.
const REFUSED_HERE_ALONE: &[&str] = &[
    // Sections 7.1 step 9 and 7.2 step 12: an origin is the one expected. It compares them as URLs, which are the
    // same with a slash after them and in capitals; no browser writes one so (RFC 6454 section 6.2).
    "registration: a slash after it",
    "registration: in capitals",
    "sign-in: a slash after it",
    "sign-in: in capitals",
    // Section 7.2 steps 13 and 14: it doesn't look whether a sign-in was framed.
    "16.4: signed in",
    // Section 6.1: the authenticator data ends where its flags say, and a sign-in's has no credential.
    "registration: a byte after the data",
    "sign-in: a byte after the data",
    "sign-in: a credential",
    // Section 2.4: CBOR not in the canonical form "SHOULD" be refused.
    "registration: its members in another order",
    // Section 6.5.4: an attestation object's keys and its format are text, not bytes, and its statement a map.
    "registration: bit 13",
    "registration: bit 45",
    "registration: bit 85",
    "registration: bit 149",
    "registration: bit 151",
    "registration: bit 157",
    // Section 8.7: "none" says nothing.
    "registration: a statement of no attestation",
    // Section 7.1 step 24: an attestation by a certificate is worth what its root is. Here none is trusted; it
    // takes anyone's.
    "16.7: registered",
    "16.14: registered",
    // Section 5.1: a credential's id is one, and so is its type.
    "registration: another id",
    "registration: two ids",
    "registration: another type",
    "sign-in: two ids",
    "sign-in: another type",
    // Section 3: base64url is without padding.
    "registration: an id padded",
    "sign-in: an id padded",
    // Section 7.1 step 25.
    "registration: an id of 1024 bytes",
];

/// What is let in here, and refused by it.
const LET_IN_HERE_ALONE: &[&str] = &[
    // Sections 7.1 step 5 and 7.2 step 8: a byte order mark is stripped.
    "registration: a byte order mark",
    // Section 5.4: a site SHOULD offer EdDSA. It checks none, nor an RSA key of other than 2048 bits.
    "registration: EdDSA",
    "16.11: registered with no attestation",
    "registration: RS256 of 3072 bits",
    "16.10: registered with no attestation",
];

/// `webauthn-rs`, given the same answers: somebody else's reading of the standard, to hold ours to. What one lets
/// in the other does, but for the two lists above.
struct Theirs {
    site: Webauthn,
    user: Uuid,
    /// The last passkey let in here, if it was let in there.
    passkey: Option<Passkey>,
}

impl Theirs {
    fn new(site: &str, origin: &str, user: &User) -> Self {
        let origin = Url::parse(origin).unwrap();
        Self {
            site: WebauthnBuilder::new(site, &origin).unwrap().build().unwrap(),
            user: user.id.parse().unwrap(),
            passkey: None,
        }
    }

    /// Its ceremony, waiting for the challenge given here, and for a key of the algorithms offered here.
    fn waiting<T: Serialize + DeserializeOwned>(state: &T, options: &Value) -> T {
        let mut state = serde_json::to_value(state).unwrap();
        for ceremony in state.as_object_mut().unwrap().values_mut() {
            ceremony["challenge"] = options["publicKey"]["challenge"].clone();
            if let Some(offered) = ceremony.get_mut("credential_algorithms") {
                *offered = json!(["EDDSA", "ES256", "RS256"]);
            }
        }
        serde_json::from_value(state).unwrap()
    }

    /// Holds what it did with an answer to what was done here.
    fn agrees(what: &str, ours: bool, theirs: bool) {
        let differences = if ours { LET_IN_HERE_ALONE } else { REFUSED_HERE_ALONE };
        let expected = ours != differences.contains(&what);
        assert_eq!(
            theirs, expected,
            "{what}: let in here: {ours}, by webauthn-rs: {theirs}"
        );
    }

    /// Gives it a registration's answer, and whether it was let in here.
    fn registers(&mut self, what: &str, options: &Value, answer: &Value, ours: bool) {
        let started = self.site.start_passkey_registration(self.user, "user", "User", None);
        let state = Self::waiting(&started.unwrap().1, options);
        let made = serde_json::from_value(answer.clone())
            .ok()
            .and_then(|answer| self.site.finish_passkey_registration(&answer, &state).ok());
        Self::agrees(what, ours, made.is_some());
        if ours {
            self.passkey = made;
        }
    }

    /// Gives it a sign-in's answer, and whether it was let in here.
    fn signs_in(&mut self, what: &str, options: &Value, answer: &Value, ours: bool) {
        // A passkey only one of them let in, or neither, can't be compared.
        let Some(passkey) = &mut self.passkey else { return };
        let started = self.site.start_discoverable_authentication();
        let state = Self::waiting(&started.unwrap().1, options);
        let signed_in = serde_json::from_value(answer.clone()).ok().and_then(|answer| {
            // Whose the credential is, it leaves to its host.
            let named = self.site.identify_discoverable_authentication(&answer).ok()?;
            let its_own = named == (self.user, &**passkey.cred_id());
            let signed_in = self
                .site
                .finish_discoverable_authentication_v2(&answer, state, &*passkey);
            signed_in.ok().filter(|_| its_own)
        });
        Self::agrees(what, ours, signed_in.is_some());
        if let Some(signed_in) = signed_in.filter(|_| ours) {
            passkey.update_credential(&signed_in);
        }
    }

    /// Adds a device's passkey as `ByHand::add` does, its answer given to both.
    async fn add(
        &mut self,
        h: &Harness,
        token: &str,
        what: &str,
        device: &ByHand,
        backup: u8,
        change: impl FnOnce(&mut Value),
    ) -> Answer {
        let (id, options) = enrol(h, token).await;
        let mut made = device.made(&options, backup);
        change(&mut made);
        let ours = add(h, token, &id, &made).await;
        self.registers(&format!("registration: {what}"), &options, &made, ours.status == 200);
        ours
    }

    /// The same of a sign-in.
    async fn sign_in(
        &mut self,
        h: &Harness,
        what: &str,
        device: &mut ByHand,
        backup: u8,
        change: impl FnOnce(&mut Value),
    ) -> Answer {
        let (id, options) = ask(h).await;
        let mut made = device.answer(&options, backup);
        change(&mut made);
        let ours = verify(h, &id, &made).await;
        self.signs_in(&format!("sign-in: {what}"), &options, &made, ours.status == 200);
        ours
    }
}

// --- what is kept ----------------------------------------------------------------------------------------

/// Has a ceremony wait for another challenge than the one it gave, for an answer made before the test.
async fn wait_for(h: &Harness, id: &Value, challenge: &str) {
    let postgres = "UPDATE passkey_challenges SET challenge = decode($2, 'hex') WHERE id = $1::uuid";
    let sqlite = "UPDATE auth_passkey_challenges SET challenge = unhex($2) WHERE id = unhex(replace($1, '-', ''))";
    let texts = [id.as_str().unwrap(), challenge];
    assert_eq!(h.db.execute(postgres, sqlite, &texts).await, 1);
}

/// What is kept of the passkey of a credential's id.
async fn kept(h: &Harness, column: &str, id: &[u8]) -> Value {
    let way =
        h.db.the_cell("identities", "id", "subject", &URL_SAFE_NO_PAD.encode(id))
            .await;
    h.db.the_cell("passkeys", column, "identity_id", way.as_str().unwrap())
        .await
}

async fn sign_count(h: &Harness, device: &ByHand) -> i64 {
    kept(h, "sign_count", &device.id).await.as_i64().unwrap()
}

/// What a passkey's record says: whether it may be backed up, whether it is, and its counter.
async fn state(h: &Harness, device: &ByHand) -> (bool, bool, i64) {
    // SQLite has a boolean as a number.
    let flag = async |column| [json!(true), json!(1)].contains(&kept(h, column, &device.id).await);
    (
        flag("backup_eligible").await,
        flag("backup_state").await,
        sign_count(h, device).await,
    )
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

/// A sign-in's challenge, asked by anyone: its id, and the options for the device.
async fn ask(h: &Harness) -> (Value, Value) {
    let asked = h.call("POST", "/passkeys/challenge", json!({})).await;
    assert!(asked.not_stored());
    let asked = asked.ok().clone();
    (asked["challenge_id"].clone(), asked["options"].clone())
}

async fn verify(h: &Harness, id: &Value, answer: &Value) -> Answer {
    let body = json!({"challenge_id": id, "credential": answer});
    h.call("POST", "/passkeys/verify", body).await
}

/// The same of a registration, asked by a user signed in.
async fn enrol(h: &Harness, token: &str) -> (Value, Value) {
    let asked = h.as_user(token, "POST", "/passkeys/register", json!({})).await;
    let asked = asked.ok();
    (asked["challenge_id"].clone(), asked["options"].clone())
}

async fn add(h: &Harness, token: &str, id: &Value, made: &Value) -> Answer {
    let body = json!({"challenge_id": id, "credential": made, "name": "By hand"});
    h.as_user(token, "POST", "/passkeys", body).await
}

/// Why an answer was refused, by the audit log's last entry about its user; None if it was let in. One for a
/// credential nobody has is about nobody.
async fn reason(h: &Harness, user: &User, action: &str, answer: &Answer) -> Option<String> {
    if answer.status == 200 {
        return None;
    }
    answer.refused(401, REFUSED);
    let entries = h.audit(&user.id).await;
    let entry = entries.last().filter(|entry| entry["action"] == action);
    let reason = entry.map_or("unknown_credential", |entry| entry["reason"].as_str().unwrap());
    Some(reason.to_owned())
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

    // A credential the device keeps, its user verified, and no attestation; three algorithms are offered, in the
    // order of section 5.4: EdDSA, ES256 and RS256.
    let asked = h.as_user(&token, "POST", "/passkeys/register", json!({})).await;
    assert!(asked.not_stored());
    let asked = asked.ok().clone();
    let options = &asked["options"]["publicKey"];
    let selection = json!({"residentKey": "required", "requireResidentKey": true, "userVerification": "required"});
    assert_eq!(options["authenticatorSelection"], selection);
    assert_eq!(options["attestation"], "none");
    let offered = options["pubKeyCredParams"].as_array().unwrap();
    let offered: Vec<&Value> = offered.iter().map(|offered| &offered["alg"]).collect();
    assert_eq!(offered, [-8, -7, -257]);

    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    let made = device.made(&asked["options"], 0);
    let body = json!({"challenge_id": asked["challenge_id"], "credential": made, "name": "  Laptop "});
    let added = h.as_user(&token, "POST", "/passkeys", body).await.ok().clone();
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
            URL_SAFE_NO_PAD.encode(&device.id).as_str()
        )
    );
    assert_eq!(notices(&h, &user.email), ["Passkey added"]);
    assert_eq!(sign_count(&h, &device).await, 0);

    // A sign-in names nobody: the challenge is anyone's, and the answer says whose.
    let (id, options) = ask(&h).await;
    assert_eq!(options["publicKey"]["userVerification"], "required");
    assert_eq!(options["publicKey"]["rpId"], "localhost");
    assert_eq!(options["publicKey"]["allowCredentials"], json!([]));
    assert!(options.get("mediation").is_none());
    let made = device.answer(&options, 0);
    let signed_in = verify(&h, &id, &made).await;
    assert!(signed_in.not_stored());
    let signed_in = signed_in.ok().clone();
    assert_eq!(signed_in["user"]["id"], user.id.as_str());
    let claims = claims_of(signed_in["access_token"].as_str().unwrap());
    // OpenID Connect EAP ACR Values 1.0 section 3's `pop`, and two factors in one: the class of a
    // second step.
    assert_eq!(claims["amr"], json!(["pop"]));
    assert_eq!(claims["acr"], format!("{ISSUER}/acr/second-step"));
    assert_eq!(sign_count(&h, &device).await, 1);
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

/// A passkey of each algorithm that is offered, synced or not, attested by itself or not at all. One whose answer
/// says otherwise than its registration whether it may be backed up is refused (section 7.2 step 19), but not
/// before its signature is checked: nothing kept is told to who can't sign.
#[tokio::test]
async fn a_passkey_of_each_algorithm_signs_in_and_its_eligibility_for_backup_never_changes() {
    let h = harness!(|_| {}, None, PASSKEYS);
    const SYNCED: u8 = ELIGIBLE | BACKED_UP;
    // LastPass makes RSA keys of 3072 bits.
    let larger = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072).unwrap();
    for (what, key) in [
        ("EdDSA", ByHand::key(&PKCS_ED25519)),
        ("ES256", ByHand::key(&PKCS_ECDSA_P256_SHA256)),
        ("RS256", ByHand::key(&PKCS_RSA_SHA256)),
        ("RS256 of 3072 bits", Arc::new(larger)),
    ] {
        for (backup, changed) in [(0, SYNCED), (SYNCED, 0)] {
            let user = h.user(json!({})).await;
            let token = fresh(&h, &user).await;
            let mut device = ByHand {
                key: key.clone(),
                attests: backup == SYNCED,
                ..ByHand::new(&PKCS_ED25519, &user)
            };
            let mut theirs = Theirs::new("localhost", SITE, &user);
            theirs.add(&h, &token, what, &device, backup, right).await.ok();
            theirs.sign_in(&h, what, &mut device, backup, right).await.ok();

            theirs
                .sign_in(&h, what, &mut device, backup, forge)
                .await
                .refused(401, REFUSED);
            theirs
                .sign_in(&h, what, &mut device, changed, forge)
                .await
                .refused(401, REFUSED);
            theirs
                .sign_in(&h, what, &mut device, changed, right)
                .await
                .refused(401, REFUSED);
            let entries = h.audit(&user.id).await;
            let reasons: Vec<&str> = entries.iter().filter_map(|entry| entry["reason"].as_str()).collect();
            assert_eq!(
                reasons,
                ["bad_signature", "bad_signature", "invalid_answer"],
                "{key:?} {backup}"
            );

            // It still signs in, and what is kept is what its answers said: backed up no more, if it was.
            theirs.sign_in(&h, what, &mut device, backup, right).await.ok();
            let synced = backup == SYNCED;
            assert_eq!(state(&h, &device).await, (synced, synced, 5));
            theirs
                .sign_in(&h, what, &mut device, backup & ELIGIBLE, right)
                .await
                .ok();
            assert_eq!(state(&h, &device).await, (synced, false, 6));
        }
    }
}

#[tokio::test]
async fn a_passkey_is_two_factors_and_asks_no_second_step() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    device.add(&h, &token, 0, right).await.ok();

    // The same users, where every one must have a second step: a link's sign-in leaves a ticket, a
    // passkey's is the session.
    let required = harness!(|_| {}, None, REQUIRED);
    required.advance(61);
    let link = required.sign_in(&user).await;
    assert_eq!(link["enroll"], true, "{link}");
    let signed_in = device.sign_in(&required, 0, right).await;
    assert!(signed_in.ok().get("access_token").is_some());
}

#[tokio::test]
async fn a_passkey_proves_its_user_again_and_no_other() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    device.add(&h, &token, 0, right).await.ok();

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
    let made = device.answer(&options, 0);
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
    let made = device.answer(&options, 0);
    let body = json!({"challenge_id": id, "credential": made}).to_string();
    let refused = h
        .send("POST", "/passkeys/verify", &[("authorization", &theirs)], Some(&body))
        .await;
    refused.refused(403, "other_user");
}

/// The phone lost, and the recovery codes: a passkey is two factors, and stands in for the app's code where
/// the second step is changed.
#[tokio::test]
async fn a_fresh_proof_by_a_passkey_renews_recovery_codes_and_turns_the_second_step_off() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    device.add(&h, &token, 0, right).await.ok();
    let post = |path: &'static str, body: Value| h.as_user(&token, "POST", path, body);
    let stale = "insufficient_user_authentication";

    // A way in's fresh proof is one factor: it turns the step on, and not off.
    let enrolled = post("/totp/enroll", json!({})).await.ok().clone();
    let secret = unbase32(enrolled["secret"].as_str().unwrap());
    let code = code_at(&secret, h.clock.now().as_second());
    post("/totp/verify", json!({"code": code})).await.ok();
    post("/totp/disable", json!({})).await.refused(401, stale);

    // The passkey's, and for as long as a proof is fresh.
    let (id, options) = ask(&h).await;
    let body = json!({"challenge_id": id, "credential": device.answer(&options, 0)});
    post("/passkeys/verify", body).await.ok();
    let renewed = post("/totp/recovery-codes", json!({})).await;
    assert!(renewed.not_stored());
    let codes = renewed.ok()["recovery_codes"].as_array().unwrap().clone();
    assert_eq!(codes.len(), 10);
    h.advance(301);
    post("/totp/recovery-codes", json!({})).await.refused(401, stale);
    post("/totp/disable", json!({})).await.refused(401, stale);
    assert_eq!(h.db.count("totp_secrets", "user_id", &user.id).await, 1);

    // The sign-in that opened a session is no fresh proof, a passkey's neither.
    let opened = device.sign_in(&h, 0, right).await.ok().clone();
    let opened = opened["access_token"].as_str().unwrap();
    let refused = h.as_user(opened, "POST", "/totp/disable", json!({})).await;
    refused.refused(401, stale);

    let (id, options) = ask(&h).await;
    let body = json!({"challenge_id": id, "credential": device.answer(&options, 0)});
    post("/passkeys/verify", body).await.ok();
    // A code typed is held to being right, however fresh the proof.
    post("/totp/disable", json!({"recovery_code": "AAAA"}))
        .await
        .refused(401, "second_step_invalid");
    assert_eq!(post("/totp/disable", json!({})).await.status, 204);
    assert_eq!(h.db.count("totp_secrets", "user_id", &user.id).await, 0);
    let told = notices(&h, &user.email);
    let app = ["added", "renewed", "removed"].map(|change| format!("Authenticator app {change}"));
    assert_eq!(told[1..], app, "after the passkey's own");
    // None is left to change.
    for path in ["/totp/disable", "/totp/recovery-codes"] {
        post(path, json!({})).await.refused(404, "second_step_not_found");
    }
    let audit = h.audit(&user.id).await;
    for action in ["recovery_codes_renewed", "second_step_removed"] {
        let entry = audit.iter().find(|entry| entry["action"] == action).unwrap();
        assert_eq!((&entry["by"], &entry["with"]), (&json!("user"), &json!("fresh_proof")));
    }
}

#[tokio::test]
async fn a_passkey_is_named_and_removed_as_a_way_in_never_the_last() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    let added = device.add(&h, &token, 0, right).await;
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
    let mut second = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    second.add(&h, &token, 0, right).await.ok();
    let gone = h
        .as_user(&token, "DELETE", &format!("/me/identities/{id}"), json!({}))
        .await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    let listed = h.as_user(&token, "GET", "/passkeys", json!({})).await.ok().clone();
    assert_eq!(listed["passkeys"].as_array().unwrap().len(), 1);
    device.sign_in(&h, 0, right).await.refused(401, REFUSED);
    second.sign_in(&h, 0, right).await.ok();
    assert_eq!(
        notices(&h, &user.email),
        ["Passkey added", "E-mail removed", "Passkey added", "Passkey removed"]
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
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    device.add(&h, &token, 0, right).await.ok();
    let mut refusals = Vec::new();
    let mut refuse = |answer: Answer| {
        answer.refused(401, REFUSED);
        assert!(answer.not_stored());
        refusals.push(answer.text);
    };

    // A counter gone backwards: two answers made, the later one sent first.
    let (early_id, early) = ask(&h).await;
    let (late_id, late) = ask(&h).await;
    let early = device.answer(&early, 0);
    let late = device.answer(&late, 0);
    verify(&h, &late_id, &late).await.ok();
    refuse(verify(&h, &early_id, &early).await);
    // The same answer again: its challenge is used up.
    refuse(verify(&h, &late_id, &late).await);

    // Made at another origin; for another site's id; the user not verified by the device, only present; and
    // naming another user than the passkey's.
    let wrong: [Said; 4] = [
        |d| d.page["origin"] = "http://localhost:9999".into(),
        |d| d.site = "example.test",
        |d| d.flags ^= VERIFIED,
        |d| d.user = Uuid::new_v4(),
    ];
    for said in wrong {
        let right = device.clone();
        said(&mut device);
        refuse(device.sign_in(&h, 0, |_| {}).await);
        device = ByHand {
            count: device.count,
            ..right
        };
    }
    // Its signature changed.
    refuse(device.sign_in(&h, 0, forge).await);

    // After its challenge ran out.
    let (id, options) = ask(&h).await;
    let made = device.answer(&options, 0);
    h.advance(301);
    refuse(verify(&h, &id, &made).await);

    // A credential nobody has, and a challenge nobody was given.
    let nobody_s =
        |a: &mut Value| (a["id"], a["rawId"]) = ("CQkJCQkJCQkJCQkJCQkJCQ".into(), "CQkJCQkJCQkJCQkJCQkJCQ".into());
    refuse(device.sign_in(&h, 0, nobody_s).await);
    let (_, options) = ask(&h).await;
    refuse(verify(&h, &json!(Uuid::new_v4()), &device.answer(&options, 0)).await);

    assert_eq!(refusals.len(), 10);
    assert!(refusals.iter().all(|text| text == &refusals[0]), "{refusals:?}");
    // The passkey still signs in, and the audit log says why each was refused.
    device.sign_in(&h, 0, right).await.ok();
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

/// Every answer here is right but for one thing, and refused for it. The right answer to the same challenge is
/// let in after it: nothing else was wrong, and a refusal uses no challenge up.
#[tokio::test]
async fn a_sign_in_s_answer_is_refused_for_each_thing_wrong_with_it() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    let mut theirs = Theirs::new("localhost", SITE, &user);
    theirs.add(&h, &token, "right", &device, 0, right).await.ok();
    device.count = 7;
    theirs.sign_in(&h, "right", &mut device, 0, right).await.ok();

    // By the steps of section 7.2.
    let cases: &[(&str, &str, Said, Sent)] = &[
        // Step 6.
        ("other_user_handle", "no user handle", right, |a| {
            a["response"]["userHandle"] = Value::Null
        }),
        // Steps 7 to 9.
        ("invalid_answer", "no JSON", right, |a| {
            change(a, "clientDataJSON", |c| c.truncate(1))
        }),
        ("invalid_answer", "a byte after the client data", right, |a| {
            change(a, "clientDataJSON", |c| c.push(b'}'))
        }),
        (
            "invalid_answer",
            "an array",
            |d| {
                d.writes = |c| {
                    json!([c["type"], c["challenge"], c["origin"], null, null])
                        .to_string()
                        .into()
                }
            },
            right,
        ),
        ("invalid_answer", "two origins", |d| d.writes = twice, right),
        ("invalid_answer", "the data a byte short", right, |a| {
            change(a, "authenticatorData", |d| d.truncate(36))
        }),
        ("invalid_answer", "a byte after the data", |d| d.rest = vec![0], right),
        // Steps 10 to 12, 15 to 18.
        (
            "wrong_ceremony",
            "a registration's",
            |d| d.page["type"] = "webauthn.create".into(),
            right,
        ),
        (
            "wrong_challenge",
            "another challenge",
            |d| d.page["challenge"] = "BwcHBwcHBwcHBwcHBwcHBw".into(),
            right,
        ),
        (
            "wrong_origin",
            "a subdomain",
            |d| d.page["origin"] = "http://app.localhost:8080".into(),
            right,
        ),
        (
            "wrong_origin",
            "a slash after it",
            |d| d.page["origin"] = format!("{SITE}/").into(),
            right,
        ),
        (
            "wrong_origin",
            "in capitals",
            |d| d.page["origin"] = SITE.to_uppercase().into(),
            right,
        ),
        ("wrong_rp_id", "another site", |d| d.site = "example.test", right),
        ("user_not_present", "nobody present", |d| d.flags ^= PRESENT, right),
        ("user_not_verified", "nobody verified", |d| d.flags ^= VERIFIED, right),
        (
            "invalid_answer",
            "backed up, and may not be",
            |d| d.flags ^= BACKED_UP,
            right,
        ),
        // Section 6.1: what a flag says is there, and is not.
        ("invalid_answer", "no credential", |d| d.flags ^= CREATED, right),
        (
            "invalid_answer",
            "a credential",
            |d| (d.flags, d.rest) = (d.flags ^ CREATED, [&[0; 16][..], &[0, 1, 7, 0xa0]].concat()),
            right,
        ),
        ("invalid_answer", "no extensions", |d| d.flags ^= EXTENDED, right),
        (
            "invalid_answer",
            "extensions cut short",
            |d| (d.flags, d.rest) = (d.flags ^ EXTENDED, vec![0xa1]),
            right,
        ),
        // Step 21: a byte of each part signed, another's key, and no signature at all.
        ("bad_signature", "its last bit", right, forge),
        ("bad_signature", "the counter", right, |a| {
            change(a, "authenticatorData", |d| d[36] ^= 0x80)
        }),
        (
            "bad_signature",
            "the user verified by who sends it",
            |d| d.flags ^= VERIFIED,
            |a| {
                change(a, "authenticatorData", |d| d[32] ^= VERIFIED);
            },
        ),
        ("bad_signature", "the client data", right, |a| {
            change(a, "clientDataJSON", |c| rename_a_member(c))
        }),
        (
            "bad_signature",
            "another key",
            |d| d.key = ByHand::key(&PKCS_ECDSA_P256_SHA256),
            right,
        ),
        ("bad_signature", "a signature cut short", right, |a| {
            change(a, "signature", |s| s.truncate(8))
        }),
        ("bad_signature", "a byte after the signature", right, |a| {
            change(a, "signature", |s| s.push(0))
        }),
        ("bad_signature", "no signature", right, |a| {
            change(a, "signature", Vec::clear)
        }),
        // Step 22: the last one's number, one before it, and none any more.
        ("counter_backwards", "the same", |d| d.count -= 1, right),
        ("counter_backwards", "one before", |d| d.count -= 2, right),
        ("counter_backwards", "zero", |d| d.count = u32::MAX, right),
    ];
    let mut refusals = BTreeSet::new();
    for (expected, what, said, sent) in cases {
        let (id, options) = ask(&h).await;
        let mut wrong = device.clone();
        said(&mut wrong);
        let mut made = wrong.answer(&options, 0);
        sent(&mut made);
        let refused = verify(&h, &id, &made).await;
        let why = reason(&h, &user, "sign_in_refused", &refused).await;
        assert_eq!(why.as_deref(), Some(*expected), "{what}");
        refusals.insert(refused.text);
        theirs.signs_in(&format!("sign-in: {what}"), &options, &made, false);

        let made = device.answer(&options, 0);
        let let_in = verify(&h, &id, &made).await;
        assert_eq!(let_in.status, 200, "{what}, put right: {}", let_in.text);
        theirs.signs_in("sign-in: right", &options, &made, true);
    }
    assert_eq!(refusals.len(), 1, "{refusals:?}");
}

/// The same of a registration's: the right answer is to a new challenge, since the first is used up as it is
/// read.
#[tokio::test]
async fn a_registration_s_answer_is_refused_for_each_thing_wrong_with_it() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut theirs = Theirs::new("localhost", SITE, &user);
    // By the steps of section 7.1.
    let cases: &[(&str, &str, Said, Sent)] = &[
        // Steps 5 and 6.
        ("invalid_answer", "no JSON", right, |a| {
            change(a, "clientDataJSON", |c| c.truncate(1))
        }),
        ("invalid_answer", "a byte after the client data", right, |a| {
            change(a, "clientDataJSON", |c| c.push(b'}'))
        }),
        // Steps 7 to 9.
        (
            "wrong_ceremony",
            "a sign-in's",
            |d| d.page["type"] = "webauthn.get".into(),
            right,
        ),
        (
            "wrong_challenge",
            "another challenge",
            |d| d.page["challenge"] = "BwcHBwcHBwcHBwcHBwcHBw".into(),
            right,
        ),
        (
            "wrong_origin",
            "a subdomain",
            |d| d.page["origin"] = "http://app.localhost:8080".into(),
            right,
        ),
        // Step 13, and what the flags say is there (section 6.1).
        ("invalid_answer", "an object cut short", right, |a| {
            change(a, "attestationObject", |o| o.truncate(99))
        }),
        ("invalid_answer", "a byte after the object", right, |a| {
            change(a, "attestationObject", |o| o.push(0))
        }),
        ("invalid_answer", "a byte after the data", |d| d.rest = vec![0], right),
        // Section 2.4: a map whose keys are not in the canonical order.
        ("invalid_answer", "its members in another order", right, |a| {
            change(a, "attestationObject", |o| {
                let format = o.drain(1..10).collect::<Vec<_>>();
                o.extend(format);
            })
        }),
        ("invalid_answer", "no credential", |d| d.flags ^= CREATED, right),
        ("invalid_answer", "no extensions", |d| d.flags ^= EXTENDED, right),
        (
            "invalid_answer",
            "extensions cut short",
            |d| (d.flags, d.rest) = (d.flags ^ EXTENDED, vec![0xa1]),
            right,
        ),
        // Steps 14 to 17.
        (
            "wrong_origin",
            "a slash after it",
            |d| d.page["origin"] = format!("{SITE}/").into(),
            right,
        ),
        (
            "wrong_origin",
            "in capitals",
            |d| d.page["origin"] = SITE.to_uppercase().into(),
            right,
        ),
        ("wrong_rp_id", "another site", |d| d.site = "example.test", right),
        ("user_not_present", "nobody present", |d| d.flags ^= PRESENT, right),
        ("user_not_verified", "nobody verified", |d| d.flags ^= VERIFIED, right),
        (
            "invalid_answer",
            "backed up, and may not be",
            |d| d.flags ^= BACKED_UP,
            right,
        ),
        // Step 20: an algorithm that was not offered, and one on another curve than its own (section 5.8.5).
        (
            "invalid_answer",
            "a key of ES384's",
            |d| d.key = ByHand::key(&PKCS_ECDSA_P384_SHA384),
            right,
        ),
        ("invalid_answer", "ES256 on another curve", right, |a| {
            change(a, "attestationObject", |o| {
                let curve = o.len() - 71;
                assert_eq!(o[curve - 1..=curve], [0x20, 1]);
                o[curve] = 2;
            });
        }),
        // The key's last byte: a point that is not on its curve (section 5.8.5).
        ("invalid_answer", "a point off its curve", right, |a| {
            change(a, "attestationObject", |o| *o.last_mut().unwrap() ^= 1);
        }),
        // Steps 21 and 22: a format of no name known, "none" with a statement, a packed attestation that signs
        // nothing, and one that signs another thing (section 8.2).
        ("invalid_answer", "an unknown format", right, |a| {
            change(a, "attestationObject", |o| o[6] = b'N')
        }),
        ("invalid_answer", "an empty attestation", right, |a| {
            change(a, "attestationObject", |o| drop(o.splice(5..10, *b"\x66packed")));
        }),
        ("invalid_answer", "a statement of no attestation", right, |a| {
            change(a, "attestationObject", |o| {
                assert_eq!(o[18], 0xa0);
                drop(o.splice(18..19, *b"\xa1\x00\x00"));
            });
        }),
        (
            "invalid_answer",
            "an attestation of another answer",
            |d| d.attests = true,
            |a| change(a, "clientDataJSON", |c| rename_a_member(c)),
        ),
        // The answer's id and the one the device says it made.
        ("invalid_answer", "another id", right, |a| {
            (a["id"], a["rawId"]) = ("BwcHBwcHBwcHBwcHBwcHBw".into(), "BwcHBwcHBwcHBwcHBwcHBw".into());
        }),
        // Step 25. The longest let in is a test vector's.
        (
            "credential_id_too_long",
            "an id of 1024 bytes",
            |d| d.id = vec![7; 1024],
            right,
        ),
    ];
    let mut refusals = BTreeSet::new();
    for (expected, what, said, sent) in cases {
        let device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
        let mut wrong = device.clone();
        said(&mut wrong);
        let refused = theirs.add(&h, &token, what, &wrong, 0, sent).await;
        let why = reason(&h, &user, "identity_add_refused", &refused).await;
        assert_eq!(why.as_deref(), Some(*expected), "{what}");
        refusals.insert(refused.text);

        let let_in = theirs.add(&h, &token, "right", &device, 0, right).await;
        assert_eq!(let_in.status, 200, "{what}, put right: {}", let_in.text);
    }
    assert_eq!(refusals.len(), 1, "{refusals:?}");
}

/// What an answer may have that nobody asked for, in a registration and in a sign-in.
#[tokio::test]
async fn an_answer_that_says_more_than_it_was_asked_is_let_in() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let cases: &[(&str, Said, Sent)] = &[
        // Sections 7.1 step 28 and 7.2 step 23: a server must be ready for one it did not ask for.
        (
            "an extension",
            |d| (d.flags, d.rest) = (d.flags ^ EXTENDED, b"\xa1\x63abc\xf5".to_vec()),
            right,
        ),
        // Section 6.1: a device sets them to zero, and no step has a server look.
        ("the flags kept for later", |d| d.flags ^= 0b0010_0010, right),
        // Sections 7.1 step 5 and 7.2 step 8: "any leading byte order mark (BOM) must be stripped".
        (
            "a byte order mark",
            |d| d.writes = |client| [b"\xef\xbb\xbf", client.to_string().as_bytes()].concat(),
            right,
        ),
        // Section 5.8.1: "be tolerant of unknown keys".
        ("more of the page", |d| d.page["later"] = json!({"a": [1]}), right),
        ("a passkey that attests itself", |d| d.attests = true, right),
    ];
    let mut theirs = Theirs::new("localhost", SITE, &user);
    for (what, said, sent) in cases {
        let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
        said(&mut device);
        let added = theirs.add(&h, &token, what, &device, 0, sent).await;
        assert_eq!(added.status, 200, "{what}: {}", added.text);
        let signed_in = theirs.sign_in(&h, what, &mut device, 0, sent).await;
        assert_eq!(signed_in.status, 200, "{what}: {}", signed_in.text);
    }
}

/// A field that is not base64url (section 3) is no answer: refused by the request's shape, before a challenge
/// is looked for, which the right answer still uses.
#[tokio::test]
async fn an_answer_that_is_not_base64url_is_refused_as_a_request() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    let mut theirs = Theirs::new("localhost", SITE, &user);
    // No letter of it, the other alphabet's, white space, a length nothing has, bits left over, and padding.
    let malformed = ["*", "+/+/", "AA AA", "AAAA\n", "A", "AB", "AA=="];

    let (id, options) = enrol(&h, &token).await;
    let made = device.made(&options, 0);
    for field in [
        "/id",
        "/rawId",
        "/type",
        "/response/clientDataJSON",
        "/response/attestationObject",
    ] {
        for malformed in malformed {
            let mut wrong = made.clone();
            *wrong.pointer_mut(field).unwrap() = malformed.into();
            add(&h, &token, &id, &wrong).await.refused(400, "invalid_json");
        }
    }
    // What is wrong with it as a whole: base64url has no padding, and a credential has one id, and one type.
    let wholes: [(&str, Sent); 3] = [
        ("two ids", |a| a["id"] = "AAAA".into()),
        ("another type", |a| a["type"] = "password".into()),
        ("an id padded", |a| {
            let padded = format!("{}==", a["id"].as_str().unwrap());
            (a["id"], a["rawId"]) = (padded.clone().into(), padded.into());
        }),
    ];
    for (what, sent) in wholes {
        let mut wrong = made.clone();
        sent(&mut wrong);
        add(&h, &token, &id, &wrong).await.refused(400, "invalid_json");
        theirs.registers(&format!("registration: {what}"), &options, &wrong, false);
    }
    add(&h, &token, &id, &made).await.ok();
    theirs.registers("registration: right", &options, &made, true);

    let (id, options) = ask(&h).await;
    let made = device.answer(&options, 0);
    let fields = ["authenticatorData", "clientDataJSON", "signature", "userHandle"].map(|f| format!("/response/{f}"));
    for field in fields.iter().map(String::as_str).chain(["/id", "/rawId", "/type"]) {
        for malformed in malformed {
            let mut wrong = made.clone();
            *wrong.pointer_mut(field).unwrap() = malformed.into();
            verify(&h, &id, &wrong).await.refused(400, "invalid_json");
        }
    }
    for (what, sent) in wholes {
        let mut wrong = made.clone();
        sent(&mut wrong);
        verify(&h, &id, &wrong).await.refused(400, "invalid_json");
        theirs.signs_in(&format!("sign-in: {what}"), &options, &wrong, false);
    }
    verify(&h, &id, &made).await.ok();
}

/// A credential is one user's (section 7.1 step 26). Its id is no secret: another user can't take it with a
/// key of its own, nor its owner change the key.
#[tokio::test]
async fn a_credential_already_somebody_s_is_added_to_nobody() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let (owner, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let token = fresh(&h, &owner).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &owner);
    device.add(&h, &token, 0, |_| {}).await.ok();

    for user in [&other, &owner] {
        let token = fresh(&h, user).await;
        let mut copy = ByHand {
            id: device.id.clone(),
            ..ByHand::new(&PKCS_ECDSA_P256_SHA256, user)
        };
        copy.add(&h, &token, 0, |_| {}).await.refused(409, "identity_taken");
        let told = h.told(&user.id).await;
        assert!(
            told.contains(&"identity_add_refused:identity_taken".to_owned()),
            "{told:?}"
        );
        copy.sign_in(&h, 0, |_| {}).await.refused(401, REFUSED);
        // With an id of its own the same key is let in.
        copy.id = Uuid::new_v4().as_bytes().to_vec();
        copy.add(&h, &token, 0, |_| {}).await.ok();
    }
    let signed_in = device.sign_in(&h, 0, |_| {}).await;
    assert_eq!(signed_in.ok()["user"]["id"], owner.id.as_str());
}

/// A right answer with one bit changed on its way, any of them. A sign-in's is all signed, and none is let in.
/// A registration's is let in if it is still one, as `webauthn-rs` says.
#[tokio::test]
async fn an_answer_with_any_bit_changed_is_let_in_only_if_it_is_still_one() {
    // The store has no part in it, and these thousands of requests are half a minute of PostgreSQL's.
    if let Backend::Postgres(_) = BACKEND {
        return;
    }
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut theirs = Theirs::new("localhost", SITE, &user);
    let bytes = |answer: &Value, field: &str| {
        URL_SAFE_NO_PAD
            .decode(answer["response"][field].as_str().unwrap())
            .unwrap()
    };
    let flip = |answer: &mut Value, field: &str, bit: usize| {
        change(answer, field, |bytes| bytes[bit / 8] ^= 1 << (bit % 8));
    };

    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    theirs.add(&h, &token, "right", &device, 0, right).await.ok();
    let (id, options) = ask(&h).await;
    let made = device.answer(&options, 0);
    for field in ["clientDataJSON", "authenticatorData", "signature"] {
        for bit in 0..bytes(&made, field).len() * 8 {
            let mut wrong = made.clone();
            flip(&mut wrong, field, bit);
            verify(&h, &id, &wrong).await.refused(401, REFUSED);
            theirs.signs_in(&format!("bit {bit} of {field}"), &options, &wrong, false);
        }
    }

    let object = bytes(&device.made(&options, 0), "attestationObject");
    let id = find(&object, &device.id);
    let mut let_in = 0;
    for bit in 0..object.len() * 8 {
        device.id = Uuid::new_v4().as_bytes().to_vec();
        let what = match bit / 8 {
            byte if (id..id + device.id.len()).contains(&byte) => "another id".to_owned(),
            _ => format!("bit {bit}"),
        };
        let flipped = |answer: &mut Value| flip(answer, "attestationObject", bit);
        let added = theirs.add(&h, &token, &what, &device, 0, flipped).await;
        let_in += u32::from(added.status == 200);
    }
    // The AAGUID, the counter, whether it may be backed up, and the flags kept for later.
    assert_eq!(let_in, 128 + 32 + 1 + 2);
}

/// Nothing of a passkey's proof is another method's, and the proof is still good after they were tried.
#[tokio::test]
async fn a_passkey_s_proof_is_no_other_method_s() {
    let h = harness!(|_| {}, None, PASSKEYS);
    let user = h.user(json!({})).await;
    let token = fresh(&h, &user).await;
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    device.add(&h, &token, 0, |_| {}).await.ok();
    h.ask_code(&user.email).await.ok();

    let (id, options) = ask(&h).await;
    let made = device.answer(&options, 0);
    for part in [&id, &options["publicKey"]["challenge"], &made["response"]["signature"]] {
        let link = h.call("POST", "/magic-link/verify", json!({"token": part})).await;
        link.refused(401, "link_invalid");
        let body = json!({"code": part, "code_verifier": pkce().0});
        h.call("POST", "/magic-link/session", body)
            .await
            .refused(400, "invalid_grant");
        let part = part.as_str().unwrap();
        h.verify_code(&user.email, part).await.refused(401, "code_invalid");
    }
    verify(&h, &id, &made).await.ok();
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
        device.add(&framed, &token, 0, |_| {}).await.refused(401, REFUSED);
    }
    device.page = json!({"crossOrigin": false});
    device.add(&framed, &token, 0, |_| {}).await.ok();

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

    // Such a page is refused before the signature is looked at, as its steps come first.
    device.sign_in(&h, 0, forge).await.refused(401, REFUSED);

    let told = framed.told(&user.id).await;
    let said = |entry: &str| told.iter().filter(|said| *said == entry).count();
    assert_eq!(said("identity_add_refused:wrong_origin"), 6);
    assert_eq!(said("sign_in_refused:wrong_origin"), 10);
    assert_eq!(said("sign_in_refused:bad_signature"), 1);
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
    let mut device = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    // An answer to a new challenge of the user's, to send.
    let answered = async |device: &ByHand| {
        let asked = h.as_user(&token, "POST", "/passkeys/register", json!({})).await;
        let asked = asked.ok();
        let made = device.made(&asked["options"], 0);
        json!({"challenge_id": asked["challenge_id"], "credential": made, "name": "Phone"})
    };

    // Sent twice: the challenge is used up by the first.
    let body = answered(&device).await;
    h.as_user(&token, "POST", "/passkeys", body.clone()).await.ok();
    h.as_user(&token, "POST", "/passkeys", body).await.refused(401, REFUSED);

    // Another user's challenge is none of the caller's.
    let other = h.user(json!({})).await;
    let theirs = fresh(&h, &other).await;
    device.id = Uuid::new_v4().as_bytes().to_vec();
    let body = answered(&device).await;
    h.as_user(&theirs, "POST", "/passkeys", body)
        .await
        .refused(401, REFUSED);

    // Made at another origin.
    let elsewhere = ByHand {
        page: json!({"origin": "http://localhost:9999"}),
        ..device.clone()
    };
    elsewhere.add(&h, &token, 0, right).await.refused(401, REFUSED);

    // Of a credential with no id.
    let mut nameless = ByHand::new(&PKCS_ECDSA_P256_SHA256, &user);
    nameless.id.clear();
    nameless.add(&h, &token, 0, |_| {}).await.refused(401, REFUSED);

    // Run out, and the proof made again gone stale meanwhile.
    let body = answered(&device).await;
    h.advance(301);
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
    h.service.delete_expired(Duration::from_hours(1)).await.unwrap();
    assert_eq!(count().await, 1);
    // Aged rather than the clock moved: the tests share a database.
    h.db.age("passkey_challenges", "id", id.as_str().unwrap(), 2 * 86_400)
        .await;
    let deleted = h.service.delete_expired(Duration::from_hours(1)).await.unwrap();
    assert!(deleted.methods["passkeys"] >= 1, "{deleted:?}");
    assert_eq!(count().await, 0);
}

// --- the standard's own answers -------------------------------------------------------------------------------

/// The test vectors of WebAuthn Level 3 section 16: a registration's answer and a sign-in's by each of its
/// credentials, their bytes in hex, as they are printed there.
const VECTORS: &str = include_str!("../common/webauthn-vectors.json");

fn unhex(printed: &Value) -> Vec<u8> {
    bytes_of(&format!("\\x{}", printed.as_str().unwrap()).into())
}

/// Where some bytes start in others.
fn find(bytes: &[u8], part: &[u8]) -> usize {
    bytes.windows(part.len()).position(|window| window == part).unwrap()
}

/// Changes a byte of client data that is signed and that nothing reads: a member goes by another name.
fn rename_a_member(client: &mut [u8]) {
    let at = find(client, b"crossOrigin");
    client[at] = b'C';
}

/// Answers by somebody else's code, so that a server and a device of one hand can't agree on a mistake. Some
/// are refused, each for what it is: the user is not verified in many, which this method asks for; ES384, ES512 and
/// Ed448 are not offered; an attestation that wasn't asked for is let in only if it is the passkey's own; and none
/// is made in a frame.
#[tokio::test]
async fn the_standard_s_test_vectors_are_let_in_or_refused_for_what_they_are() {
    let h = harness!(|_| {}, None, EXAMPLE);
    const UNVERIFIED: Option<&str> = Some("user_not_verified");
    const INVALID: Option<&str> = Some("invalid_answer");
    const FRAMED: Option<&str> = Some("wrong_origin");
    const NOBODY_S: Option<&str> = Some("unknown_credential");
    // Why each is refused, or None: its registration as printed; if that was refused, the same credential
    // with no attestation, its user verified, on the site's own page; and its sign-in.
    let expected = [
        ("16.2", UNVERIFIED, None, UNVERIFIED),
        ("16.3", None, None, UNVERIFIED),
        ("16.4", FRAMED, None, FRAMED),
        ("16.5", FRAMED, None, None),
        ("16.6", UNVERIFIED, None, None),
        ("16.7", INVALID, None, None),
        ("16.8", UNVERIFIED, INVALID, NOBODY_S),
        ("16.9", INVALID, INVALID, NOBODY_S),
        ("16.10", INVALID, None, UNVERIFIED),
        ("16.11", UNVERIFIED, None, UNVERIFIED),
        ("16.12", UNVERIFIED, INVALID, NOBODY_S),
        ("16.13", INVALID, None, None),
        ("16.14", INVALID, None, UNVERIFIED),
        ("16.15", UNVERIFIED, None, UNVERIFIED),
        ("16.16", UNVERIFIED, None, UNVERIFIED),
    ];
    let printed: Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = printed["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), expected.len());
    for (vector, (section, as_printed, unattested, sign_in)) in vectors.iter().zip(expected) {
        assert_eq!(vector["section"], section);
        let (made, got) = (&vector["registration"], &vector["authentication"]);
        let user = h.user(json!({})).await;
        let token = fresh(&h, &user).await;
        let id = unhex(&made["credential_id"]);
        let credential = |response: Value| {
            let id = URL_SAFE_NO_PAD.encode(&id);
            json!({"id": id, "rawId": id, "type": "public-key", "response": response})
        };
        let mut theirs = Theirs::new("example.org", "https://example.org", &user);

        let options = |printed: &Value| json!({"publicKey": {"challenge": URL_SAFE_NO_PAD.encode(unhex(printed))}});
        let asked = options(&made["challenge"]);
        let mut register = async |what: &str, client: &[u8], object: &[u8]| {
            let (id, _) = enrol(&h, &token).await;
            wait_for(&h, &id, made["challenge"].as_str().unwrap()).await;
            let (client, object) = (URL_SAFE_NO_PAD.encode(client), URL_SAFE_NO_PAD.encode(object));
            let made = credential(json!({"clientDataJSON": client, "attestationObject": object}));
            let answer = add(&h, &token, &id, &made).await;
            theirs.registers(&format!("{section}: {what}"), &asked, &made, answer.status == 200);
            reason(&h, &user, "identity_add_refused", &answer).await
        };
        let (client, object) = (unhex(&made["clientDataJSON"]), unhex(&made["attestationObject"]));
        // The flags, then the counter, the AAGUID of 16 bytes and the id's length.
        let at_id = find(&object, &id);
        let (flags, aaguid) = (at_id - 23, at_id - 18);
        if as_printed.is_none() {
            // An attestation let in is checked, though none was asked for (section 8.2): a byte of its
            // signature, or of what it signs, and it is not.
            let signature = find(&object, b"\x63sig\x58") + 6;
            for (what, at) in [("signature", signature + 8), ("AAGUID", aaguid)] {
                let mut wrong = object.clone();
                wrong[at] ^= 1;
                assert_eq!(
                    register(what, &client, &wrong).await.as_deref(),
                    INVALID,
                    "{section}, its {what}"
                );
            }
            let mut wrong = client.clone();
            rename_a_member(&mut wrong);
            assert_eq!(
                register("client data", &wrong, &object).await.as_deref(),
                INVALID,
                "{section}, its client data"
            );
        }
        assert_eq!(
            register("registered", &client, &object).await.as_deref(),
            as_printed,
            "{section}, registered"
        );
        if as_printed.is_some() {
            let mut object = object.clone();
            object[flags] |= VERIFIED;
            let object = [UNATTESTED, &object[find(&object, b"\x68authData")..]].concat();
            let challenge = &asked["publicKey"]["challenge"];
            let client = json!({"type": "webauthn.create", "challenge": challenge, "origin": "https://example.org"});
            let why = register("registered with no attestation", client.to_string().as_bytes(), &object).await;
            assert_eq!(why.as_deref(), unattested, "{section}, registered with no attestation");
        }

        let (id, _) = ask(&h).await;
        wait_for(&h, &id, got["challenge"].as_str().unwrap()).await;
        let field = |name: &str| URL_SAFE_NO_PAD.encode(unhex(&got[name]));
        let handle = URL_SAFE_NO_PAD.encode(user.id.parse::<Uuid>().unwrap());
        let made = credential(
            json!({"clientDataJSON": field("clientDataJSON"), "signature": field("signature"),
            "authenticatorData": field("authenticatorData"), "userHandle": handle}),
        );
        let answer = verify(&h, &id, &made).await;
        theirs.signs_in(
            &format!("{section}: signed in"),
            &options(&got["challenge"]),
            &made,
            answer.status == 200,
        );
        let why = reason(&h, &user, "sign_in_refused", &answer).await;
        assert_eq!(why.as_deref(), sign_in, "{section}, signed in");
    }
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
    fn method(&self, store: &Arc<Recording>) -> Arc<dyn SignInMethod> {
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
        let made = method.challenge(Timestamp::now()).await.unwrap();
        let made = made["challenge_id"].as_str().unwrap();
        let db = store.db();
        db.delete("passkey_challenges", "id", CHALLENGE).await;
        let postgres = "UPDATE passkey_challenges SET id = $1::uuid WHERE id = $2::uuid";
        let sqlite = "UPDATE auth_passkey_challenges SET id = unhex(replace($1, '-', '')) \
                      WHERE id = unhex(replace($2, '-', ''))";
        db.execute(postgres, sqlite, &[CHALLENGE, made]).await;
        let Some(user) = user else { return };
        let new = NewPasskey {
            credential_id: CREDENTIAL.to_owned(),
            record: Record {
                public_key: ByHand::key(&PKCS_ECDSA_P256_SHA256).der_bytes().to_vec(),
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
            },
            name: "Phone".to_owned(),
        };
        let added = store.add_passkey(user.id, &new, Timestamp::now(), entry("identity_added"));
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
