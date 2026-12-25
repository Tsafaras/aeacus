use sha2::{Digest as _, Sha256};

use super::*;

#[test]
fn settings_are_refused_unless_every_origin_is_secure_and_of_the_site_s_id() {
    let made = |rp_id: &str, origins: &[&str]| PasskeySettings::new(rp_id, origins).webauthn().map(|_| ());
    assert!(made("example.com", &["https://example.com"]).is_ok());
    assert!(
        made(
            "example.com",
            &["https://example.com", "https://login.example.com:8443"]
        )
        .is_ok()
    );
    assert!(made("localhost", &["http://localhost:8080"]).is_ok());
    // No origin, plain HTTP off localhost, a path, another site's domain, an id longer than the domain.
    assert!(made("example.com", &[]).is_err());
    assert!(made("example.com", &["http://example.com"]).is_err());
    assert!(made("example.com", &["https://example.com/app"]).is_err());
    assert!(made("example.com", &["https://example.com", "https://example.org"]).is_err());
    assert!(made("login.example.com", &["https://example.com"]).is_err());
    assert!(made("example.com", &["https://notexample.com"]).is_err());
    assert!(made("example.com", &["not a url"]).is_err());
}

#[test]
fn a_challenge_is_good_for_five_to_ten_minutes() {
    let with = |seconds| {
        let settings = PasskeySettings {
            lifetime: Duration::from_secs(seconds),
            ..PasskeySettings::new("example.com", &["https://example.com"])
        };
        settings.webauthn().map(|_| ())
    };
    assert!(with(299).is_err());
    assert!(with(300).is_ok());
    assert!(with(600).is_ok());
    assert!(with(601).is_err());
}

fn site() -> Webauthn {
    PasskeySettings::new("example.com", &["https://example.com"])
        .webauthn()
        .unwrap()
}

fn read(record: Value) -> Passkey {
    serde_json::from_value(record).unwrap()
}

/// A signature of ECDSA's form (`r` and `s` of 1), which is no key's, and one of RSA's that no modulus is
/// above.
const OF_ECDSA: [u8; 8] = [0x30, 6, 2, 1, 1, 2, 1, 1];
const OF_RSA: [u8; 256] = [0xff; 256];

/// An answer to the challenge, right but for its signature.
fn answer(options: &Value, eligible: bool, signature: &[u8]) -> PublicKeyCredential {
    let challenge = &options["publicKey"]["challenge"];
    let client = json!({"type": "webauthn.get", "challenge": challenge, "origin": "https://example.com"});
    let flags = if eligible { 0b1101 } else { 0b0101 };
    let data = [&Sha256::digest("example.com")[..], &[flags], &[0; 4]].concat();
    let id = URL_SAFE_NO_PAD.encode([7; 16]);
    serde_json::from_value(json!({"id": id, "rawId": id, "type": "public-key", "response": {
        "clientDataJSON": URL_SAFE_NO_PAD.encode(client.to_string()), "authenticatorData": URL_SAFE_NO_PAD.encode(data),
        "signature": URL_SAFE_NO_PAD.encode(signature), "userHandle": null}}))
    .unwrap()
}

#[test]
fn nobody_has_a_record_of_each_algorithm_a_passkey_may_have() {
    let (options, _) = site().start_passkey_registration(Uuid::nil(), "a", "a", None).unwrap();
    let options = serde_json::to_value(options).unwrap();
    let offered = options["publicKey"]["pubKeyCredParams"].as_array().unwrap();
    let mut offered: Vec<i64> = offered.iter().map(|offered| offered["alg"].as_i64().unwrap()).collect();
    let records = nobody(&URL_SAFE_NO_PAD.encode([7; 16])).into_iter().map(read);
    let mut nobody_s: Vec<i64> = records
        .map(|record| {
            assert_eq!(record.cred_id().as_slice(), [7; 16]);
            *record.cred_algorithm() as i64
        })
        .collect();
    offered.sort_unstable();
    nobody_s.sort_unstable();
    assert_eq!(nobody_s, offered);
}

/// What the time of a refusal is made of: one signature of each algorithm, and none refused before it is
/// checked by what is stored: not by the backup flag, nor by an RSA signature's size.
#[test]
fn an_answer_is_checked_as_fully_whatever_is_stored() {
    let site = site();
    let id = URL_SAFE_NO_PAD.encode([7; 16]);
    let algorithms = |records: &[Value]| {
        let of = |record: &Value| record["cred"]["cred"]["type_"].as_str().unwrap().to_owned();
        let mut algorithms: Vec<String> = records.iter().map(of).collect();
        algorithms.sort_unstable();
        algorithms
    };
    let someone_s = |mut record: Value| {
        record["cred"]["counter"] = 5.into();
        record
    };
    let stored = nobody(&id).into_iter().map(someone_s).map(Some).chain([None]);
    for (stored, eligible) in stored.flat_map(|stored| [(stored.clone(), false), (stored, true)]) {
        let (options, state) = site.start_discoverable_authentication().unwrap();
        let options = serde_json::to_value(options).unwrap();
        let records = records(&answer(&options, eligible, &OF_ECDSA), &id, stored.as_ref());
        assert_eq!(algorithms(&records), ["ES256", "ES384", "RS256"]);
        // The stored one first, and nobody's after.
        for (at, record) in records.into_iter().enumerate() {
            assert_eq!(record["cred"]["counter"] == 5, stored.is_some() && at == 0);
            let passkey = read(record);
            let rsa = matches!(passkey.get_public_key().key, COSEKeyType::RSA(_));
            let answer = answer(&options, eligible, if rsa { &OF_RSA } else { &OF_ECDSA });
            let answer = for_key(&answer, &passkey);
            assert_eq!(answer.response.signature == [0; 256], rsa);
            let checked = site.finish_discoverable_authentication_v2(&answer, state.clone(), &passkey);
            assert!(
                matches!(checked, Err(WebauthnError::AuthenticationFailure)),
                "{checked:?}"
            );
        }
    }
}

#[test]
fn an_rsa_signature_below_the_modulus_is_checked_as_it_is() {
    let rsa = read(nobody("BwcH").remove(2));
    let COSEKeyType::RSA(key) = &rsa.get_public_key().key else {
        panic!("{rsa:?}")
    };
    let below = [&key.n[..255], &[0]].concat();
    for (signature, checked) in [(&below, &below), (&key.n, &vec![0; 256])] {
        let answer = answer(&json!({"publicKey": {"challenge": "AAAA"}}), false, signature);
        assert_eq!(&for_key(&answer, &rsa).response.signature, checked);
    }
}

#[test]
fn a_name_is_one_to_sixty_four_characters_and_no_control() {
    assert_eq!(name_of(Some("  Laptop  ".to_owned())).unwrap(), "Laptop");
    assert_eq!(name_of(Some("é".repeat(64))).unwrap().chars().count(), 64);
    for refused in [
        None,
        Some(String::new()),
        Some("   ".to_owned()),
        Some("a\nb".to_owned()),
        Some("x".repeat(65)),
    ] {
        assert!(name_of(refused).is_err());
    }
}

/// The standard's own answers (WebAuthn section 16), as `tests/each/passkeys.rs` has them.
const VECTORS: &str = include_str!("../../../tests/common/webauthn-vectors.json");

pub(super) fn unhex(hex: &str) -> Vec<u8> {
    let digits: Vec<char> = hex.chars().filter(|digit| !digit.is_whitespace()).collect();
    let byte = |pair: &[char]| u8::from_str_radix(&pair.iter().collect::<String>(), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}

/// Every vector: its section, and what its registration (`true`) or its sign-in has by a name.
pub(super) fn vectors() -> Vec<(String, impl Fn(bool, &str) -> Vec<u8>)> {
    let mut printed: Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = std::mem::take(printed["vectors"].as_array_mut().unwrap());
    let vector = |vector: Value| {
        let section = vector["section"].as_str().unwrap().to_owned();
        let named = move |made: bool, name: &str| {
            let ceremony = if made { "registration" } else { "authentication" };
            unhex(vector[ceremony][name].as_str().unwrap())
        };
        (section, named)
    };
    vectors.into_iter().map(vector).collect()
}

/// Whether what reads some bytes refuses them cut short anywhere, and with each byte after, and never panics,
/// whichever byte of them is changed and to what.
pub(super) fn holds(good: &[u8], reads: impl Fn(&[u8]) -> bool) {
    assert!(reads(good));
    for end in 0..good.len() {
        assert!(!reads(&good[..end]), "cut short at {end}");
    }
    let mut changed = good.to_vec();
    for after in 0..=u8::MAX {
        changed.push(after);
        assert!(!reads(&changed), "{after} after its end");
        changed.pop();
    }
    for at in 0..good.len() {
        for byte in 0..=u8::MAX {
            changed[at] = byte;
            reads(&changed);
        }
        changed[at] = good[at];
    }
}
