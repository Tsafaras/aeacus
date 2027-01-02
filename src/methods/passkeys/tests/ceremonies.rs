use uuid::Uuid;

use super::super::tests::vectors;
use super::super::*;
use super::*;

/// The site the standard's vectors are of, and the page that frames it in one (section 16).
fn site() -> Site {
    let settings = PasskeySettings {
        framed_by: vec!["https://example.com".to_owned()],
        rp_name: Some("Example".to_owned()),
        ..PasskeySettings::new("example.org", &["https://example.org"])
    };
    settings.site().unwrap()
}

fn user() -> User {
    let now = Timestamp::now();
    User {
        id: Uuid::from_bytes([7; 16]),
        email: "a@example.test".to_owned(),
        confirmed_at: None,
        email_sent_at: None,
        last_sign_in_at: None,
        app_metadata: Default::default(),
        user_metadata: Default::default(),
        created_at: now,
        updated_at: now,
        ban: Default::default(),
        signed_up: false,
        language: None,
    }
}

#[test]
fn a_ceremony_asks_for_what_the_standard_has_and_no_more() {
    let held = Listed {
        id: Uuid::nil(),
        credential_id: "BwcHBw".to_owned(),
        name: "Phone".to_owned(),
        created_at: Timestamp::now(),
    };
    let challenge = [7; 32];
    assert_eq!(
        site().creation(&user(), &[held], &challenge),
        json!({"publicKey": {
            "rp": {"id": "example.org", "name": "Example"},
            "user": {"id": "BwcHBwcHBwcHBwcHBwcHBw", "name": "a@example.test", "displayName": "a@example.test"},
            "challenge": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -8},
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -257}
            ],
            "timeout": 300_000,
            "excludeCredentials": [{"type": "public-key", "id": "BwcHBw"}],
            "authenticatorSelection": {
                "residentKey": "required", "requireResidentKey": true, "userVerification": "required"
            },
            "attestation": "none",
            "extensions": {
                "credentialProtectionPolicy": "userVerificationRequired",
                "enforceCredentialProtectionPolicy": false, "credProps": true
            }
        }})
    );
    assert_eq!(
        site().request(&challenge),
        json!({"publicKey": {
            "challenge": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "timeout": 300_000,
            "rpId": "example.org",
            "allowCredentials": [],
            "userVerification": "required"
        }})
    );
}

#[test]
fn an_answer_is_read_as_a_browser_writes_it_and_not_otherwise() {
    let sent = |id: &str, raw_id: &str, kind: &str, handle: Value| {
        let sent = json!({"id": id, "rawId": raw_id, "type": kind, "authenticatorAttachment": "platform",
            "clientExtensionResults": {"credProps": {"rk": true}}, "response": {
                "clientDataJSON": "AAAA", "authenticatorData": "AAA", "signature": "", "userHandle": handle}});
        serde_json::from_value::<Credential<Assertion>>(sent)
    };
    let good = sent("BwcH", "BwcH", "public-key", "Bw".into()).unwrap();
    assert_eq!(
        (good.id, good.response.user_handle),
        (vec![7; 3], Some(Base64Url(vec![7])))
    );
    let Assertion {
        client_data,
        authenticator_data,
        signature,
        ..
    } = good.response;
    assert_eq!(
        (client_data.0, authenticator_data.0, signature.0),
        (vec![0; 3], vec![0; 2], vec![])
    );
    let nobody_s = sent("BwcH", "BwcH", "public-key", Value::Null).unwrap();
    assert_eq!(nobody_s.response.user_handle, None);

    for (id, raw_id, kind) in [
        ("BwcH", "AAAA", "public-key"),
        ("BwcH", "BwcH", "password"),
        ("BwcHBw==", "BwcHBw==", "public-key"),
    ] {
        assert!(sent(id, raw_id, kind, Value::Null).is_err(), "{id} {raw_id} {kind}");
    }
    // The answer to the other ceremony is none to this one.
    let made = json!({"id": "", "rawId": "", "type": "public-key",
        "response": {"clientDataJSON": "AAAA", "attestationObject": "AAAA"}});
    assert!(serde_json::from_value::<Credential<Attestation>>(made.clone()).is_ok());
    assert!(serde_json::from_value::<Credential<Assertion>>(made).is_err());
}

/// The client data of an answer to a challenge of three zero bytes, or why it is refused.
fn page(client_data: &[u8]) -> Result<(), Why> {
    site().page(client_data, "webauthn.get", &[0; 3], &[])
}

/// Sections 7.1 steps 5 and 6 and 7.2 steps 8 and 9.
#[test]
fn client_data_is_an_object_in_utf_8() {
    let good = r#"{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.org"}"#;
    let marked = |marks: usize| ["\u{feff}".repeat(marks), good.to_owned()].concat();
    assert_eq!(page(good.as_bytes()), Ok(()));
    assert_eq!(page(marked(1).as_bytes()), Ok(()));
    assert_eq!(page(format!(" \n{good}\t").as_bytes()), Ok(()));
    // What is no UTF-8 is read as U+FFFD: it harms nothing in a member that nothing reads, and is no origin.
    let with = |origin: &[u8], more: &[u8]| [&good.as_bytes()[..52], origin, b"\",\"more\":\"", more, b"\"}"].concat();
    assert_eq!(page(&with(b"https://example.org", b"\xff")), Ok(()));
    assert_eq!(page(&with(b"https://example.org\xff", b"")), Err("wrong_origin"));

    for refused in [
        String::new(),
        "null".to_owned(),
        marked(2),
        format!("{good}{good}"),
        // As serde would read it too: the members by their places, one of them twice, and one of another type.
        r#"["webauthn.get","AAAA","https://example.org",null,null]"#.to_owned(),
        good.replace(r#""type""#, r#""type":"webauthn.get","type""#),
        good.replace(r#""type""#, r#""crossOrigin":"false","type""#),
        good.replace(r#""type""#, r#""topOrigin":["https://example.org"],"type""#),
        good.replace("challenge", "Challenge"),
    ] {
        assert_eq!(page(refused.as_bytes()), Err(INVALID), "{refused}");
    }
    for (said, instead, why) in [
        ("webauthn.get", "webauthn.create", "wrong_ceremony"),
        ("AAAA", "AAAA=", "wrong_challenge"),
        ("AAAA", "", "wrong_challenge"),
        ("https://example.org", "https://example.org/", "wrong_origin"),
        ("https://example.org", "https://example.org:443", "wrong_origin"),
        ("https://example.org", "null", "wrong_origin"),
    ] {
        assert_eq!(page(good.replace(said, instead).as_bytes()), Err(why), "{instead}");
    }
}

/// The standard's own attestation objects (section 16), with no attestation and the user verified, which most
/// don't say: one is read whole or not at all, and nothing panics whichever bit of it is changed.
#[test]
fn an_attestation_object_is_read_whole_or_not_at_all() {
    for (section, vector) in vectors() {
        let (id, challenge) = (vector(true, "credential_id"), vector(true, "challenge"));
        let client = json!({"type": "webauthn.create", "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://example.org"});
        let registered = |object: &[u8]| {
            let response = Attestation {
                client_data: Base64Url(client.to_string().into()),
                object: Base64Url(object.to_vec()),
            };
            site().registered(
                &Credential {
                    id: id.clone(),
                    response,
                },
                &challenge,
            )
        };
        // The authenticator data is the end of it, with its name and its length before.
        let printed = vector(true, "attestationObject");
        let at = printed.windows(9).position(|part| part == b"\x68authData").unwrap();
        let mut made = [b"\xa3\x63fmt\x64none\x67attStmt\xa0", &printed[at..]].concat();
        let flags = made.len() - object(&made).unwrap().2.len() + 32;
        made[flags] |= VERIFIED;

        let record = registered(&made);
        if ["16.8", "16.9", "16.12"].contains(&section.as_str()) {
            // ES384, ES512 and Ed448: not offered.
            assert_eq!(record, Err(INVALID), "{section}");
            continue;
        }
        let record = record.unwrap();
        assert!(made.ends_with(&record.public_key), "{section}");
        assert_eq!(record.backup_eligible, made[flags] & ELIGIBLE != 0, "{section}");
        assert_eq!(record.backup_state, made[flags] & BACKED_UP != 0, "{section}");
        assert_eq!(record.sign_count, 0, "{section}");

        for end in 0..made.len() {
            assert_eq!(registered(&made[..end]), Err(INVALID), "{section}, up to {end}");
        }
        assert_eq!(registered(&[&made[..], &[0]].concat()), Err(INVALID), "{section}");
        for at in 0..made.len() {
            for bit in 0..8 {
                made[at] ^= 1 << bit;
                let _ = registered(&made);
                made[at] ^= 1 << bit;
            }
        }
    }
}
