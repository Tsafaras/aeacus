use chrono::TimeZone;

use super::*;

/// The shared secret of both RFCs' test vectors.
const KEY: &[u8] = b"12345678901234567890";

fn at(seconds: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(seconds, 0).unwrap()
}

/// A method on a store that is never asked.
struct NoStore;

#[async_trait]
impl TotpStore for NoStore {
    async fn is_on(&self, _: Uuid) -> Result<bool, StoreError> {
        Ok(false)
    }
    async fn recovery_codes_left(&self, _: Uuid) -> Result<Option<u32>, StoreError> {
        Ok(None)
    }
    async fn save_secret(&self, _: Uuid, _: &Sealed, _: DateTime<Utc>) -> Result<bool, StoreError> {
        Ok(false)
    }
    async fn attempt(
        &self,
        _: Uuid,
        _: Option<&Secret<String>>,
        _: DateTime<Utc>,
        _: DateTime<Utc>,
    ) -> Result<Option<Attempt>, StoreError> {
        Ok(None)
    }
    async fn redeem(&self, _: Use, _: Grant, _: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        Ok(None)
    }
    async fn replace_recovery_codes(
        &self,
        _: Use,
        _: Vec<Secret<String>>,
        _: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }
    async fn remove(&self, _: Uuid, _: Option<Use>, _: DateTime<Utc>) -> Result<bool, StoreError> {
        Ok(false)
    }
    async fn delete_unconfirmed(&self, _: DateTime<Utc>, _: u32) -> Result<u64, StoreError> {
        Ok(0)
    }
    async fn count_by_key(&self) -> Result<Vec<(Option<String>, u64)>, StoreError> {
        Ok(Vec::new())
    }
}

/// A method whose one key, `k{key}`, is `key` 32 times.
fn totp(key: u8, issuer: &str) -> Totp {
    let keys = TotpKeys::new(vec![(format!("k{key}"), Secret::new([key; 32]))]).unwrap();
    Totp::new(Arc::new(NoStore), keys, TotpSettings::new(issuer)).unwrap()
}

/// RFC 4226 Appendix D: the ten HOTP values of its test secret, six digits.
#[test]
fn hotp_gives_the_values_of_rfc_4226_appendix_d() {
    let values = [
        755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489,
    ];
    for (count, value) in (0u64..).zip(values) {
        assert_eq!(hotp(KEY, count, 6), Some(value), "count {count}");
    }
}

/// RFC 6238 Appendix B, Table 1: the SHA1 rows, eight digits, with X = 30 and T0 = 0.
#[test]
fn totp_gives_the_values_of_rfc_6238_appendix_b() {
    let vectors = [
        (59, 0x1, 94_287_082),
        (1_111_111_109, 0x0235_23EC, 7_081_804),
        (1_111_111_111, 0x0235_23ED, 14_050_471),
        (1_234_567_890, 0x0273_EF07, 89_005_924),
        (2_000_000_000, 0x03F9_40AA, 69_279_037),
        // Past 2038: a time step that needs more than 32 bits of seconds (section 4.2).
        (20_000_000_000, 0x27BC_86AA, 65_353_130),
    ];
    for (seconds, step, value) in vectors {
        assert_eq!(time_step(at(seconds)), step, "T at {seconds}");
        assert_eq!(hotp(KEY, step, 8), Some(value), "TOTP at {seconds}");
    }
    // Section 4.2's example of the floor: T is 1 at 59 seconds and 2 at 60.
    assert_eq!((time_step(at(59)), time_step(at(60))), (1, 2));
}

/// What an app shows is the same value's last six digits.
fn code(step: u64) -> String {
    format!("{:06}", hotp(KEY, step, DIGITS).unwrap())
}

#[test]
fn a_code_is_of_the_server_s_step_or_one_beside_it_and_no_more() {
    let now = at(1_111_111_109);
    let step = time_step(now);
    assert_eq!(code(step), "081804");
    for near in [step - 1, step, step + 1] {
        assert_eq!(step_of(KEY, &code(near), now, 0), Ok(near));
    }
    for far in [step - 2, step + 2] {
        assert_eq!(step_of(KEY, &code(far), now, 0), Err("wrong_code"));
    }
    for not_a_code in ["", "81804", "0081804", "08180a", "081 804"] {
        assert_eq!(step_of(KEY, not_a_code, now, 0), Err("wrong_code"), "{not_a_code:?}");
    }
    assert_eq!(step_of(b"another secret", &code(step), now, 0), Err("wrong_code"));
}

/// RFC 6238 section 5.2: a code accepted is not accepted again, nor is one of a step before it.
#[test]
fn a_code_of_a_step_already_accepted_is_refused() {
    let now = at(1_111_111_109);
    let step = time_step(now);
    assert_eq!(step_of(KEY, &code(step), now, step - 1), Ok(step));
    assert_eq!(step_of(KEY, &code(step), now, step), Err("code_reused"));
    assert_eq!(step_of(KEY, &code(step - 1), now, step), Err("code_reused"));
    assert_eq!(step_of(KEY, &code(step + 1), now, step), Ok(step + 1));
}

/// RFC 4648 section 10's vectors, without the padding.
#[test]
fn base32_is_rfc_4648_s_without_padding() {
    for (text, encoded) in [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32(text.as_bytes()), encoded);
    }
    // The secret of the RFCs' vectors, as an app is given it.
    assert_eq!(base32(KEY), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
}

#[test]
fn a_secret_opens_only_under_its_key_and_for_its_user() {
    let (method, user) = (totp(7, "App"), Uuid::new_v4());
    let secret = [9u8; SECRET_BYTES];
    let Sealed { key_id, secret: sealed } = method.seal(user, &secret).unwrap();
    assert_eq!(key_id, "k7");
    let id = Some(key_id.as_str());
    // A nonce, the secret encrypted, a tag: and nowhere the secret itself.
    assert_eq!(sealed.len(), 24 + SECRET_BYTES + 16);
    assert!(!sealed.windows(4).any(|window| window == [9u8; 4]));
    assert_ne!(sealed, method.seal(user, &secret).unwrap().secret);
    assert_eq!(method.open(user, id, &sealed).unwrap().expose(), &secret);
    // Kept before keys had ids: opened by whichever key opens it.
    assert_eq!(method.open(user, None, &sealed).unwrap().expose(), &secret);
    assert!(method.open(user, Some("k8"), &sealed).is_none());
    assert!(method.open(Uuid::new_v4(), id, &sealed).is_none());
    assert!(totp(8, "App").open(user, None, &sealed).is_none());
    let mut changed = sealed.clone();
    changed[30] ^= 1;
    assert!(method.open(user, id, &changed).is_none());
    assert!(method.open(user, id, &sealed[..10]).is_none());
}

/// The newest key, the last given, seals; each opens what is under its own id.
#[test]
fn the_newest_key_seals_and_each_opens_its_own() {
    let user = Uuid::new_v4();
    let keys = |ids: &[&str]| {
        let keys = ids
            .iter()
            .map(|id| ((*id).to_owned(), Secret::new([id.len() as u8; 32])));
        TotpKeys::new(keys.collect())
    };
    let old = Totp::new(Arc::new(NoStore), keys(&["a"]).unwrap(), TotpSettings::new("App")).unwrap();
    let both = Totp::new(Arc::new(NoStore), keys(&["a", "bb"]).unwrap(), TotpSettings::new("App")).unwrap();
    let under_old = old.seal(user, &[1; SECRET_BYTES]).unwrap();
    let under_new = both.seal(user, &[1; SECRET_BYTES]).unwrap();
    assert_eq!((under_old.key_id.as_str(), under_new.key_id.as_str()), ("a", "bb"));
    assert!(both.open(user, Some("a"), &under_old.secret).is_some());
    assert!(both.open(user, None, &under_old.secret).is_some());
    assert!(both.open(user, Some("bb"), &under_old.secret).is_none());
    assert!(old.open(user, Some("bb"), &under_new.secret).is_none());
    // No key, an id twice, an id that is not one: refused.
    assert!(keys(&[]).is_err());
    assert!(keys(&["a", "a"]).is_err());
    for id in ["", "a b", "a:b", &"x".repeat(65)] {
        assert!(keys(&[id]).is_err(), "{id:?}");
    }
    assert!(keys(&["2026-12_01.k"]).is_ok());
}

#[test]
fn a_recovery_code_is_120_random_bits_and_hashed_however_it_is_typed() {
    let code = new_recovery_code().unwrap();
    let shown = code.expose();
    assert_eq!(shown.len(), 29);
    assert!(shown.split('-').all(|group| group.len() == 4), "{shown}");
    assert_ne!(code, new_recovery_code().unwrap());
    let typed = Secret::new(format!(" {} ", shown.to_lowercase().replace('-', " ")));
    assert_eq!(recovery_hash(&typed), recovery_hash(&code));
    assert_eq!(recovery_hash(&code).expose().len(), 64);
    assert_ne!(recovery_hash(&code), recovery_hash(&new_recovery_code().unwrap()));
}

#[test]
fn the_uri_is_what_an_authenticator_app_reads() {
    let uri = totp(7, "My App").uri("maria+home@example.test", "GEZDGNBV");
    assert_eq!(
        uri,
        "otpauth://totp/My%20App%3Amaria%2Bhome%40example.test?secret=GEZDGNBV&issuer=My%20App&algorithm=SHA1&digits=6\
         &period=30"
    );
}

#[test]
fn unsafe_settings_are_refused() {
    assert!(TotpSettings::new("App").validate().is_ok());
    for issuer in ["", "  ", "My:App"] {
        assert!(TotpSettings::new(issuer).validate().is_err(), "{issuer:?}");
    }
    for attempts in [0, 11] {
        let settings = TotpSettings {
            attempts,
            ..TotpSettings::new("App")
        };
        assert!(settings.validate().is_err(), "{attempts}");
    }
}
