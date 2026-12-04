use super::*;

#[test]
fn a_ban_s_length_is_a_duration() {
    assert_eq!(parse_duration("1h"), Some(Duration::hours(1)));
    assert_eq!(parse_duration("1h30m"), Some(Duration::minutes(90)));
    assert_eq!(parse_duration("2.5s"), Some(Duration::milliseconds(2500)));
    assert_eq!(parse_duration("0s"), Some(Duration::zero()));
    for bad in ["", "1", "h", "1d", "forever", "1h-"] {
        assert_eq!(parse_duration(bad), None, "{bad:?}");
    }
    // Parsed, but past the calendar's end from now: the ban refuses it.
    assert!(parse_duration("100000000000h").is_some());
}

#[test]
fn a_refresh_token_is_256_random_bits_and_only_its_hash_is_kept() {
    let token = new_refresh_token().unwrap();
    assert_eq!(token.expose().len(), 64);
    assert!(token.expose().chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(token, new_refresh_token().unwrap());
    // SHA-256 of "abc", as `sha256sum` gives it.
    let hashed = sha256_hex(&Secret::new("abc".to_owned()));
    assert_eq!(
        hashed.expose(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
