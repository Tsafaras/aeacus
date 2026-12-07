use super::*;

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
