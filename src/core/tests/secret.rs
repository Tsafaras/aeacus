use super::*;

#[test]
fn debug_never_shows_the_value() {
    let secret = Secret::new("hunter2".to_owned());
    assert_eq!(format!("{secret:?}"), "[redacted]");
    assert_eq!(format!("{:?}", Some(&secret)), "Some([redacted])");
    assert_eq!(secret.expose(), "hunter2");
}

#[test]
fn a_random_token_is_its_bytes_in_hex_and_no_two_alike() {
    let (one, other) = (random_hex::<32>(), random_hex::<32>());
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    assert!(
        one.as_ref()
            .is_some_and(|one| one.expose().len() == 64 && one.expose().bytes().all(hex))
    );
    assert_ne!(one, other);
}

// A host stores these hashes: FIPS 180-2 appendix B.1's vector holds the function to SHA-256.
#[test]
fn a_hash_is_the_sha_256_of_the_token_in_hex() {
    let hash = sha256_hex(&Secret::new("abc".to_owned()));
    assert_eq!(
        hash.expose(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
