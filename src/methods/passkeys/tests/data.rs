use sha2::{Digest as _, Sha256};

use super::super::tests::{holds, vectors};
use super::*;

/// Authenticator data for `example.org`, its counter at 7, with these flags and what follows.
fn data(flags: u8, rest: &[&[u8]]) -> Vec<u8> {
    [&Sha256::digest("example.org")[..], &[flags, 0, 0, 0, 7], &rest.concat()].concat()
}

fn read(bytes: &[u8]) -> bool {
    Data::read(bytes).is_some()
}

/// The standard's own (section 16): what a device made by somebody else says.
#[test]
fn the_standard_s_authenticator_data_is_read_and_only_whole() {
    for (section, vector) in vectors() {
        let (made, id) = (vector(true, "attestationObject"), vector(true, "credential_id"));
        // The last member of the attestation object, after its name and the length, of a byte or two.
        let name = b"hauthData";
        let at = made.windows(name.len()).position(|part| part == name).unwrap() + name.len();
        let made = &made[if made[at] == 0x58 { at + 2 } else { at + 3 }..];
        let signed_in = vector(false, "authenticatorData");
        for (bytes, id) in [(made, Some(&id[..])), (&signed_in, None)] {
            let data = Data::read(bytes).unwrap();
            assert_eq!(data.rp_id_hash[..], Sha256::digest("example.org")[..], "{section}");
            assert!(data.has(PRESENT), "{section}");
            assert_eq!(data.made.map(|made| made.id), id, "{section}");
            holds(bytes, read);
        }
    }
}

#[test]
fn each_flag_says_what_it_says_and_what_follows() {
    let bytes = data(PRESENT | ELIGIBLE, &[]);
    let read_back = Data::read(&bytes).unwrap();
    assert!(read_back.has(PRESENT) && read_back.has(ELIGIBLE));
    assert!(!read_back.has(VERIFIED) && !read_back.has(BACKED_UP));
    assert_eq!(read_back.sign_count, 7);

    // A credential is its AAGUID, its id's length, its id and its key, which is any item here.
    let credential: &[&[u8]] = &[&[0; 16], &[0, 2, 9, 9], &[0xa0]];
    let extensions: &[u8] = b"\xa1\x63abc\xf5";
    holds(&data(CREATED, credential), read);
    holds(&data(EXTENDED, &[extensions]), read);
    let both = data(CREATED | EXTENDED, &[&credential.concat(), extensions]);
    holds(&both, read);
    let made = Data::read(&both).unwrap().made.unwrap();
    assert_eq!((made.id, made.public_key), (&[9, 9][..], &[0xa0][..]));

    // What a flag says is there and is not, and what is there and no flag says so.
    assert!(!read(&data(CREATED, &[])) && !read(&data(EXTENDED, &[])));
    assert!(!read(&data(0, credential)) && !read(&data(CREATED, &[&both[37..]])));
    // An id longer than what is left, and extensions that are no map, or not in canonical form.
    assert!(!read(&data(CREATED, &[&[0; 16], &[0xff, 0xff], &[9; 40]])));
    for no_map in [
        &b"\x80"[..],
        b"\x63abc",
        b"\xf6",
        b"\xa2\x61b\x00\x61a\x00",
        b"\xa1\x00\xc0\x00",
    ] {
        assert!(!read(&data(EXTENDED, &[no_map])), "{no_map:?}");
    }
}
