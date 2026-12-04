//! The second step's server and an authenticator app, for the tests that turn it on.

use std::sync::Arc;

use aeacus::Secret;
use aeacus::methods::totp::store::TotpStore;
use aeacus::methods::totp::{Totp, TotpKeys, TotpSettings};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// The tests' key: its id, and its bytes.
pub const KEY: (&str, [u8; 32]) = ("test-1", [7; 32]);

/// The second step on these keys, oldest first.
pub fn totp_with(store: Arc<dyn TotpStore>, required: bool, keys: &[(&str, [u8; 32])]) -> Arc<Totp> {
    let settings = TotpSettings {
        required,
        ..TotpSettings::new("Test App")
    };
    let keys = keys.iter().map(|(id, key)| ((*id).to_owned(), Secret::new(*key)));
    Arc::new(Totp::new(store, TotpKeys::new(keys.collect()).unwrap(), settings).unwrap())
}

/// The second step on the tests' key.
pub fn totp(store: Arc<dyn TotpStore>, required: bool) -> Arc<Totp> {
    totp_with(store, required, &[KEY])
}

/// A secret as an app reads it: RFC 4648's base 32.
pub fn unbase32(text: &str) -> Vec<u8> {
    let (mut bytes, mut buffer, mut held) = (Vec::new(), 0u32, 0);
    for letter in text.bytes() {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'2'..=b'7' => letter - b'2' + 26,
            other => panic!("{other} is no base 32"),
        };
        buffer = (buffer << 5) | u32::from(value);
        held += 5;
        if held >= 8 {
            held -= 8;
            bytes.push((buffer >> held) as u8);
        }
    }
    bytes
}

/// The code an app shows at a time: RFC 6238 with its defaults, written here apart from the crate's.
pub fn code_at(secret: &[u8], seconds: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).unwrap();
    mac.update(&((seconds / 30) as u64).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0xf) as usize;
    let number = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", number % 1_000_000)
}
