//! Values that must never reach a log line or a span: tokens, codes, links, keys.

use std::fmt;

use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

/// `N` bytes from the operating system's generator, in hex: a token nothing could work out. None if the
/// generator fails.
pub(crate) fn random_hex<const N: usize>() -> Option<Secret<String>> {
    let mut bytes = [0u8; N];
    SysRng.try_fill_bytes(&mut bytes).ok()?;
    Some(Secret::new(bytes.iter().map(|byte| format!("{byte:02x}")).collect()))
}

/// What is stored of a token: its SHA-256, in hex. Whoever reads the table holds no token.
pub(crate) fn sha256_hex(token: &Secret<String>) -> Secret<String> {
    let digest = Sha256::digest(token.expose().as_bytes());
    Secret::new(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A secret value. Its `Debug` says nothing of it, and it has no `Display` and no `Serialize`: whoever
/// writes it out calls [`Secret::expose`], where a reader of the code sees it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Secret<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_value() {
        let secret = Secret::new("hunter2".to_owned());
        assert_eq!(format!("{secret:?}"), "[redacted]");
        assert_eq!(format!("{:?}", Some(&secret)), "Some([redacted])");
        assert_eq!(secret.expose(), "hunter2");
    }
}
