//! The checks of what clients send, which the core and every method share. A refusal here is
//! `invalid_request`: about what the request is, never about whose address or token it names.

use crate::core::error::AuthError;
use crate::core::secret::Secret;

/// An optional field's text: absent, `null` and empty are alike.
pub fn text(value: Option<String>) -> String {
    value.unwrap_or_default()
}

pub fn secret_text(value: Option<Secret<String>>) -> Secret<String> {
    value.unwrap_or_else(|| Secret::new(String::new()))
}

/// The check of an address, and its lower case.
pub fn email(email: &str) -> Result<String, AuthError> {
    if email.is_empty() {
        return Err(AuthError::validation("An email address is required"));
    }
    if email.len() > 255 {
        return Err(AuthError::validation("The email address is too long"));
    }
    let well_formed = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && !email
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';'))
    });
    if !well_formed {
        return Err(AuthError::validation("The email address is not one"));
    }
    Ok(email.to_lowercase())
}

/// The role a client names for its session: a short plain word, or none. Which roles there are, and
/// whether the user may have this one, is the claims hook's to say.
pub fn role(role: Option<String>) -> Result<Option<String>, AuthError> {
    let Some(role) = role.filter(|role| !role.is_empty()) else {
        return Ok(None);
    };
    let plain = role.len() <= 64
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain {
        Ok(Some(role))
    } else {
        Err(AuthError::validation("account_role is not a role's name"))
    }
}

/// The PKCE parameters of a request: a challenge, with `S256` as its method. Both are required: a link
/// lands with a code for the app to trade with its verifier, never with tokens (RFC 9700 section 2.1.2).
pub fn pkce(challenge: Option<Secret<String>>, method: Option<String>) -> Result<Secret<String>, AuthError> {
    let (challenge, method) = (
        challenge.filter(|c| !c.expose().is_empty()),
        method.filter(|m| !m.is_empty()),
    );
    match (challenge, method) {
        (None, None) => Err(AuthError::validation(
            "code_challenge and code_challenge_method (S256) are required",
        )),
        (Some(challenge), Some(method)) => {
            let value = challenge.expose();
            if !(43..=128).contains(&value.len()) {
                return Err(AuthError::validation(
                    "code_challenge must be between 43 and 128 characters",
                ));
            }
            if !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-'))
            {
                return Err(AuthError::validation(
                    "code_challenge may hold letters, digits, hyphens, periods, underscores and tildes only",
                ));
            }
            // S256 alone, as RFC 7636 section 4.3 spells it (RFC 6749 section 3.1: values are case
            // sensitive): with `plain` the challenge in the request is the verifier.
            if method != "S256" {
                return Err(AuthError::validation(format!(
                    "code_challenge_method {method:?} is not S256"
                )));
            }
            Ok(challenge)
        }
        _ => Err(AuthError::validation(
            "code_challenge and code_challenge_method go together",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_checked_and_lowered() {
        assert_eq!(email("Maria@Example.TEST").unwrap(), "maria@example.test");
        for bad in [
            "",
            "no-at",
            "@example.test",
            "a@",
            "a b@example.test",
            "a@b@c",
            "a@example.test\r\nBcc: x@y.z",
        ] {
            assert!(email(bad).is_err(), "{bad:?}");
        }
        assert!(email(&format!("{}@example.test", "a".repeat(250))).is_err());
    }

    #[test]
    fn pkce_is_a_challenge_with_s256_always() {
        let challenge = || Some(Secret::new("c".repeat(43)));
        assert!(pkce(challenge(), Some("S256".to_owned())).is_ok());
        assert!(pkce(None, None).is_err());
        assert!(pkce(challenge(), None).is_err());
        assert!(pkce(None, Some("S256".to_owned())).is_err());
        assert!(pkce(challenge(), Some("plain".to_owned())).is_err());
        // RFC 7636 section 4.3's value exactly: no other case.
        for other in ["s256", "S256 ", "sha256"] {
            assert!(pkce(challenge(), Some(other.to_owned())).is_err(), "{other}");
        }
        assert!(pkce(Some(Secret::new("short".to_owned())), Some("S256".to_owned())).is_err());
        assert!(pkce(Some(Secret::new("!".repeat(43))), Some("S256".to_owned())).is_err());
    }

    #[test]
    fn a_role_is_a_plain_word_or_none() {
        assert_eq!(role(None).unwrap(), None);
        assert_eq!(role(Some(String::new())).unwrap(), None);
        assert_eq!(
            role(Some("student_2".to_owned())).unwrap().as_deref(),
            Some("student_2")
        );
        for bad in ["Teacher!", "a b", &"a".repeat(65)] {
            assert!(role(Some(bad.to_owned())).is_err(), "{bad}");
        }
    }
}
