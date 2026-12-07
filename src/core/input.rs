//! The checks of what clients send, which the core and every method share. A refusal here is
//! `invalid_request`: about what the request is, never about whose address or token it names.

use crate::core::error::AuthError;
use crate::core::secret::Secret;

/// An optional field's text: absent, `null` and empty are alike.
pub fn text(value: Option<String>) -> String {
    value.unwrap_or_default()
}

/// An optional secret's text: absent, `null` and empty are alike.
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
    if is_role(&role) {
        Ok(Some(role))
    } else {
        Err(AuthError::validation("account_role is not a role's name"))
    }
}

/// A role's name: a short plain word.
fn is_role(role: &str) -> bool {
    (1..=64).contains(&role.len())
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The roles an admin gives a user: a few names, each once, in order.
pub fn roles(mut roles: Vec<String>) -> Result<Vec<String>, AuthError> {
    if roles.len() > 16 || !roles.iter().all(|role| is_role(role)) {
        return Err(AuthError::validation(
            "roles are at most 16 names of lower-case letters, digits and underscores",
        ));
    }
    roles.sort();
    roles.dedup();
    Ok(roles)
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
#[path = "tests/input.rs"]
mod tests;
