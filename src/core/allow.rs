//! Who may sign in, and so who may sign up: a claims hook of the crate's that lets in only the addresses
//! and the domains it lists. The hook is asked after a proof and before anything is made of it (a user
//! signed up by a provider included), at every token: a user outside the list gets none, and keeps none
//! by renewing.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

use crate::core::error::AuthError;
use crate::core::input;
use crate::core::model::Json;
use crate::core::ports::{ClaimsHook, HookInput, NoHook};

/// The addresses and the domains let in, then the host's own hook, if it has one ([`AllowList::then`]).
pub struct AllowList {
    addresses: HashSet<String>,
    domains: HashSet<String>,
    then: Arc<dyn ClaimsHook>,
}

impl AllowList {
    /// Each entry an address (`ann@example.com`) or a domain (`example.com`), compared whole, in lower
    /// case as the crate keeps an address ([`input::email`]): a domain lets in its own addresses and
    /// not its subdomains' (`ann@eu.example.com` is not in `example.com`: list `eu.example.com` too), nor
    /// a domain that only ends or starts with it. Refuses an empty list, and an entry that is neither (a
    /// `*`, a leading or trailing dot).
    pub fn new(entries: &[&str]) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("the allow list is empty: it would let nobody in".to_owned());
        }
        let (mut addresses, mut domains) = (HashSet::new(), HashSet::new());
        for entry in entries {
            let not_one = || format!("{entry:?} is neither an address nor a domain");
            if entry.contains('@') {
                addresses.insert(input::email(entry).map_err(|_| not_one())?);
            } else {
                let domain = input::email(&format!("x@{entry}")).map_err(|_| not_one())?;
                let domain = domain.trim_start_matches("x@");
                let plain = !domain.starts_with('.') && !domain.ends_with('.') && !domain.contains(['*', '/']);
                if !plain {
                    return Err(not_one());
                }
                domains.insert(domain.to_owned());
            }
        }
        Ok(Self {
            addresses,
            domains,
            then: Arc::new(NoHook),
        })
    }

    /// The host's own claims hook, asked once the list lets the user in, with the same input.
    pub fn then(mut self, hook: Arc<dyn ClaimsHook>) -> Self {
        self.then = hook;
        self
    }

    /// Whether the token's address is listed, or its domain. Only an address someone proved
    /// (`email_verified`, OpenID Connect Core section 5.1): one that was not, even listed, is no sign of
    /// whose the user is.
    fn lets_in(&self, claims: &Json) -> bool {
        if claims.get("email_verified") != Some(&Value::Bool(true)) {
            return false;
        }
        let Some(Ok(email)) = claims.get("email").and_then(Value::as_str).map(input::email) else {
            return false;
        };
        // The crate's check leaves one `@`: what follows it is the domain, whole.
        let domain = email.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
        self.addresses.contains(&email) || self.domains.contains(domain)
    }
}

#[async_trait]
impl ClaimsHook for AllowList {
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError> {
        if !self.lets_in(&input.claims) {
            // Asked only of whoever proved the address: the answer is about it, never about a user.
            tracing::info!(user_id = %input.user_id, "the allow list refused a token");
            return Err(AuthError::forbidden(
                "hook_refused",
                "This address may not sign in here",
            ));
        }
        self.then.customize(input).await
    }
}

#[cfg(test)]
#[path = "tests/allow.rs"]
mod tests;
