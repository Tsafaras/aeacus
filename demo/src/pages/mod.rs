//! A module to each way to sign in the server names, and the session's: each with its page and its
//! server functions. A method added to aeacus gets a module here, a route in `app.rs` and an entry in
//! its navigation.

use leptos::prelude::*;

pub mod email_code;
pub mod magic_link;
pub mod passkeys;
pub mod providers;
pub mod session;
pub mod totp;

/// An id that goes into the API's path (a passkey's, a session's): a UUID's characters only.
#[cfg(feature = "ssr")]
pub fn checked_id(id: &str) -> Result<&str, ServerFnError> {
    let uuid = id.len() == 36 && id.chars().all(|char| char.is_ascii_hexdigit() || char == '-');
    uuid.then_some(id).ok_or_else(|| ServerFnError::new("Not an id."))
}

/// What a server function's refusal says: the API's `detail` and `code`.
pub fn refusal(error: ServerFnError) -> String {
    match error {
        ServerFnError::ServerError(message) => message,
        other => other.to_string(),
    }
}

/// The refusal of an action's last call, if it was refused: shown with or without JavaScript (without,
/// the server function's redirect carries it in the URL).
pub fn refused<S>(action: ServerAction<S>) -> impl Fn() -> Option<String> + Copy
where
    S: leptos::server_fn::ServerFn<Error = ServerFnError> + Clone + Send + Sync + 'static,
    S::Output: Send + Sync + 'static,
{
    move || {
        let error = action
            .value()
            .with(|value| value.as_ref().and_then(|result| result.as_ref().err().cloned()));
        error.map(refusal)
    }
}

/// The way in this browser last signed in with, as aeacus's cookie has it.
#[server]
pub async fn last_used() -> Result<Option<String>, ServerFnError> {
    use crate::server;
    Ok(server::api()?.cookies.last_used(&server::headers()))
}

/// Marks a way in as the one last used: `way` is its name, or `oidc:` for any provider.
#[component]
pub fn LastUsed(last: Resource<Result<Option<String>, ServerFnError>>, way: &'static str) -> impl IntoView {
    view! {
        <Suspense>
            {move || Suspend::new(async move {
                let last = last.await.ok().flatten();
                let marked = last.is_some_and(|last| last.starts_with(way));
                marked.then_some(view! { " " <span class="last-used">"Last used"</span> })
            })}
        </Suspense>
    }
}

/// Said to everyone who asked for an e-mail, whoever the address is: why none may come. The API answers
/// one held back as one sent. The minute is `AuthConfig::email_interval`'s default.
#[component]
pub fn Wait() -> impl IntoView {
    view! {
        <p>"Nothing came? An address gets one e-mail a minute, until one is used: wait a minute, then ask again."</p>
    }
}
