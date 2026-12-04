//! Signing in with a code e-mailed and typed: `POST /email-code`, then `POST /email-code/verify`; or
//! with a passkey, which asks for no address.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

use super::refused;

/// Asks for a code, and comes back to the page with the address, to type the code for it.
#[server]
pub async fn request_code(email: String) -> Result<(), ServerFnError> {
    use crate::server;
    let body = serde_json::json!({ "email": email });
    server::api()?
        .post_json("/email-code", &body)
        .await
        .map_err(ServerFnError::new)?;
    leptos_axum::redirect(&format!("/email-code?email={}", server::encode(&email)));
    Ok(())
}

/// Trades the code for a session, kept in cookies; or, for a user with a second step, for a ticket.
#[server]
pub async fn verify_code(email: String, code: String) -> Result<(), ServerFnError> {
    use crate::server;
    let api = server::api()?;
    let body = serde_json::json!({ "email": email, "code": code.trim() });
    let answer = api
        .post_json("/email-code/verify", &body)
        .await
        .map_err(ServerFnError::new)?;
    let (cookies, next) = api.after_first_step(&answer);
    for cookie in cookies {
        server::set_cookie(&cookie);
    }
    leptos_axum::redirect(next);
    Ok(())
}

#[component]
pub fn Page() -> impl IntoView {
    let request = ServerAction::<RequestCode>::new();
    let verify = ServerAction::<VerifyCode>::new();
    let query = use_query_map();
    let email = move || query.read().get("email").unwrap_or_default();

    view! {
        <h1>"Sign in with an e-mailed code"</h1>
        <ActionForm action=request>
            <input type="email" name="email" required placeholder="demo@example.test" aria-label="E-mail" />
            <button>"E-mail me a code"</button>
        </ActionForm>
        <p role="alert">{refused(request)}</p>
        <Show when=move || !email().is_empty()>
            // The same answer whoever the address is.
            <p role="status">"If " {email} " may sign in, a code is on its way."</p>
        </Show>
        <ActionForm action=verify>
            <input type="email" name="email" required aria-label="E-mail" value=email />
            <input name="code" required inputmode="numeric" autocomplete="one-time-code" placeholder="123456"
                aria-label="Code" />
            <button>"Sign in"</button>
        </ActionForm>
        <p role="alert">{refused(verify)}</p>
        <h2>"Or with a passkey you added"</h2>
        <super::passkeys::SignIn />
    }
}
