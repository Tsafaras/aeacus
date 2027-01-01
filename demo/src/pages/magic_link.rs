//! Signing in with a link e-mailed and opened: `POST /magic-link` with a PKCE challenge whose verifier
//! the server keeps in a cookie; the link lands on [`LANDING`] with a code, which the server trades with
//! the verifier, as `POST /magic-link/session` does.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

use super::refused;

/// Where an opened link lands: a route of the server's, not a page.
#[cfg(feature = "ssr")]
pub const LANDING: &str = "/magic-link/callback";
/// Where the desktop app's pasted link is posted.
const PASTED: &str = "/magic-link/pasted";
#[cfg(feature = "ssr")]
const VERIFIER_COOKIE: &str = "demo_verifier";

/// Asks for a link with a new PKCE challenge (RFC 7636 section 4.2, `S256`), and comes back to the page.
#[server]
pub async fn request_link(email: String) -> Result<(), ServerFnError> {
    use crate::server;
    use base64::Engine;
    use sha2::Digest;
    let api = server::api()?;
    // 32 random octets in base64url (RFC 7636 section 4.1).
    let verifier = server::random(32).map_err(ServerFnError::new)?;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&verifier));
    let body = serde_json::json!({
        "email": email,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "redirect_to": format!("{}{LANDING}", api.site),
    });
    api.post_json("/magic-link", &body).await.map_err(ServerFnError::new)?;
    // Good as long as a link is: ten minutes.
    server::set_cookie(&api.cookie(VERIFIER_COOKIE, &verifier, 600));
    leptos_axum::redirect(&format!("/magic-link?email={}", server::encode(&email)));
    Ok(())
}

#[component]
pub fn Page() -> impl IntoView {
    let request = ServerAction::<RequestLink>::new();
    let query = use_query_map();
    let email = move || query.read().get("email").unwrap_or_default();
    let error = move || query.read().get("error");

    view! {
        <h1>"Sign in with a magic link"</h1>
        <ActionForm action=request>
            <input type="email" name="email" required placeholder="demo@example.test" aria-label="E-mail" />
            <button>"E-mail me a link"</button>
        </ActionForm>
        <p role="alert">{refused(request)} {error}</p>
        <Show when=move || !email().is_empty()>
            <p role="status">"If " {email} " may sign in, a link is on its way."</p>
            <super::Wait />
        </Show>
        <p>
            "Open the link where it was asked for: its code is traded with a verifier kept there. "
            "In the desktop app, paste it here:"
        </p>
        <form method="post" action=PASTED>
            <input type="url" name="link" required aria-label="Link" />
            <button>"Open the link"</button>
        </form>
    }
}

/// The server's routes of this method: the link's landing, and the pasted link.
#[cfg(feature = "ssr")]
pub fn routes(api: crate::server::Api) -> axum::Router {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(LANDING, get(landing))
        .route(PASTED, post(pasted))
        .with_state(api)
}

/// Where a link lands, with `?code=` or why not: the code traded once with the verifier, which goes
/// whatever comes of it, and then to the session, which takes the code out of the address bar.
#[cfg(feature = "ssr")]
async fn landing(
    axum::extract::State(api): axum::extract::State<crate::server::Api>,
    headers: axum::http::HeaderMap,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> axum::response::Response {
    use crate::server;
    use aeacus::Secret;
    use aeacus::methods::magic_link::SessionRequest;
    let query = query.unwrap_or_default();
    let field = |name: &str| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let outcome = match (field("code"), server::cookie(&headers, VERIFIER_COOKIE)) {
        _ if field("error").is_some() => Err(format!(
            "The link was refused: {} ({})",
            field("error_description").unwrap_or_default(),
            field("error_code").unwrap_or_default()
        )),
        (Some(code), Some(verifier)) if !verifier.is_empty() => {
            let request = SessionRequest {
                code: Some(Secret::new(code)),
                code_verifier: Some(Secret::new(verifier)),
                account_role: None,
            };
            let (core, from) = (api.service.core(), aeacus::http::origin(api.service.config(), &headers));
            let traded = api.methods.link.trade(core, from, request, None);
            traded.await.map_err(server::said)
        }
        _ => Err("No code, or no verifier: open the link where it was asked for.".to_owned()),
    };
    let cookies = [api.cookie(VERIFIER_COOKIE, "", 0)];
    match outcome {
        Ok(signed_in) => {
            let mut response = server::see_other(server::page_after(&signed_in), &cookies);
            let keeping = api
                .cookies
                .keep(api.service.core(), &headers, &signed_in, response.headers_mut());
            keeping.await;
            response
        }
        Err(refusal) => server::see_other(&format!("/magic-link?error={}", server::encode(&refusal)), &cookies),
    }
}

/// A link pasted in the desktop app, whose verifier is in the app, not in the browser the e-mail opened
/// it in: followed only if it is this server's.
#[cfg(feature = "ssr")]
async fn pasted(
    axum::extract::State(api): axum::extract::State<crate::server::Api>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use crate::server;
    let link = url::form_urlencoded::parse(&body)
        .find(|(key, _)| key == "link")
        .map(|(_, value)| value.trim().to_owned())
        .unwrap_or_default();
    let ours = format!("{}{}/magic-link/open?", api.site, server::API);
    if link.starts_with(&ours) {
        server::see_other(&link, &[])
    } else {
        let refusal = format!("Not a link of this server: it starts with {ours}");
        server::see_other(&format!("/magic-link?error={}", server::encode(&refusal)), &[])
    }
}
