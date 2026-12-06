//! Signing in with Google, a provider: a link to `GET /oidc/google/start`, and the server's `Landing`
//! (`server.rs`), which keeps the session. No form and no server function: the browser goes to Google
//! and comes back by navigations. Someone new is signed up by the address Google verified.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

#[component]
pub fn Page() -> impl IntoView {
    let query = use_query_map();
    let refused = move || query.read().get("error");

    view! {
        <h1>"Sign in with Google"</h1>
        // A full page load (`rel="external"`): the link is the API's route, not a page of the router's.
        // With no `redirect_to`, the sign-in is started for this page (the request's `Referer`).
        <p><a href="/auth/v1/oidc/google/start" rel="external">"Continue with Google"</a></p>
        <p role="alert">{refused}</p>
        <p>
            "It needs an OAuth client of your own: set " <code>"GOOGLE_CLIENT_ID"</code> " and "
            <code>"GOOGLE_CLIENT_SECRET"</code> " in " <code>"demo/.env"</code>
            " (see " <code>"demo/.env.example"</code> "). Without them the link answers 404."
        </p>
    }
}
