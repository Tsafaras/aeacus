//! Signing in with a provider (Google, GitLab, GitHub): links to `GET /oidc/{provider}/start`, and
//! the server's `Landing` (`server.rs`), which keeps the session. No form and no server function:
//! the browser goes to the provider and comes back by navigations. Someone new is signed up by the
//! address the provider verified.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

/// A provider's name as people know it; one the demo does not know, as the API has it.
pub fn title(name: &str) -> &str {
    match name {
        "google" => "Google",
        "gitlab" => "GitLab",
        "github" => "GitHub",
        other => other,
    }
}

#[component]
pub fn Page() -> impl IntoView {
    let query = use_query_map();
    let refused = move || query.read().get("error");
    // Full page loads (`rel="external"`): the links are the API's routes, not pages of the router's.
    let last = Resource::new(|| (), |_| super::last_used());
    let links = |name: &'static str, way: &'static str| {
        let start = format!("/auth/v1/oidc/{name}/start");
        view! {
            <li>
                <a href=start.clone() rel="external">"Continue with " {title(name)}</a>
                <super::LastUsed last way />
                ", or once signed in: "
                <a href=format!("{start}?intent=again") rel="external">"prove yourself again"</a>
                ", "
                <a href=format!("{start}?intent=link") rel="external">"link this account"</a>
            </li>
        }
    };

    view! {
        <h1>"Sign in with a provider"</h1>
        <ul>
            {links("google", "oidc:google")}
            {links("gitlab", "oidc:gitlab")}
            {links("github", "oidc:github")}
        </ul>
        <p role="alert">{refused}</p>
        <p>
            "Each needs an OAuth client of your own: set its " <code>"_CLIENT_ID"</code> " and "
            <code>"_CLIENT_SECRET"</code> " in " <code>"demo/.env"</code>
            " (see " <code>"demo/.env.example"</code> "). Without them its links answer 404."
        </p>
        <p>
            "GitHub issues no ID token, so it cannot say when you authenticated: the demo takes its "
            "weaker proof again (" <code>"Provider::weak_proof_again"</code> "), a new round trip that "
            "comes back as the account already linked. GitLab's preset takes it too: GitLab does "
            "not record every sign-in, so its sign-in time cannot be held to the proof. Linking "
            "needs a fresh proof first: any of the above, or a passkey."
        </p>
        <super::passkeys::Again back="/providers" />
    }
}
