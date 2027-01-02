//! The document and its routes: a page for each way to sign in, and the session's.

use leptos::prelude::*;
use leptos_router::components::{A, Route, Router, Routes};
use leptos_router::{SsrMode, path};

use crate::pages::{LastUsed, email_code, last_used, magic_link, passkeys, providers, session, totp};

/// Where Mailpit shows what the demo e-mailed (`compose.yaml`).
pub const MAILPIT: &str = "http://localhost:58025";

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}
nav{display:flex;gap:1rem;margin-bottom:1.5rem}form{display:flex;gap:.5rem;margin:1rem 0;flex-wrap:wrap}
input{flex:1;min-width:14rem;padding:.4rem}pre{background:#f4f4f4;padding:1rem;overflow:auto}
.last-used{background:#dbeafe;color:#1e3a8a;border-radius:.3rem;padding:.1rem .4rem;font-size:.8rem}";

/// The whole document, as the server renders it.
pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <title>"aeacus demo"</title>
                <style>{STYLE}</style>
                <AutoReload options=options.clone() />
                <HydrationScripts options />
            </head>
            <body>
                <App />
            </body>
        </html>
    }
}

#[component]
pub fn App() -> impl IntoView {
    view! {
        <Router>
            <nav>
                <A href="/">"aeacus demo"</A>
                <A href="/email-code">"E-mailed code"</A>
                <A href="/magic-link">"Magic link"</A>
                <A href="/passkeys">"Passkeys"</A>
                <A href="/providers">"Providers"</A>
                <A href="/session">"Session"</A>
                <A href="/totp">"Authenticator app"</A>
            </nav>
            <main>
                <Routes fallback=|| "Not found.">
                    // Rendered whole before it is sent: without JavaScript, nothing fills a fallback in.
                    <Route path=path!("/") view=Home ssr=SsrMode::Async />
                    <Route path=path!("/email-code") view=email_code::Page />
                    <Route path=path!("/magic-link") view=magic_link::Page />
                    <Route path=path!("/providers") view=providers::Page ssr=SsrMode::Async />
                    <Route path=path!("/session") view=session::Page ssr=SsrMode::Async />
                    <Route path=path!("/totp") view=totp::Page ssr=SsrMode::Async />
                    <Route path=path!("/passkeys") view=passkeys::Page ssr=SsrMode::Async />
                </Routes>
            </main>
        </Router>
    }
}

#[component]
fn Home() -> impl IntoView {
    let last = Resource::new(|| (), |_| last_used());
    view! {
        <h1>"Try aeacus by hand"</h1>
        <p>
            "Sign in with any made-up address, such as demo@example.test: the e-mails go to "
            <a href=MAILPIT target="_blank">"Mailpit"</a> ", not out. An address gets one e-mail a minute."
        </p>
        <ul>
            <li><A href="/email-code">"A code e-mailed and typed"</A><LastUsed last way="email_code" /></li>
            <li><A href="/magic-link">"A link e-mailed and opened"</A><LastUsed last way="magic_link" /></li>
            <li><A href="/passkeys">"A passkey: added once signed in, then signed in with, naming nobody"</A><LastUsed last way="passkeys" /></li>
            <li><A href="/providers">"An account at Google, GitLab or GitHub, which signs someone new up too"</A><LastUsed last way="oidc:" /></li>
            <li><A href="/session">"The session: its token's claims, signing out, and your other sessions, ended from here"</A></li>
            <li><A href="/totp">"A second step by an authenticator app: turned on by a QR code, asked at sign-in"</A></li>
        </ul>
    }
}
