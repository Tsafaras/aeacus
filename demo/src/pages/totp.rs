//! The second step by an authenticator app: whether it is on (`GET /totp`); turning it on after
//! proving oneself again by a passkey or an e-mailed code sent with the access token, the secret shown as
//! text and as a QR code, confirmed by a first code (`POST /totp/enroll`, `POST /totp/verify`); at sign-in,
//! the ticket of a first step traded with a code or a recovery code, or left for a passkey, which is two
//! factors by itself; new recovery codes; turning it off.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use super::{passkeys, refusal, refused};

/// A secret made and not yet confirmed, as `/totp/enroll` answered it, in base64url: kept only until
/// it is confirmed, for the page to show it again after a reload.
#[cfg(feature = "ssr")]
const ENROLL_COOKIE: &str = "demo_totp_enroll";
/// Recovery codes just made, shown once and then forgotten.
#[cfg(feature = "ssr")]
const RECOVERY_COOKIE: &str = "demo_totp_recovery";

/// What the page shows.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// The address of the user signed in, if one is.
    email: Option<String>,
    /// A first step's ticket is waiting for the second.
    ticket: bool,
    on: bool,
    recovery_left: u64,
    /// A secret made and not yet confirmed: its text, and its URI's QR code as SVG.
    enrolling: Option<(String, String)>,
    /// Recovery codes just made, shown this once.
    recovery_codes: Vec<String>,
}

#[server]
pub async fn totp_state() -> Result<State, ServerFnError> {
    use crate::server;
    use base64::Engine;
    let api = server::api()?;
    let mut state = State {
        ticket: api.cookies.ticket(&server::headers()).is_some(),
        email: signed_in_email(),
        ..State::default()
    };
    if state.email.is_some() {
        let status = api.as_user("GET", "/totp", &serde_json::Value::Null).await;
        let status = status.map_err(ServerFnError::new)?;
        state.on = status["on"].as_bool().unwrap_or_default();
        state.recovery_left = status["recovery_codes"].as_u64().unwrap_or_default();
    }
    let uri = server::request_cookie(ENROLL_COOKIE)
        .and_then(|kept| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(kept).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok());
    if let (Some(uri), false) = (uri, state.on) {
        state.enrolling = Some((secret_of(&uri), qr_svg(&uri).map_err(ServerFnError::new)?));
    }
    if let Some(codes) = server::request_cookie(RECOVERY_COOKIE).filter(|codes| !codes.is_empty()) {
        state.recovery_codes = codes.split('.').map(str::to_owned).collect();
        server::set_cookie(&api.cookie(RECOVERY_COOKIE, "", 0));
    }
    Ok(state)
}

/// The address in the access token's claims.
#[cfg(feature = "ssr")]
pub(super) fn signed_in_email() -> Option<String> {
    use crate::server;
    let claims = server::claims(&server::access_token()?)?;
    claims["email"].as_str().map(str::to_owned)
}

/// The secret of an `otpauth://` URI, as text to type into an app.
#[cfg(feature = "ssr")]
fn secret_of(uri: &str) -> String {
    let query = uri.split_once('?').map(|(_, query)| query).unwrap_or_default();
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "secret")
        .map(|(_, secret)| secret.into_owned())
        .unwrap_or_default()
}

/// The URI as a QR code, drawn as SVG in the server: no script, and nothing sent elsewhere to draw it.
#[cfg(feature = "ssr")]
fn qr_svg(uri: &str) -> Result<String, String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::new(uri.as_bytes()).map_err(|error| error.to_string())?;
    let drawn = code.render::<svg::Color>().min_dimensions(220, 220).build();
    // Without its XML declaration, to sit in the page.
    Ok(drawn.find("<svg").map_or(drawn.clone(), |at| drawn[at..].to_owned()))
}

/// A code, or a recovery code: six digits are a code. Nothing typed is neither: a passkey's fresh proof.
#[cfg(feature = "ssr")]
fn code_body(code: &str) -> serde_json::Value {
    let code = code.trim();
    if code.is_empty() {
        serde_json::json!({})
    } else if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        serde_json::json!({ "code": code })
    } else {
        serde_json::json!({ "recovery_code": code })
    }
}

/// Keeps recovery codes just answered for the page to show once.
#[cfg(feature = "ssr")]
fn show_once(api: &crate::server::Api, answer: &serde_json::Value) {
    let codes: Vec<&str> = answer["recovery_codes"]
        .as_array()
        .map(|codes| codes.iter().filter_map(|code| code.as_str()).collect())
        .unwrap_or_default();
    crate::server::set_cookie(&api.cookie(RECOVERY_COOKIE, &codes.join("."), 600));
}

/// The page a fresh proof was asked from, to go back to: one of the pages that ask, never another URL.
#[cfg(feature = "ssr")]
fn back_to(page: &str) -> &'static str {
    if page == "/passkeys" { "/passkeys" } else { "/totp" }
}

/// E-mails the user signed in a code, to prove itself again, and goes back to the page `back` (this
/// one if none). Asked with the access token, it is sent at once, without the address's interval; a
/// refusal past the hour's e-mails says how long to wait.
#[server]
pub async fn send_code(back: Option<String>) -> Result<(), ServerFnError> {
    use crate::server;
    let email = signed_in_email().ok_or_else(|| ServerFnError::new("Not signed in."))?;
    server::api()?
        .ask_code(&email, true)
        .await
        .map_err(ServerFnError::new)?;
    leptos_axum::redirect(&format!("{}?sent=1", back_to(back.as_deref().unwrap_or_default())));
    Ok(())
}

/// The e-mailed code, sent with the access token: a step added to the session (`{"auth_time"}`), or,
/// for a user with a second step, a ticket for it, which this page trades.
#[server]
pub async fn prove_again(code: String, back: Option<String>) -> Result<(), ServerFnError> {
    use crate::server;
    use aeacus::core::model::SignedIn;
    let api = server::api()?;
    let proved = api.typed_code(&code, true).await.map_err(ServerFnError::new)?;
    let next = api.keep(&proved).await;
    if let SignedIn::SecondStep { .. } = proved {
        leptos_axum::redirect(next);
    } else {
        leptos_axum::redirect(back_to(back.as_deref().unwrap_or_default()));
    }
    Ok(())
}

/// A secret for the user, after a fresh proof.
#[server]
pub async fn enroll() -> Result<(), ServerFnError> {
    use crate::server;
    use base64::Engine;
    let api = server::api()?;
    let answer = api
        .as_user("POST", "/totp/enroll", &serde_json::json!({}))
        .await
        .map_err(ServerFnError::new)?;
    let uri = answer["uri"].as_str().unwrap_or_default();
    let kept = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(uri);
    // A secret never confirmed is deleted an hour after it was made; the page forgets it before.
    server::set_cookie(&api.cookie(ENROLL_COOKIE, &kept, 600));
    leptos_axum::redirect("/totp");
    Ok(())
}

/// The first code of the app: the second step on, and its recovery codes.
#[server]
pub async fn confirm(code: String) -> Result<(), ServerFnError> {
    use crate::server;
    let api = server::api()?;
    let body = serde_json::json!({ "code": code.trim() });
    let answer = api
        .as_user("POST", "/totp/verify", &body)
        .await
        .map_err(ServerFnError::new)?;
    show_once(&api, &answer);
    server::set_cookie(&api.cookie(ENROLL_COOKIE, "", 0));
    leptos_axum::redirect("/totp");
    Ok(())
}

/// The ticket of the first step traded with a code: the session, or a step added to it when the user
/// was proving itself again.
#[server]
pub async fn second_step(code: String) -> Result<(), ServerFnError> {
    use crate::server;
    use aeacus::core::model::SignedIn;
    use aeacus::methods::totp::CodeRequest;
    let api = server::api()?;
    let refused = |error| ServerFnError::new(server::said(error));
    let typed = code_body(&code).to_string();
    let mut request: CodeRequest = aeacus::http::parse(&typed.into()).map_err(refused)?;
    request.ticket = api.cookies.ticket(&server::headers());
    let verified = api.methods.totp.verify(api.service.core(), api.origin(), request, None);
    let signed_in = verified.await.map_err(refused)?.signed_in;
    let next = api.keep(&signed_in).await;
    // A step added to the session there is: back to what it was asked for.
    leptos_axum::redirect(match signed_in {
        SignedIn::Step { .. } => "/totp",
        _ => next,
    });
    Ok(())
}

/// Ten new recovery codes, with a code, a recovery code or a passkey's fresh proof.
#[server]
pub async fn renew_codes(code: String) -> Result<(), ServerFnError> {
    use crate::server;
    let api = server::api()?;
    let answer = api
        .as_user("POST", "/totp/recovery-codes", &code_body(&code))
        .await
        .map_err(ServerFnError::new)?;
    show_once(&api, &answer);
    leptos_axum::redirect("/totp");
    Ok(())
}

/// The second step turned off, with a code, a recovery code or a passkey's fresh proof.
#[server]
pub async fn turn_off(code: String) -> Result<(), ServerFnError> {
    use crate::server;
    server::api()?
        .as_user("POST", "/totp/disable", &code_body(&code))
        .await
        .map_err(ServerFnError::new)?;
    leptos_axum::redirect("/totp");
    Ok(())
}

/// A form of one code field and its button, and the refusal of its last post.
macro_rules! code_form {
    ($action:expr, $button:expr, $placeholder:expr) => {
        code_form!($action, $button, $placeholder, true)
    };
    ($action:expr, $button:expr, $placeholder:expr, $required:expr) => {
        view! {
            <ActionForm action=$action>
                <input name="code" required=$required autocomplete="one-time-code" placeholder=$placeholder
                    aria-label="Code" />
                <button>{$button}</button>
            </ActionForm>
            <p role="alert">{refused($action)}</p>
        }
    };
}

#[component]
pub fn Page() -> impl IntoView {
    let send = ServerAction::<SendCode>::new();
    let prove = ServerAction::<ProveAgain>::new();
    let start = ServerAction::<Enroll>::new();
    let confirm = ServerAction::<Confirm>::new();
    let step = ServerAction::<SecondStep>::new();
    let renew = ServerAction::<RenewCodes>::new();
    let off = ServerAction::<TurnOff>::new();
    // Read again after each action.
    let versions = move || {
        [send.version(), prove.version(), start.version(), confirm.version()]
            .into_iter()
            .chain([step.version(), renew.version(), off.version()])
            .map(|version| version.get())
            .collect::<Vec<_>>()
    };
    let state = Resource::new(versions, |_| totp_state());
    let query = leptos_router::hooks::use_query_map();
    let sent = move || query.read().get("sent").is_some();
    let proved = Callback::new(move |()| state.refetch());

    let shown = move |state: State| {
        let codes = (!state.recovery_codes.is_empty()).then(|| {
            view! {
                <h2>"Your recovery codes"</h2>
                <p>"Shown this once: keep them somewhere safe. Each works once, in place of a code."</p>
                <pre>{state.recovery_codes.join("\n")}</pre>
            }
        });
        let body = if state.ticket {
            // Signed in, the proof is added to the session; else it makes one. Either clears the ticket.
            let passkey = if state.email.is_some() {
                view! { <passkeys::Again proved back="/totp" /> }.into_any()
            } else {
                view! { <passkeys::SignIn /> }.into_any()
            };
            view! {
                <p>"Your first step is done. Type the code your authenticator app shows, or a recovery code."</p>
                {code_form!(step, "Continue", "123456 or a recovery code")}
                <h2>"Or use a passkey"</h2>
                <p>"It is two factors by itself, so no code is asked."</p>
                {passkey}
            }
            .into_any()
        } else if state.email.is_none() {
            view! { <p>"Not signed in: sign in by an e-mailed code or a magic link first."</p> }.into_any()
        } else if state.on {
            view! {
                <p>"On, with " {state.recovery_left} " recovery codes left. Signing in asks for a code."</p>
                <p>
                    "Both of these need a code or a recovery code. Or, if the phone is lost, a passkey: use it, "
                    "then leave the field empty."
                </p>
                <passkeys::Again back="/totp" />
                <h2>"New recovery codes"</h2>
                <p>"The ones you have stop working."</p>
                {code_form!(renew, "Make new recovery codes", "123456 or a recovery code", false)}
                <h2>"Turn it off"</h2>
                {code_form!(off, "Turn it off", "123456 or a recovery code", false)}
            }
            .into_any()
        } else if let Some((secret, qr)) = state.enrolling {
            view! {
                <p>"Scan the code with your authenticator app, or type the secret into it:"</p>
                <div inner_html=qr></div>
                <pre>{secret}</pre>
                <p>"Then type the code it shows, to turn it on."</p>
                {code_form!(confirm, "Turn it on", "123456")}
            }
            .into_any()
        } else {
            view! {
                <p>"Off."</p>
                <p>
                    "Turning it on needs a fresh proof: use a passkey if you have one, or e-mail yourself a "
                    "code and type it here, then turn it on within five minutes."
                </p>
                <passkeys::Again back="/totp" />
                <ActionForm action=send>
                    <button>"E-mail me a code to " {state.email.clone()}</button>
                </ActionForm>
                <p role="alert">{refused(send)}</p>
                <Show when=sent>
                    <p role="status">"A code is on its way."</p>
                </Show>
                {code_form!(prove, "Prove it is me", "The e-mailed code")}
                <ActionForm action=start>
                    <button>"Turn on an authenticator app"</button>
                </ActionForm>
                <p role="alert">{refused(start)}</p>
            }
            .into_any()
        };
        view! { {codes} {body} }
    };

    view! {
        <h1>"Authenticator app"</h1>
        <Suspense fallback=|| "Loading…">
            {move || Suspend::new(async move {
                match state.await {
                    Ok(state) => shown(state).into_any(),
                    Err(error) => view! { <p role="alert">{refusal(error)}</p> }.into_any(),
                }
            })}
        </Suspense>
    }
}
