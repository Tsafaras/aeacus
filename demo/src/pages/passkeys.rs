//! Passkeys: the user's listed (`GET /passkeys`), one added after proving oneself again by a passkey or an
//! e-mailed code (`POST /passkeys/register`, the device, `POST /passkeys`), named again (`PATCH /passkeys/{id}`)
//! or removed as any way in (`DELETE /me/identities/{id}`); and signing in with one, naming nobody
//! (`POST /passkeys/challenge`, the device, `POST /passkeys/verify`). The device is asked by the
//! hydrated page (`crate::webauthn`); the API is called by the server functions, with the cookies.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "ssr")]
use super::checked_id;
use super::totp::{ProveAgain, SendCode};
use super::{refusal, refused};
use crate::webauthn;

/// A passkey as the page lists it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Passkey {
    id: String,
    name: String,
    created_at: String,
}

/// What the page shows.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// The address of the user signed in, if one is.
    email: Option<String>,
    passkeys: Vec<Passkey>,
}

/// A challenge: its id, and WebAuthn's `publicKey` options in JSON, for the device.
#[derive(Clone, Serialize, Deserialize)]
pub struct Challenge {
    id: String,
    public_key: String,
}

#[server]
pub async fn passkeys_state() -> Result<State, ServerFnError> {
    use crate::server;
    let email = server::access_token()
        .and_then(|token| server::claims(&token))
        .and_then(|claims| claims["email"].as_str().map(str::to_owned));
    let mut state = State {
        email,
        passkeys: Vec::new(),
    };
    if state.email.is_some() {
        let listed = server::api()?
            .as_user("GET", "/passkeys", &serde_json::Value::Null)
            .await
            .map_err(ServerFnError::new)?;
        let text = |value: &serde_json::Value, name: &str| value[name].as_str().unwrap_or_default().to_owned();
        state.passkeys = listed["passkeys"]
            .as_array()
            .map(|passkeys| {
                let shown = |passkey: &serde_json::Value| Passkey {
                    id: text(passkey, "id"),
                    name: text(passkey, "name"),
                    created_at: text(passkey, "created_at"),
                };
                passkeys.iter().map(shown).collect()
            })
            .unwrap_or_default();
    }
    Ok(state)
}

/// The challenge an answer of the API holds.
#[cfg(feature = "ssr")]
fn challenge_of(answer: &serde_json::Value) -> Challenge {
    Challenge {
        id: answer["challenge_id"].as_str().unwrap_or_default().to_owned(),
        public_key: answer["options"]["publicKey"].to_string(),
    }
}

/// The device's answer, as the browser sent it: JSON, else refused here.
#[cfg(feature = "ssr")]
fn credential_of(credential: &str) -> Result<serde_json::Value, ServerFnError> {
    serde_json::from_str(credential).map_err(|_| ServerFnError::new("The device's answer is not JSON."))
}

/// A sign-in's challenge, for anyone.
#[server]
pub async fn sign_in_challenge() -> Result<Challenge, ServerFnError> {
    use crate::server;
    let answer = server::api()?
        .post_json("/passkeys/challenge", &serde_json::json!({}))
        .await
        .map_err(ServerFnError::new)?;
    Ok(challenge_of(&answer))
}

/// What the device's answer got, kept in the cookies: the page to go to.
#[cfg(feature = "ssr")]
async fn prove(challenge_id: &str, credential: &str, signed_in: bool) -> Result<String, ServerFnError> {
    use crate::server;
    let api = server::api()?;
    let refused = |error| ServerFnError::new(server::said(error));
    let body = serde_json::json!({ "challenge_id": challenge_id, "credential": credential_of(credential)? });
    let request = aeacus::http::parse(&body.to_string().into()).map_err(refused)?;
    let (core, bearer) = (
        api.service.core(),
        server::bearer(signed_in).map_err(ServerFnError::new)?,
    );
    let passkeys = &api.methods.passkeys;
    let proved = passkeys.verify(core, api.origin(), request, bearer.as_ref());
    Ok(api.keep(&proved.await.map_err(refused)?).await.to_owned())
}

/// The device's answer traded for a session: the page to go to.
#[server]
pub async fn sign_in(challenge_id: String, credential: String) -> Result<String, ServerFnError> {
    prove(&challenge_id, &credential, false).await
}

/// The device's answer sent with the access token: the user signed in proved again, a step added to
/// its session and no new one made.
#[server]
pub async fn prove_by_passkey(challenge_id: String, credential: String) -> Result<(), ServerFnError> {
    prove(&challenge_id, &credential, true).await.map(drop)
}

/// A registration's challenge for the user signed in, after a fresh proof.
#[server]
pub async fn register_challenge() -> Result<Challenge, ServerFnError> {
    use crate::server;
    let answer = server::api()?
        .as_user("POST", "/passkeys/register", &serde_json::json!({}))
        .await
        .map_err(ServerFnError::new)?;
    Ok(challenge_of(&answer))
}

/// The passkey the device made, added with its name.
#[server]
pub async fn add(challenge_id: String, credential: String, name: String) -> Result<(), ServerFnError> {
    use crate::server;
    let body = serde_json::json!({
        "challenge_id": challenge_id, "credential": credential_of(&credential)?, "name": name.trim(),
    });
    server::api()?
        .as_user("POST", "/passkeys", &body)
        .await
        .map_err(ServerFnError::new)?;
    Ok(())
}

#[server]
pub async fn rename(id: String, name: String) -> Result<(), ServerFnError> {
    use crate::server;
    let path = format!("/passkeys/{}", checked_id(&id)?);
    let body = serde_json::json!({ "name": name.trim() });
    server::api()?
        .as_user("PATCH", &path, &body)
        .await
        .map_err(ServerFnError::new)?;
    leptos_axum::redirect("/passkeys");
    Ok(())
}

/// A passkey removed as any way in, after a fresh proof, never the last.
#[server]
pub async fn remove(id: String) -> Result<(), ServerFnError> {
    use crate::server;
    let path = format!("/me/identities/{}", checked_id(&id)?);
    server::api()?
        .as_user("DELETE", &path, &serde_json::Value::Null)
        .await
        .map_err(ServerFnError::new)?;
    leptos_axum::redirect("/passkeys");
    Ok(())
}

/// What the browser refused, and where passkeys work.
fn device_refused(error: String) -> String {
    format!("{error}. {}", webauthn::NOTE)
}

/// A sign-in by the device: the page to go to.
async fn sign_in_by_device() -> Result<String, String> {
    let challenge = sign_in_challenge().await.map_err(refusal)?;
    let credential = webauthn::get(&challenge.public_key).await.map_err(device_refused)?;
    sign_in(challenge.id, credential).await.map_err(refusal)
}

/// A fresh proof by the device.
async fn prove_by_device() -> Result<(), String> {
    let challenge = sign_in_challenge().await.map_err(refusal)?;
    let credential = webauthn::get(&challenge.public_key).await.map_err(device_refused)?;
    prove_by_passkey(challenge.id, credential).await.map_err(refusal)
}

/// A passkey made by the device and added.
async fn add_by_device(name: String) -> Result<(), String> {
    let challenge = register_challenge().await.map_err(refusal)?;
    let credential = webauthn::create(&challenge.public_key).await.map_err(device_refused)?;
    add(challenge.id, credential, name).await.map_err(refusal)
}

/// True once the page is hydrated: an effect runs only in the browser. Without the wasm the page says
/// why there is no button.
fn hydrated() -> ReadSignal<bool> {
    let (hydrated, set_hydrated) = signal(false);
    Effect::new(move || set_hydrated.set(true));
    hydrated
}

/// "Sign in with a passkey": the device offers the passkeys it keeps for the site, and no address is
/// asked.
#[component]
pub fn SignIn() -> impl IntoView {
    let hydrated = hydrated();
    let error = RwSignal::new(None::<String>);
    let navigate = leptos_router::hooks::use_navigate();
    let click = move |_| {
        let navigate = navigate.clone();
        error.set(None);
        leptos::task::spawn_local(async move {
            match sign_in_by_device().await {
                Ok(next) => navigate(&next, Default::default()),
                Err(refused) => error.set(Some(refused)),
            }
        });
    };
    view! {
        <Show when=move || hydrated.get() fallback=|| view! { <p>{webauthn::NOTE}</p> }>
            <p><button on:click=click.clone()>"Sign in with a passkey"</button></p>
        </Show>
        <p role="alert">{move || error.get()}</p>
    }
}

/// "Use a passkey", for a user signed in to prove itself again where a page asks a fresh proof:
/// once it has, `proved` runs, and the page is `back`. Nothing without the wasm: the page's e-mailed code
/// works there.
#[component]
pub fn Again(#[prop(optional)] proved: Option<Callback<()>>, back: &'static str) -> impl IntoView {
    let hydrated = hydrated();
    let done = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let navigate = leptos_router::hooks::use_navigate();
    let click = move |_| {
        let navigate = navigate.clone();
        done.set(false);
        error.set(None);
        leptos::task::spawn_local(async move {
            match prove_by_device().await {
                Ok(()) => {
                    done.set(true);
                    if let Some(proved) = proved {
                        proved.run(());
                    }
                    navigate(back, Default::default());
                }
                Err(refused) => error.set(Some(refused)),
            }
        });
    };
    view! {
        <Show when=move || hydrated.get()>
            <p><button on:click=click.clone()>"Use a passkey"</button></p>
        </Show>
        <p role="status">{move || done.get().then_some("Proved: go on within five minutes.")}</p>
        <p role="alert">{move || error.get()}</p>
    }
}

#[component]
pub fn Page() -> impl IntoView {
    let send = ServerAction::<SendCode>::new();
    let prove = ServerAction::<ProveAgain>::new();
    let rename = ServerAction::<Rename>::new();
    let remove = ServerAction::<Remove>::new();
    let added = RwSignal::new(0u32);
    let versions = move || {
        let actions = [send.version(), prove.version(), rename.version(), remove.version()];
        (actions.map(|version| version.get()), added.get())
    };
    let state = Resource::new(versions, |_| passkeys_state());
    let query = leptos_router::hooks::use_query_map();
    let sent = move || query.read().get("sent").is_some();
    let hydrated = hydrated();
    let name = RwSignal::new(String::new());
    let add_error = RwSignal::new(None::<String>);
    let add_click = move |_| {
        add_error.set(None);
        leptos::task::spawn_local(async move {
            match add_by_device(name.get_untracked()).await {
                Ok(()) => {
                    name.set(String::new());
                    added.update(|added| *added += 1);
                }
                Err(refused) => add_error.set(Some(refused)),
            }
        });
    };

    let listed = move |passkey: Passkey| {
        let (rename_id, remove_id) = (passkey.id.clone(), passkey.id);
        view! {
            <li>
                <strong>{passkey.name.clone()}</strong> ", added " {passkey.created_at}
                <ActionForm action=rename>
                    <input type="hidden" name="id" value=rename_id />
                    <input name="name" required maxlength="64" value=passkey.name aria-label="New name" />
                    <button>"Rename"</button>
                </ActionForm>
                <ActionForm action=remove>
                    <input type="hidden" name="id" value=remove_id />
                    <button>"Remove"</button>
                </ActionForm>
            </li>
        }
    };
    let shown = move |state: State| match state.email {
        None => view! {
            <p>"Not signed in. Sign in with a passkey you added, or by an e-mailed code first to add one."</p>
            <SignIn />
        }
        .into_any(),
        Some(email) => {
            let none = state.passkeys.is_empty().then_some(view! { <p>"None yet."</p> });
            let again = (!state.passkeys.is_empty()).then_some(view! { <Again back="/passkeys" /> });
            view! {
                <h2>"Your passkeys"</h2>
                {none}
                <ul>{state.passkeys.into_iter().map(listed).collect_view()}</ul>
                <p role="alert">{refused(rename)}</p>
                <p role="alert">{refused(remove)}</p>
                <h2>"Prove it is you"</h2>
                <p>
                    "Adding or removing a passkey needs a fresh proof: use a passkey you have, or e-mail "
                    "yourself a code and type it here, then add or remove within five minutes."
                </p>
                {again}
                <ActionForm action=send>
                    <input type="hidden" name="back" value="/passkeys" />
                    <button>"E-mail me a code to " {email}</button>
                </ActionForm>
                <p role="alert">{refused(send)}</p>
                <Show when=sent>
                    <p role="status">"A code is on its way."</p>
                </Show>
                <ActionForm action=prove>
                    <input type="hidden" name="back" value="/passkeys" />
                    <input name="code" required autocomplete="one-time-code" placeholder="The e-mailed code"
                        aria-label="Code" />
                    <button>"Prove it is me"</button>
                </ActionForm>
                <p role="alert">{refused(prove)}</p>
                <h2>"Add a passkey"</h2>
                <Show when=move || hydrated.get() fallback=|| view! { <p>{webauthn::NOTE}</p> }>
                    <form on:submit=move |event| {
                        event.prevent_default();
                        add_click(());
                    }>
                        <input name="name" required maxlength="64" placeholder="This laptop" aria-label="Name"
                            bind:value=name />
                        <button>"Add a passkey"</button>
                    </form>
                </Show>
                <p role="alert">{move || add_error.get()}</p>
            }
            .into_any()
        }
    };

    view! {
        <h1>"Passkeys"</h1>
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
