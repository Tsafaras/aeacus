//! The session kept in the cookies: whose it is and by which ways they sign in (`GET /me/identities`, a
//! passkey by its name of `GET /passkeys`), whether they have a second step (`GET /totp`), its access token's
//! claims, and signing out, which ends it as `POST /session/revoke` does (RFC 7009) and clears the cookies
//! (`SessionCookies::sign_out`). The language of the user's e-mails (`PATCH /me`). And the user's sessions
//! (`GET /session`): one ended (`DELETE /session/{id}`), or all the others (`DELETE
//! /session?scope=others`), after a fresh proof. Where the API
//! wants one (RFC 9470 section 3, `insufficient_user_authentication`) the page e-mails a code, asks for it,
//! and with it ends what was asked: the user presses a button, types a code, and it is done.

use leptos::prelude::*;
use leptos_router::hooks::use_query_map;
use serde::{Deserialize, Serialize};

use super::{passkeys, refused};

/// The API's refusal for want of a fresh proof (RFC 9470 section 3).
#[cfg(feature = "ssr")]
const STALE_PROOF: &str = "insufficient_user_authentication";

/// A session as the page lists it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    id: String,
    /// What it was last used on, and from where: what the client said of itself.
    device_name: Option<String>,
    address: Option<String>,
    created_at: String,
    refreshed_at: Option<String>,
    amr: String,
    /// The one this page was asked from.
    current: bool,
}

/// What the page shows of a user signed in.
#[derive(Clone, Serialize, Deserialize)]
pub struct State {
    /// The access token's claims, pretty.
    claims: String,
    email: String,
    /// The language of the user's e-mails, if one is known, and those there are.
    language: Option<String>,
    languages: Vec<String>,
    /// Each way in the user has and since when, the oldest first, or why the API would not list them.
    ways: Result<Vec<String>, String>,
    /// Whether the authenticator app is on, or why the API would not say.
    second_step: Result<bool, String>,
    /// The user's sessions, the newest first, or why the API would not list them.
    sessions: Result<Vec<Session>, String>,
}

/// The claims and the sessions, or none when signed out.
#[server]
pub async fn session_state() -> Result<Option<State>, ServerFnError> {
    use crate::server;
    use serde_json::Value;
    let Some(claims) = server::access_token().and_then(|token| server::claims(&token)) else {
        return Ok(None);
    };
    let text = |value: &Value, name: &str| value[name].as_str().map(str::to_owned);
    let shown = |session: &Value| Session {
        id: text(session, "id").unwrap_or_default(),
        device_name: text(session, "device_name"),
        address: text(session, "address"),
        created_at: text(session, "created_at").unwrap_or_default(),
        refreshed_at: text(session, "refreshed_at"),
        amr: session["amr"]
            .as_array()
            .map(|amr| amr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
            .unwrap_or_default(),
        current: session["current"].as_bool().unwrap_or_default(),
    };
    let api = server::api()?;
    // A passkey's name is its method's to tell, by the way in's id.
    let passkeys = api.as_user("GET", "/passkeys", &Value::Null).await;
    let name_of = |id: &Value| {
        let passkeys = passkeys.as_ref().ok()?["passkeys"].as_array()?;
        passkeys.iter().find(|passkey| passkey["id"] == *id)?["name"].as_str()
    };
    let way = |way: &Value| {
        let of = |name| way[name].as_str().unwrap_or_default();
        let shown = match of("kind") {
            "email" => format!("Email, by code or link: {}", of("subject")),
            "passkeys" => format!("Passkey: {}", name_of(&way["id"]).unwrap_or("unnamed")),
            kind => match way["provider"].as_str() {
                Some(provider) => super::providers::title(provider).to_owned(),
                None => kind.to_owned(),
            },
        };
        format!("{shown}, since {}", of("created_at"))
    };
    let second_step = api.as_user("GET", "/totp", &Value::Null).await;
    let second_step = second_step.map(|totp| totp["on"].as_bool().unwrap_or_default());
    let ways = api.as_user("GET", "/me/identities", &Value::Null).await;
    let ways = ways.map(|ways| ways["identities"].as_array().into_iter().flatten().map(way).collect());
    let listed = api.as_user("GET", "/session", &Value::Null).await;
    let sessions = listed.map(|listed| {
        let sessions = listed["sessions"].as_array();
        sessions
            .map(|sessions| sessions.iter().map(shown).collect())
            .unwrap_or_default()
    });
    let token = server::access_token().map(aeacus::Secret::new);
    let caller = api.service.authenticate(token.as_ref()).await;
    Ok(Some(State {
        language: caller.ok().and_then(|caller| Some(caller.user.language?.to_string())),
        languages: api.service.core().languages().iter().map(ToString::to_string).collect(),
        claims: serde_json::to_string_pretty(&claims).unwrap_or_default(),
        email: text(&claims, "email").unwrap_or_default(),
        ways,
        second_step,
        sessions,
    }))
}

/// Chooses the language of the user's e-mails, or, with nothing, leaves it to the next sign-in.
#[server]
pub async fn choose_language(language: String) -> Result<(), ServerFnError> {
    let language = Some(language).filter(|language| !language.is_empty());
    let change = serde_json::json!({ "language": language });
    let changed = crate::server::api()?.as_user("PATCH", "/me", &change).await;
    changed.map(|_| ()).map_err(ServerFnError::new)
}

/// What a language calls itself, for those aeacus has; any other, by its tag.
fn language_name(tag: &str) -> String {
    match tag {
        "en" => "English",
        "el" => "Ελληνικά",
        other => other,
    }
    .to_owned()
}

#[server]
pub async fn sign_out() -> Result<(), ServerFnError> {
    use crate::server;
    server::sign_out(&server::api()?).await.map_err(ServerFnError::new)
}

/// What a button asked to end: `others`, or one session by its id.
#[cfg(feature = "ssr")]
const OTHERS: &str = "others";

/// Ends what was asked, as the API does.
#[cfg(feature = "ssr")]
async fn end(api: &crate::server::Api, asked: &str) -> Result<(), ServerFnError> {
    let path = match asked {
        OTHERS => "/session?scope=others".to_owned(),
        id => format!("/session/{}", super::checked_id(id)?),
    };
    let ended = api.as_user("DELETE", &path, &serde_json::Value::Null).await;
    ended.map(|_| ()).map_err(ServerFnError::new)
}

/// Ends what was asked; or, where the API wants a fresh proof first, e-mails the user a code for one
/// and comes back to ask for it, what was asked kept in the address: the code's form ends it.
#[cfg(feature = "ssr")]
async fn end_or_ask(asked: &str) -> Result<(), ServerFnError> {
    use crate::server;
    let api = server::api()?;
    match end(&api, asked).await {
        Ok(()) => leptos_axum::redirect("/session"),
        Err(ServerFnError::ServerError(refusal)) if refusal.contains(STALE_PROOF) => {
            let email = super::totp::signed_in_email().ok_or_else(|| ServerFnError::new("Not signed in."))?;
            // Asked with the access token: sent at once.
            api.ask_code(&email, true).await.map_err(ServerFnError::new)?;
            leptos_axum::redirect(&format!("/session?confirm={asked}"));
        }
        Err(refused) => return Err(refused),
    }
    Ok(())
}

/// Ends one of the user's sessions, another device's.
#[server]
pub async fn end_session(id: String) -> Result<(), ServerFnError> {
    end_or_ask(&id).await
}

/// Ends every session of the user's but this one.
#[server]
pub async fn end_others() -> Result<(), ServerFnError> {
    end_or_ask(OTHERS).await
}

/// The e-mailed code, sent with the access token, and then what was asked before it: one step for the
/// user. A user with a second step makes that one first, on its page, and asks again.
#[server]
pub async fn confirm(code: String, asked: String) -> Result<(), ServerFnError> {
    use crate::server;
    use aeacus::core::model::SignedIn;
    let api = server::api()?;
    let proved = api.typed_code(&code, true).await.map_err(ServerFnError::new)?;
    let next = api.keep(&proved).await;
    if let SignedIn::SecondStep { .. } = proved {
        leptos_axum::redirect(next);
        return Ok(());
    }
    end(&api, &asked).await?;
    leptos_axum::redirect("/session");
    Ok(())
}

#[component]
pub fn Page() -> impl IntoView {
    let sign_out = ServerAction::<SignOut>::new();
    let end = ServerAction::<EndSession>::new();
    let others = ServerAction::<EndOthers>::new();
    let confirm = ServerAction::<Confirm>::new();
    let language = ServerAction::<ChooseLanguage>::new();
    // Read again after each action.
    let versions = move || {
        let actions = [
            sign_out.version(),
            end.version(),
            others.version(),
            confirm.version(),
            language.version(),
        ];
        actions.map(|version| version.get())
    };
    let state = Resource::new(versions, |_| session_state());
    let query = use_query_map();
    // The provider whose account was just linked (`Landing::linked`, in `server.rs`).
    let linked = move || query.read().get("linked");
    // What a button asked that waits for a fresh proof.
    let asked = move || query.read().get("confirm");
    // Proved by a passkey: what was asked is asked again, and now done.
    let proved = Callback::new(move |()| match asked() {
        Some(id) if id != "others" => drop(end.dispatch(EndSession { id })),
        Some(_) => drop(others.dispatch(EndOthers {})),
        None => {}
    });

    let listed = move |session: Session| {
        let device = session.device_name.unwrap_or_else(|| "An unknown device".to_owned());
        let address = session.address.map(|address| format!(", from {address}"));
        let renewed = session.refreshed_at.map(|at| format!(", last renewed {at}"));
        let here = session.current.then_some(view! { <em>" This one."</em> });
        // This one is ended by signing out, which asks no proof: whoever holds a token may give it up.
        let end_it = if session.current {
            view! {
                <ActionForm action=sign_out>
                    <button>"Sign out"</button>
                </ActionForm>
            }
            .into_any()
        } else {
            view! {
                <ActionForm action=end>
                    <input type="hidden" name="id" value=session.id />
                    <button>"End it"</button>
                </ActionForm>
            }
            .into_any()
        };
        view! {
            <li>
                <strong>{device}</strong> {address} "." {here}
                <br />
                "Signed in " {session.created_at} {renewed} ", by " <code>{session.amr}</code> "."
                {end_it}
            </li>
        }
    };
    let shown = move |state: State| {
        let sessions = match state.sessions {
            Ok(sessions) => {
                let alone = sessions.len() < 2;
                view! {
                    <ul>{sessions.into_iter().map(listed).collect_view()}</ul>
                    <ActionForm action=others>
                        <button disabled=alone>"End all the others"</button>
                    </ActionForm>
                }
                .into_any()
            }
            Err(refusal) => view! { <p role="alert">{refusal}</p> }.into_any(),
        };
        let ways = match state.ways {
            Ok(ways) => {
                let ways = ways.into_iter().map(|way| view! { <li>{way}</li> });
                view! { <ul>{ways.collect_view()}</ul> }.into_any()
            }
            Err(refusal) => view! { <p role="alert">{refusal}</p> }.into_any(),
        };
        let second_step = match state.second_step {
            Ok(true) => {
                view! { <p>"Authenticator app: on. It is asked after a way in, and is none by itself."</p> }.into_any()
            }
            Ok(false) => view! { <p>"Authenticator app: off."</p> }.into_any(),
            Err(refusal) => view! { <p role="alert">{refusal}</p> }.into_any(),
        };
        let chosen = state.language;
        let choices = state.languages.into_iter().map(|tag| {
            let selected = chosen.as_ref() == Some(&tag);
            view! { <option value=tag.clone() lang=tag.clone() selected=selected>{language_name(&tag)}</option> }
        });
        let choices = choices.collect_view();
        let email = StoredValue::new(state.email);
        view! {
            <p>"Signed in as " <strong>{move || email.get_value()}</strong> "."</p>
            <h2>"Your ways in"</h2>
            {ways}
            <h2>"Your second step"</h2>
            {second_step}
            <h2>"The language of your e-mails"</h2>
            <ActionForm action=language>
                <select name="language" aria-label="Language">
                    <option value="">"My browser's, at my next sign-in"</option>
                    {choices}
                </select>
                <button>"Save"</button>
            </ActionForm>
            <p role="alert">{refused(language)}</p>
            <h2>"Access token claims"</h2>
            <pre>{state.claims}</pre>
            <ActionForm action=sign_out>
                <button>"Sign out"</button>
            </ActionForm>
            <h2>"Your sessions"</h2>
            <p>"One to each browser or app you signed in on: sign in on another to see it here."</p>
            {sessions}
            <p role="alert">{refused(end)}</p>
            <p role="alert">{refused(others)}</p>
            <Show when=move || asked().is_some()>
                <h2>"Confirm it is you"</h2>
                <p>
                    "Ending a session needs a fresh proof. A code is on its way to " {move || email.get_value()}
                    ": type it, and the session is ended."
                </p>
                <ActionForm action=confirm>
                    <input type="hidden" name="asked" value=move || asked().unwrap_or_default() />
                    <input name="code" required autocomplete="one-time-code" placeholder="The e-mailed code"
                        aria-label="Code" />
                    <button>"Confirm and end"</button>
                </ActionForm>
                <p role="alert">{refused(confirm)}</p>
                <passkeys::Again proved back="/session" />
            </Show>
        }
    };

    view! {
        <h1>"Session"</h1>
        <p role="status">
            {move || linked().map(|provider| format!("Linked: your {} account signs you in from now on.", super::providers::title(&provider)))}
        </p>
        <Suspense fallback=|| "Loading…">
            {move || Suspend::new(async move {
                match state.await {
                    Ok(Some(state)) => shown(state).into_any(),
                    Ok(None) => view! { <p>"Not signed in."</p> }.into_any(),
                    Err(error) => view! { <p role="alert">{super::refusal(error)}</p> }.into_any(),
                }
            })}
        </Suspense>
        <p role="alert">{refused(sign_out)}</p>
    }
}
