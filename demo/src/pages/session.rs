//! The session kept in the cookies: its access token's claims, and signing out by revoking its refresh
//! token (`POST /session/revoke`, RFC 7009).

use leptos::prelude::*;

use super::{refusal, refused};

/// The access token's claims, pretty, or none when signed out.
#[server]
pub async fn get_claims() -> Result<Option<String>, ServerFnError> {
    use crate::server;
    let claims = server::access_token().and_then(|token| server::claims(&token));
    Ok(claims.and_then(|claims| serde_json::to_string_pretty(&claims).ok()))
}

#[server]
pub async fn sign_out() -> Result<(), ServerFnError> {
    use crate::server;
    let api = server::api()?;
    if let Some(refresh) = server::refresh_token() {
        // A refresh token is hex: nothing in it to encode. A refusal (a 500) keeps the cookies: the
        // token may still be good, and signing out is tried again.
        let form = format!("token={refresh}&token_type_hint=refresh_token");
        api.post("/session/revoke", "application/x-www-form-urlencoded", form)
            .await
            .map_err(ServerFnError::new)?;
    }
    server::forget_session(&api);
    Ok(())
}

#[component]
pub fn Page() -> impl IntoView {
    let sign_out = ServerAction::<SignOut>::new();
    // Read again after each sign-out.
    let claims = Resource::new(move || sign_out.version().get(), |_| get_claims());

    view! {
        <h1>"Session"</h1>
        <Suspense fallback=|| "Loading…">
            {move || Suspend::new(async move {
                match claims.await {
                    Ok(Some(claims)) => {
                        view! {
                            <h2>"Access token claims"</h2>
                            <pre>{claims}</pre>
                            <ActionForm action=sign_out>
                                <button>"Sign out"</button>
                            </ActionForm>
                        }
                            .into_any()
                    }
                    Ok(None) => view! { <p>"Not signed in."</p> }.into_any(),
                    Err(error) => view! { <p role="alert">{refusal(error)}</p> }.into_any(),
                }
            })}
        </Suspense>
        <p role="alert">{refused(sign_out)}</p>
    }
}
