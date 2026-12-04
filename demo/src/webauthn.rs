//! The browser's passkey prompt, from the hydrated page: the options the server answered handed to
//! `navigator.credentials`, and the device's answer handed back as JSON. No token passes through here:
//! the server functions call the API with the session's `HttpOnly` cookies.

/// Said instead of a prompt where the browser offers none.
pub const NOTE: &str = "Passkeys need JavaScript and a browser's passkey prompt, at http://localhost:3000. \
    Not in the desktop app: on macOS a passkey needs a real domain and the app's associated domains.";

#[cfg(feature = "hydrate")]
mod browser {
    use js_sys::{JSON, Reflect};
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{CredentialCreationOptions, CredentialRequestOptions};

    // WebAuthn Level 3 section 5.1: in Chrome 129, Firefox 119 and Safari 18.4. web-sys has them only
    // behind `web_sys_unstable_apis`, so they are bound here.
    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(catch, js_namespace = PublicKeyCredential, js_name = parseCreationOptionsFromJSON)]
        fn parse_creation(options: &JsValue) -> Result<JsValue, JsValue>;
        #[wasm_bindgen(catch, js_namespace = PublicKeyCredential, js_name = parseRequestOptionsFromJSON)]
        fn parse_request(options: &JsValue) -> Result<JsValue, JsValue>;
    }

    /// What the browser refused, as its error's name and message.
    fn refused(error: JsValue) -> String {
        let field = |name: &str| {
            Reflect::get(&error, &name.into())
                .ok()
                .and_then(|value| value.as_string())
        };
        match (field("name"), field("message")) {
            (Some(name), Some(message)) => format!("{name}: {message}"),
            _ => error.as_string().unwrap_or_else(|| "the browser refused".to_owned()),
        }
    }

    fn credentials() -> Result<web_sys::CredentialsContainer, String> {
        let window = web_sys::window().ok_or("no window")?;
        // Undefined where the browser has no WebAuthn, as in a web view.
        let credentials = Reflect::get(&window.navigator(), &"credentials".into()).map_err(refused)?;
        if credentials.is_undefined() {
            return Err("navigator.credentials is not there".to_owned());
        }
        Ok(credentials.unchecked_into())
    }

    /// The device's answer, as `PublicKeyCredential.toJSON()` makes it (`JSON.stringify` calls it).
    async fn answer(promise: js_sys::Promise) -> Result<String, String> {
        let credential = JsFuture::from(promise).await.map_err(refused)?;
        let text = JSON::stringify(&credential).map_err(refused)?;
        text.as_string().ok_or_else(|| "the answer is not JSON".to_owned())
    }

    fn options(json: &str) -> Result<JsValue, String> {
        JSON::parse(json).map_err(refused)
    }

    /// A passkey made by the device for a registration's `publicKey` options, in JSON.
    pub async fn create(public_key: &str) -> Result<String, String> {
        let parsed = parse_creation(&options(public_key)?).map_err(refused)?;
        let request = CredentialCreationOptions::new();
        request.set_public_key(parsed.unchecked_ref());
        answer(credentials()?.create_with_options(&request).map_err(refused)?).await
    }

    /// The device's assertion for a sign-in's `publicKey` options, in JSON.
    pub async fn get(public_key: &str) -> Result<String, String> {
        let parsed = parse_request(&options(public_key)?).map_err(refused)?;
        let request = CredentialRequestOptions::new();
        request.set_public_key(parsed.unchecked_ref());
        answer(credentials()?.get_with_options(&request).map_err(refused)?).await
    }
}

#[cfg(feature = "hydrate")]
pub use browser::{create, get};

/// Without the wasm there is no prompt: the page shows the note before a button could call this.
#[cfg(not(feature = "hydrate"))]
pub async fn create(_: &str) -> Result<String, String> {
    Err(NOTE.to_owned())
}

#[cfg(not(feature = "hydrate"))]
pub async fn get(_: &str) -> Result<String, String> {
    Err(NOTE.to_owned())
}
