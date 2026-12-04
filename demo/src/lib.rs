//! A host of aeacus to try its ways to sign in by hand. One axum server answers aeacus's API, under
//! `/auth/v1`, and the pages: one origin, which WebAuthn needs. The pages are HTML forms posted
//! to server functions, which call the API in the server and keep the session in `HttpOnly` cookies,
//! so they work without JavaScript; hydrated, the same forms submit without a reload.

pub mod app;
mod pages;
#[cfg(feature = "ssr")]
pub mod server;
mod webauthn;

/// The browser's entry: cargo-leptos builds the library to wasm with this, and the page calls it.
#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    leptos::mount::hydrate_body(app::App);
}
