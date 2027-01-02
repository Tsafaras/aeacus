//! The API's tests, one binary: its tests all run at once, on one database of each backend made once,
//! and a change is linked once. A file of `each/` is loaded as two modules, `sqlite` and `postgres`, so
//! each test runs on each backend: on SQLite always, and on PostgreSQL when the run has one.
//! `logs.rs` is a binary of its own: it listens to everything its process logs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A test reads and prepares its database as a host application does, by sqlx: the rule that a statement
// is a span is the store's (`clippy.toml`).
#![allow(clippy::disallowed_methods)]
// One file loaded as a module to a backend: its tests run on each.
#![allow(clippy::duplicate_mod)]

mod common;

/// A file of `each/` on each backend, the backend's name last in the path ([`common::Backend::of`]).
macro_rules! each {
    ($(#[$needs:meta])* $name:ident, $file:literal) => {
        $(#[$needs])*
        #[path = "each"]
        mod $name {
            #[path = $file]
            mod sqlite;

            #[cfg(feature = "postgres")]
            #[path = $file]
            mod postgres;
        }
    };
}

each!(
    #[cfg(feature = "totp")]
    again,
    "again.rs"
);
each!(api, "api.rs");
each!(
    #[cfg(feature = "clients")]
    clients,
    "clients.rs"
);
each!(codes, "codes.rs");
each!(
    #[cfg(all(feature = "testing", feature = "totp"))]
    cookies,
    "cookies.rs"
);
each!(expiry, "expiry.rs");
each!(identities, "identities.rs");
each!(language, "language.rs");
each!(leaks, "leaks.rs");
each!(logout, "logout.rs");
each!(methods, "methods.rs");
each!(
    #[cfg(all(feature = "oidc", feature = "totp"))]
    oidc,
    "oidc.rs"
);
each!(
    #[cfg(all(feature = "passkeys", feature = "totp"))]
    passkeys,
    "passkeys.rs"
);
each!(sign_up, "sign_up.rs");
each!(
    #[cfg(feature = "totp")]
    totp,
    "totp.rs"
);

mod migrations;

#[cfg(all(feature = "passkeys", feature = "totp", feature = "oidc", feature = "clients"))]
#[path = "each/openapi.rs"]
mod openapi;

#[cfg(all(feature = "passkeys", feature = "totp", feature = "oidc", feature = "clients"))]
mod settings;

#[cfg(feature = "testing")]
mod store;
