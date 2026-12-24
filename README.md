<p align="center"><img src="assets/logo.svg" alt="aeacus logo" width="160" height="160"></p>

# aeacus

<!-- ANCHOR: intro -->
A sign-in server as a library, with its HTTP API and its tables in PostgreSQL's `auth` schema or in a
SQLite file: users who sign up
by e-mail or are made by an admin, who sign in by e-mail (a code sent to the user's address and typed
into the app, or a link sent there, opened, and its code traded for a session with PKCE: the host names
which, or both), with a passkey they added once signed in, or with their account at a provider
(OpenID Connect: Google, GitLab or any other; GitHub), a second step by an authenticator app
for those who turn it on, or for everyone, sessions renewed with refresh tokens used once, ES256 access tokens whose claims a hook of the host
application completes; and a user's clients (scripts, services, CI jobs) that act for it, each proving
itself with a key of its own or a token of an issuer the host trusts, for a short-lived token and no
session.
<!-- ANCHOR_END: intro -->

## The documentation

The book in `docs/` is the specification of what the crate does and holds to. It is published as one
site with the crate's reference, built from the doc comments, and `openapi.json`.

- [Shape](docs/src/shape.md): the parts, the features, and settings read from a file.
- [What it runs on](docs/src/versions.md): the versions of Rust, the databases and `axum`.
- [The API](docs/src/api.md) and [the access token](docs/src/access-token.md).
- [What it holds to](docs/src/holds.md): the rules, by subject.
- [The audit log](docs/src/audit-log.md), [behaviour to know](docs/src/behaviour.md) and
  [the schema](docs/src/schema.md).
- Writing [a client](docs/src/writing-a-client.md) or [a method](docs/src/writing-a-method.md);
  [trying it by hand](docs/src/trying-it.md).
- [Working on it](docs/src/working-on-it.md): the checks a change passes, and the tests; and
  [writing a store](docs/src/writing-a-store.md), for another backend.

`cargo xtask docs` builds the site into `target/site` (it needs `mdbook`).

## Licence

Under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT licence](LICENSE-MIT),
at your choice. A contribution offered for the crate is under both, with no other terms.
