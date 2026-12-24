<p align="center"><img src="assets/logo.svg" alt="aeacus logo" width="160" height="160"></p>

# aeacus

A sign-in library for Rust servers. It runs inside your own application, on your own database, and
gives it strong ways to sign in, sessions and an HTTP API.

- **Yours to compose.** Name the ways to sign in and the database you want; each is a Cargo feature.
- **No weak methods.** No passwords, SMS codes, security questions or shared-secret tokens.
- **Standards first.** OAuth 2.0, OpenID Connect and WebAuthn, with every deviation written down.
- **Quiet.** No answer tells who has an account.

## Documentation

**[The book](https://arcadia-utopia.gitlab.io/aeacus/)** is the specification of what the crate does.
Good places to start:

- [Getting started](https://arcadia-utopia.gitlab.io/aeacus/getting-started.html): a server in one page
- [The HTTP API](https://arcadia-utopia.gitlab.io/aeacus/api.html)
- [What it holds to](https://arcadia-utopia.gitlab.io/aeacus/holds.html): the rules, and the standard each comes from
- [The Rust reference](https://arcadia-utopia.gitlab.io/aeacus/api/aeacus/index.html)

## Security

Please report a vulnerability privately: [SECURITY.md](SECURITY.md) says how.

## Licence

Under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT licence](LICENSE-MIT),
at your choice. A contribution offered for the crate is under both, with no other terms.
