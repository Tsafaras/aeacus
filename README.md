<p align="center"><img src="assets/logo.svg" alt="aeacus logo" width="160" height="160"></p>

# aeacus

[![crates.io](https://img.shields.io/crates/v/aeacus)](https://crates.io/crates/aeacus)
[![CI](https://github.com/Tsafaras/aeacus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Tsafaras/aeacus/actions/workflows/ci.yml?query=branch%3Amain)
[![Docs](https://github.com/Tsafaras/aeacus/actions/workflows/docs.yml/badge.svg?branch=main)](https://tsafaras.github.io/aeacus/)
[![MSRV](https://img.shields.io/crates/msrv/aeacus?label=MSRV)](https://tsafaras.github.io/aeacus/versions.html)
[![prek](https://raw.githubusercontent.com/j178/prek/main/docs/assets/badge.svg)](https://github.com/j178/prek)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-%23FE5196?logo=conventionalcommits&logoColor=white)](https://www.conventionalcommits.org/en/v1.0.0/)
[![Dependencies](https://deps.rs/repo/github/Tsafaras/aeacus/status.svg)](https://deps.rs/repo/github/Tsafaras/aeacus)
[![Licence](https://img.shields.io/crates/l/aeacus?label=licence)](#licence)

A sign-in library for Rust servers. It runs inside your own application, on your
own database, and gives it strong ways to sign in, sessions and an HTTP API.

- **Yours to compose.** Name the ways to sign in and the database you want; each
  is a Cargo feature.
- **No weak methods.** No passwords, SMS codes, security questions or
  shared-secret tokens.
- **Standards first.** OAuth 2.0, OpenID Connect and WebAuthn, with every
  deviation written down.
- **Quiet.** No answer tells who has an account.

## Adding it

```sh
cargo add aeacus --features axum,oidc,sqlite,tokio
```

These features are for the server in
[Getting started](https://tsafaras.github.io/aeacus/getting-started.html), which
signs its users in with Google and keeps them in SQLite. None is on by default:
[the list](https://tsafaras.github.io/aeacus/getting-started.html#features) says
what each one adds.

## Documentation

**[The book](https://tsafaras.github.io/aeacus/)** is the specification of what
the crate does. Good places to start:

- [Getting started](https://tsafaras.github.io/aeacus/getting-started.html): a
  server in one page
- [The HTTP API](https://tsafaras.github.io/aeacus/api.html)
- [What it holds to](https://tsafaras.github.io/aeacus/holds.html): the rules,
  and the standard each comes from
- [The Rust reference](https://tsafaras.github.io/aeacus/api/aeacus/index.html)

## Security

Please report a vulnerability privately: [SECURITY.md](SECURITY.md) says how.

## Licence

Under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT licence](LICENSE-MIT), at your choice. A contribution offered for the crate
is under both, with no other terms.
