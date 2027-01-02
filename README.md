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

- **Batteries included.** Multiple authentication methods. Stores for PostgreSQL
  and SQLite, with their migrations. E-mail templates, with multilanguage
  support.
- **Yours to compose.** Pick the ways to sign in and the database. What needs
  more dependencies is a Cargo feature, off until you ask for it.
- **No weak methods.** No passwords, SMS codes, security questions or
  shared-secret tokens.
- **Standards first.** It follows the standards of the IETF, the W3C and the
  OpenID Foundation, and the guidance of OWASP ASVS for stronger security on
  top. Where it deviates,
  [the book](https://tsafaras.github.io/aeacus/holds.html) says so, and why.
- **Our own code, few dependencies.** OAuth 2.0, OpenID Connect, WebAuthn and
  JWT are implemented here, not wrapped. Only the cryptography is left to
  others: RustCrypto and AWS-LC.

## Adding it

```sh
cargo add aeacus --features axum,tokio,postgres,smtp,passkeys
```

This example serves the HTTP API, keeps its users in PostgreSQL, and signs them
in with an e-mailed code or a passkey. No feature is on by default: see
[all the features](https://tsafaras.github.io/aeacus/getting-started.html#features)
to pick your own, and
[Getting started](https://tsafaras.github.io/aeacus/getting-started.html) for a
whole server.

## Documentation

**[The book](https://tsafaras.github.io/aeacus/)** is the specification of what
the crate does. Good places to start:

- [Getting started](https://tsafaras.github.io/aeacus/getting-started.html): a
  server in one page
- [The HTTP API](https://tsafaras.github.io/aeacus/api.html)
- [What it holds to](https://tsafaras.github.io/aeacus/holds.html): the rules,
  and the standard each comes from
- [The Rust reference](https://tsafaras.github.io/aeacus/api/aeacus/index.html)

## E-mail templates

The e-mails are written in these languages so far:

- English: [`en.toml`](src/core/emails/en.toml)
- Greek: [`el.toml`](src/core/emails/el.toml)

Translations into other languages are welcome, and so are corrections to these.
A language is one file, and needs no Rust:

1. Copy `en.toml` to a file named by the language's tag, such as `fr.toml` or
   `pt-BR.toml`.
2. Translate the text between the quotes. Leave the keys as they are, and what
   is in `{{ }}` too: it is filled in when the e-mail is sent.
3. Open a pull request. We add the language to the code.

To change the wording in your own application only, or to use a language we
don't have yet, see
[The e-mails](https://tsafaras.github.io/aeacus/emails.html).

## Security

Please report a vulnerability privately: [SECURITY.md](SECURITY.md) says how.

## Licence

Under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT licence](LICENSE-MIT), at your choice. A contribution offered for the crate
is under both, with no other terms.
