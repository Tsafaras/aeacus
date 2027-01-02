# aeacus

A sign-in library for Rust hosts: several strong ways to sign in, more than one
database, and no answer that tells who has an account. The book (`docs/src/`) is
the specification of what the code does and holds to; keep it true in the same
change as the code. The README only introduces it.

Never keep a name, a field, a route or a behaviour only because another sign-in
server has it.

## Standards come first

Follow the standard for whatever is built or changed, existing code included.
Where the code and a standard disagree, the standard wins; a deliberate
deviation is stated in the book with its reason. Name the section a rule comes
from in the code comment or the issue. Read the text, don't recall it.

**Standards, which the crate follows** (IETF, W3C, OpenID Foundation):

- OAuth 2.0 and its security practice: RFC 6749, 6819, 9700; PKCE: RFC 7636
  (`S256` only); revocation: RFC 7009
- Tokens: RFC 7519 (JWT), 8725 (JWT practice), 9068 (JWT access tokens), 8176
  (`amr` values), 7517 (JWKS)
- OpenID Connect Core, for ID tokens, `acr`, `auth_time`, `nonce`; its logout
  specifications
- WebAuthn Level 3; TOTP: RFC 6238 and 4226
- HTTP refusals: RFC 9457

**Guidance, consulted where the standards are silent** (managing a user's ways
in, sessions, what counts as a weak factor): OWASP ASVS, which is international.
It does not bind. Cite its requirement number, and never call it a standard.

No weak methods: no passwords, SMS codes, security questions, implicit flow or
shared-secret tokens.

## What every change holds to

- Before someone has proved who they are, an answer depends only on the
  request's shape and the settings, and is made before the store is asked; the
  rest runs in `ports::Background`.
- A method has one refusal for a failed proof, the same to the byte whatever the
  cause. The audit log says which.
- What is good once is used up by the store in one atomic step, in the same step
  that makes the session. Tries are counted by the store before anything is
  compared.
- What is done and its audit entry are one step of the store, which is given the
  entry (`Core::entry`) and writes it only if it did something. A refusal is no
  step: `Core::refused` writes it after.
- Only hashes of codes, tokens and keys are stored. Secrets are `Secret`s and
  reach no log.
- A proof made for one method is never accepted by another.

## Layout

- `src/core/`: what every method shares. `Core::sign_in` is the only way to a
  session.
- `src/methods/<name>/`: one way to sign in, a unit: its routes, proof,
  settings, store trait.
- `src/cookies.rs`: a session kept in cookies, for a host that renders its pages
  on the server. `src/runtime.rs` (`tokio`) and `src/testing.rs` (`testing`) are
  a host's glue, never the core's.
- `src/store/`: the core's store traits; `postgres/` and `sqlite/` each
  implement them and each method's. A change to what a store does is made in
  both, and the suite and the API's tests say if they still agree. A statement,
  a transaction's start and commit and a connection taken from the pool are made
  by `store::trace` (`trace::query`), never by sqlx's own (`sqlx::query`), which
  clippy refuses (`clippy.toml`): that is what makes each a span (the book's
  "Traces"). On SQLite every write has its turn (`src/store/sqlite/turns.rs`):
  one statement runs on `self.turn()`, a step of several on `self.write()`, and
  `self.reads()` and `self.reader()` refuse anything but a `SELECT`.
- The store suite (`testing` feature): what a store must do in one step, checked
  against the traits. A store trait's part is its module's `tests/store.rs`,
  exported as `store::testing`; every backend passes them all
  (`tests/store.rs`). A change to a store trait changes its part.
- `migrations/<backend>/<owner>/NNNN_*.sql`: numbered steps, the core's and each
  method's.
- `openapi.json`: the HTTP API. A test holds the router to it.
- `docs/`: the book (mdbook). `cargo xtask docs` builds it, the crate's
  reference (`cargo doc`) and `openapi.json` into one site, `target/site`. Every
  public item has a doc comment.
- `tests/`: the API's tests, from outside, through public items only. They are
  one binary, `tests/main.rs` (and `tests/logs.rs`, which listens to its whole
  process). A file of `tests/each/` runs on each backend, loaded by the root as
  modules `sqlite` and `postgres`, with a database of its own on each; a test
  reads the database through `common::Db`, never in one backend's SQL. A
  module's own tests are never inline: module `x` of folder `F` (`F/x.rs`, or
  `F/x/mod.rs`) declares `#[cfg(test)] mod tests;` with `#[path]` to
  `F/tests/x.rs`.

No stubs for what isn't built. No new dependency for a few lines. An account is
a "user".

## Working on it

- The tests' SQLite copies always run, on a temporary file. Their PostgreSQL
  copies run on the server `AUTH_TEST_DATABASE_URL` names, by default this
  repository's own (`compose.yaml`), and **skip silently** when none answers
  there: `docker compose up --detach --wait` starts it; never use another
  project's database.
- A change passes: `cargo fmt --all --check -- tests/each/*.rs` (a macro loads
  those, and rustfmt doesn't see them),
  `cargo clippy --all-features --all-targets -- -D warnings`, a build of each
  feature alone, `cargo test --all-features`, `cargo deny check`.
- `unsafe`, `unwrap`, `expect`, `panic`, `todo` and `dbg!` are denied.
- Comments are short plain sentences that say why.

## Git and GitHub

- Do not push or open pull requests unless asked.
- The commit hook allows a 50-character title and 72-character body lines, and
  asks for a `BREAKING CHANGE:` footer, after an empty line, when the title has
  a `!`. It refuses a `Co-Authored-By` trailer. A push refuses a commit that is
  not signed.
- Issues are written as Problem, Where, Proposal, Must still hold, Done when.
