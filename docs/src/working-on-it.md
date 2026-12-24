# Working on it

The toolchain is pinned (`rust-toolchain.toml`) and the lockfile committed. `cargo xtask doctor` checks
that the tools below are installed and the git hooks too (`prek install`: fmt and lint on commit, the
message a conventional commit, deny on a commit that changes the dependencies, cargo-machete for a
dependency left unused, test on push), and that a server answers where the tests look for PostgreSQL.
A change passes all of these:

```sh
cargo fmt --all --check
cargo lint                  # clippy, all targets and features, warnings denied
cargo test --all-features
cargo deny check            # advisories, licences, sources (deny.toml); `cargo install cargo-deny`
cargo cov                   # the tests under cargo-llvm-cov, failing under 85 % of lines
cargo xtask docs            # the documentation site; fails on a doc link that leads nowhere
```

`unsafe` is forbidden, and `unwrap`, `expect` and `panic!` are denied outside tests (the crate's lints,
`Cargo.toml` and `clippy.toml`). A statement, a transaction or a pool's connection made by sqlx's own
functions and not `store::trace`'s is denied too, outside tests: it would be no span ("Traces").

The API's tests are its contract, with `openapi.json`, and they run against a real database of each
backend. A file of `tests/each/` is the tests of one part of the API; the root, `tests/main.rs`, loads
it as two modules, `sqlite` and `postgres`, so each test runs once on each backend
(`api::sqlite::a_link_is_...`, `api::postgres::a_link_is_...`) and must pass on both with one set of
assertions. A test reads what the store keeps through `common::Db`, never in a backend's own SQL.

The tests are one binary, so they all run at once and a change is linked once; `cargo test codes::`
runs one file's, and `cargo test postgres::` one backend's. Each file has a database of its own on
each backend, made by whichever of its tests asks first: its tests share it with each other, and with
no other file's. `tests/logs.rs` alone is a binary of its own, since it listens to everything its
process logs. The dependencies are built optimised (`Cargo.toml`): the tests spend their time in
their hashes and signatures.

- **SQLite, always.** A database file of the file's own among the system's temporary files, deleted by
  a run an hour later. A commit does not wait for the disk (`common::sqlite_pool`), so a slow one
  neither slows the tests nor fails them. No server and no variable:
  `cargo test --features sqlite,axum` runs the API's tests with nothing else installed.
- **PostgreSQL, when `AUTH_TEST_DATABASE_URL` names a server that answers.** They make a database of
  their own on it, as a superuser, `migrate` the `auth` schema in it and drop it at the next run.
  Unless the environment sets it, the variable names this repository's own server
  (`.cargo/config.toml`), a container that `docker compose up --detach --wait` starts (`compose.yaml`).
  Its port, 26739, was picked at random: on the usual one, 5432, or near it, another project's database
  may answer. With no server there, or the variable set to nothing, the `postgres` copies pass without
  running, and nothing covers the PostgreSQL store. Their
  time is the way to the server, a request and its answer some ten thousand times in the longest
  test, and not the server's work. Any server does: one in Docker, or one installed on the machine,
  which on macOS is about twice as fast for the whole run, Docker Desktop's forwarded port being the
  slow way there. Turning off `fsync` changes nothing.

`tests/migrations.rs` and the store suite (`tests/store.rs`) make more databases, one to a test, on
each backend. The pre-push hook runs `cargo test --all-features`: with a server that answers, that is
every test on both backends. No pipeline runs the tests, a merge request's neither: the one there is
(`.gitlab-ci.yml`) only builds the documentation.

```sh
docker compose up --detach --wait   # the tests' PostgreSQL; `docker compose down --volumes` removes it
# Another server than the repository's own: one installed on this machine, say.
export AUTH_TEST_DATABASE_URL="postgresql://$USER@127.0.0.1:$PORT/postgres"
```

## The versions

`Cargo.toml` asks for the lowest version of each dependency the crate works with, and `Cargo.lock` holds
the newest, so the checks above run on the newest. The lowest have a command of their own, for before a
release and for a change to a version in `Cargo.toml`:

```sh
cargo xtask floors
```

On a copy of the repository in `target/floors`, it sets every dependency to its lowest version at once,
and what those bring in to its newest. Then it builds each feature alone and runs the tests and
`cargo deny check`, on the Rust that `rust-version` names (rustup installs it the first time) and on the
oldest PostgreSQL supported (`compose.yaml`'s `oldest`, started and removed by the command). It takes
some four minutes. When an advisory fails it, the version in `Cargo.toml` rises to the first without. A
newer Rust, PostgreSQL or SQLite is written in "What it runs on" once the checks pass on it.

## The documentation

One site of three parts, built by `cargo xtask docs` into `target/site`, published by GitLab Pages from
`main` and previewed on a merge request, when something it is made of changed:

- **This book** (`docs/`, mdbook): the specification, written by hand. A change to what the code does
  changes its chapter in the same commit.
- **The Rust reference** (`cargo doc`, under `api/`): made from the doc comments. A public item
  without one does not compile (`missing_docs`).
- **`openapi.json`**: the HTTP API, which `tests/each/openapi.rs` holds the router to.
