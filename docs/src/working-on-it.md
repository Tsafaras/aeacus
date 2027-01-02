# Working on it

The toolchain is pinned (`rust-toolchain.toml`) and the lockfile committed.
`cargo xtask doctor` checks that the tools and the git hooks (`prek install`)
are there, and that PostgreSQL answers. A change passes all of these:

```sh
cargo fmt --all --check -- tests/each/*.rs   # it doesn't see the files a macro loads
cargo lint                  # clippy, all targets and features, warnings denied
cargo test --all-features
cargo deny check            # advisories, licences, sources
cargo cov                   # the tests, failing under 85 % of lines
cargo xtask docs            # the documentation site; needs mdbook, and fails on a doc link that leads nowhere
```

The hooks (`prek.toml`) run the first two on a commit, and `rumdl` on its
Markdown, which it wraps and mends itself (`.rumdl.toml`);
`prek run --all-files rumdl-check` runs that one alone. GitHub checks the
Markdown of every pull request, and runs those of the above that its files can
fail (`.github/`), and `main` takes a change only when they pass there.

`unsafe` is forbidden. `unwrap`, `expect` and `panic!` are denied outside tests,
and so is a statement not made by `store::trace` ([Traces](traces.md)).

## The tests

The API's tests are its contract, with `openapi.json`. A file of `tests/each/`
runs once on each backend, with one set of assertions and a database of its own,
and reads it through `common::Db`, never in one backend's SQL. They are one
binary (`tests/main.rs`), but for `tests/logs.rs`, which listens to everything
its process logs. `cargo test codes::` runs one file's tests,
`cargo test postgres::` one backend's.

- **SQLite always runs**, on temporary files.

- **PostgreSQL runs only when a server answers** at `AUTH_TEST_DATABASE_URL`: by
  default this repository's own, which `docker compose up --detach --wait`
  starts and `docker compose down --volumes` removes.
  **With none, its tests pass without running**, but where `CI` is set: there
  they fail. To use another server:

  ```sh
  export AUTH_TEST_DATABASE_URL="postgresql://$USER@127.0.0.1:$PORT/postgres"
  ```

  On macOS, one installed on the machine is about twice as fast as Docker's.

The tests make their tokens, and read the crate's, with `jsonwebtoken`: a reader
and a writer of our own could be wrong together, and agree.

## The versions

`Cargo.toml` asks for the lowest version of each dependency the crate works
with, and `Cargo.lock` holds the newest, which Dependabot proposes. The checks
above run on the newest; `cargo xtask floors` runs them on the lowest: the
oldest Rust and PostgreSQL supported, and every dependency at its lowest. GitHub
runs it on a pull request too; here it takes some four minutes. When an advisory
fails it, raise that version to the first without. When the checks pass on a
newer PostgreSQL or SQLite, write it in [What it runs on](versions.md).

## A release

GitHub makes it, in two steps:

1. Run the `release` workflow. It commits the new version to a branch, and links
   to the pull request to open for it.
2. Merge that pull request. The version is published to crates.io, then tagged,
   with a GitHub release that says what changed.

The version comes from the commits since the last one. None calls for 1.0.0, or
for a candidate for it: those are named to the workflow. A published version is
never replaced, and its tag never moves: a mistake is yanked, and put right in
the next.

## The documentation

`cargo xtask docs` builds one site into `target/site`, which GitHub Pages
publishes from `main`:

- **this book** (`docs/`, mdbook), the specification. A change to what the code
  does changes its chapter in the same commit;
- **the Rust reference** (`cargo doc`, under `api/`). A public item without a
  doc comment does not compile;
- **`openapi.json`**, the HTTP API.
