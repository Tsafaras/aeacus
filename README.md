# rust-crates

Rust libraries, a Cargo workspace. They are not published to a registry: a project depends on one
from this repository, and its `Cargo.lock` pins the commit.

```toml
aeacus = { git = "ssh://git@gitlab.com/arcadia-utopia/rust-crates.git", branch = "main", features = ["axum"] }
```

| Crate | What |
|---|---|
| [`aeacus`](aeacus/README.md) | A sign-in server as a library: e-mailed codes or links, sessions, ES256 access tokens, an audit log, on the `auth` schema's tables. |

## Working on it

The toolchain is pinned (`rust-toolchain.toml`) and the lockfile committed. A change passes all of these:

```sh
cargo fmt --all --check
cargo lint                  # clippy, all targets and features, warnings denied
cargo test --workspace --all-features
cargo deny check            # advisories, licences, sources (deny.toml); `cargo install cargo-deny`
cargo cov                   # the tests under cargo-llvm-cov, failing under 85 % of lines
```

`unsafe` is forbidden, and `unwrap`, `expect` and `panic!` are denied outside tests (the workspace's lints,
`Cargo.toml` and `clippy.toml`).

The tests of `aeacus` run against a real PostgreSQL: they make a database of their own on the server
`AUTH_TEST_DATABASE_URL` names, as a superuser, make the `auth` schema in it and drop it at the next run.
Without the variable they pass without running, and the coverage is far under its floor:

```sh
export AUTH_TEST_DATABASE_URL="postgresql://postgres:$POSTGRES_PASSWORD@127.0.0.1:5432/postgres"
```
