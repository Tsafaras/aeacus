# What it runs on

One release works on the whole of each range. The lowest versions pass the checks all at once
(`cargo xtask floors`, "Working on it"), and so do the newest.

| | Lowest | Newest tested |
|---|---|---|
| Rust | 1.94 | 1.100.1 |
| PostgreSQL | 15 | 19 |
| SQLite, which is built in | 3.54.0 | 3.54.1 |
| `axum` | 0.8.3 | 0.8.9 |
| `sqlx` | 0.9.1 | 0.9.1 |

`axum` and `sqlx` are named because their types pass between the crate and a host (a `Router`, a pool), so
both must be on the same line of them, 0.8 and 0.9. Every other crate's lowest version is in
`Cargo.toml`, and cargo picks one that suits the host's own.

- **Rust** is as low as `sqlx` allows, and rises only with it, in a minor release. It is what the crate
  builds on, not what to choose: only the newest stable Rust gets fixes.
- **PostgreSQL** is every version its project still gives security fixes to, on its newest minor
  release. One goes when that support ends: 15 in November 2027.
- **SQLite** is held by the crate at the first version with no advisory against it (RUSTSEC-2026-0459),
  and is as new as `sqlx` takes. One that a host links in place of the built-in is not supported: 3.38
  to 3.40 tell of an authenticator app never confirmed as confirmed.
- **A dependency's lowest version** is the lowest that builds and passes the tests, or the first with no
  advisory against it if that is higher. It rises when a new advisory says so.
