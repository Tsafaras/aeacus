# What it runs on

One release works on the whole of each range. The lowest versions pass the checks all at once
([`cargo xtask floors`](working-on-it.md#the-versions)), and so do the newest.

| | Lowest | Newest tested |
|---|---|---|
| Rust | 1.94 | [`rust-toolchain.toml`][toolchain]'s |
| PostgreSQL | 15 | 19 |
| SQLite, built in | 3.54.0 | 3.54.1 |
| `axum` | 0.8.3 | [`Cargo.lock`][lock]'s |
| `sqlx` | 0.9.1 | [`Cargo.lock`][lock]'s |

[toolchain]: https://github.com/Tsafaras/aeacus/blob/main/rust-toolchain.toml
[lock]: https://github.com/Tsafaras/aeacus/blob/main/Cargo.lock

A host must be on the same line of `axum` (0.8) and `sqlx` (0.9), since a `Router` and a pool pass between it and
the crate; so do the types of `jiff` (1), whose `Timestamp` is every time, `uuid` (1) and `serde_json` (1). A
length of time is the standard library's `Duration`. The other lowest versions are in `Cargo.toml`.

- **Rust** is as low as `sqlx` allows, and rises only with it, in a minor release.
- **PostgreSQL** is every version still given security fixes, on its newest minor release. 15 goes in November
  2027.
- **SQLite** is no older than the first version with no advisory against it (RUSTSEC-2026-0459). One linked in
  place of the built-in is not supported: 3.38 to 3.40 read an unconfirmed authenticator app as confirmed.
- **The last time there is** is 9999-12-30T22:00:00Z, `jiff`'s. An `expires_at` or a `ban_duration` that ends after it
  is refused. Version 0.11 and older took one: a migration brings it to this time.
- **Passkeys of version 0.11 and older** are deleted by a migration, with their ways in: each user adds theirs again. Who
  had no other way in is given their address back as one.
- **A dependency's lowest version** is the first that builds, passes the tests and has no advisory against it.
