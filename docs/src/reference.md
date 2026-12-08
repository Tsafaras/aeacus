# The reference

Two references are made from the code and published beside this book. Neither is written by hand.

- [The Rust API](api/aeacus/index.html): every public item of the crate, from its doc comments
  (`cargo doc`). The library refuses a public item without one. Its stores are beside it:
  [`aeacus_postgres`](api/aeacus_postgres/index.html) and [`aeacus_sqlite`](api/aeacus_sqlite/index.html).
- [The HTTP API](openapi.json): `openapi.json` (OpenAPI 3.1), which a test holds the router to.

Both links work in the built site (`cargo xtask docs`), not in the repository.
