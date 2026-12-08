# Writing a store

The crate's two stores are crates of their own, `aeacus-postgres` and `aeacus-sqlite`
(`stores/`), and use only what `aeacus` makes public: a host's store, or another backend, is written
as they are.

A store is a type that implements the core's traits (`store::Users`, `Identities`, `Sessions`,
`AuditLog`, `Expiry`: together `store::Store`) and the store trait of each method the host names. The
crate's security rests on what a store does in one step, and a store that gets one subtly wrong still
signs users in. So **a store must pass the suite**, the crate's own and one a host writes: it is
written against the traits, with no database, behind the `testing` feature.

- `store::testing::suite(store)`: the core's part. One user to an address and one owner to a way in,
  whoever asks first; an address's interval claimed once; never a user's last way in removed; an
  account linked once, and what an unconfirmed address's confirmation removes; a session, a ticket and
  the steps of a session made as granted, or nothing; the rules of refresh token rotation (requests
  racing, the answer lost, reuse detected and the session ended with its tokens); a session past a
  limit of its age ended at its renewal; a sign-in past the limit of sessions making room, and never
  passing it at once; a ban ending the user's sessions, with none made behind it; a
  sign-out's scopes;
  every session that ended, however it ended, kept to be told of and claimed by one server at a time;
  and `delete_expired`, which deletes what has run out, a batch at a time, and nothing a session needs.
- `methods::<name>::store::testing::suite(store)`: each method's part, beside its store trait. An
  e-mailed code, a link's token, a link's code, a provider's state and code, a link's start, a
  passkey's challenge, an authenticator's code, a recovery code, a client's assertion and a ticket are each used once, by
  one of the requests that come with it at once, in the step that makes the session; a step that makes
  nothing uses nothing up; tries made at once are each counted; a new code or link replaces the one
  before; a proof of one kind is never taken for another's; and what has run out is deleted at its
  time, not before.

A check fails by panicking, as a test does, and says what the store got wrong. What is done at once is
done by `store::testing::TASKS` tasks: run the suite on a runtime with more than one thread, with a
pool wide enough for them to meet in the store. Give it a store of its own, because it deletes what
has run out, whoever made it:

```toml
[dev-dependencies]
aeacus = { version = "...", features = ["testing"] }
```

```rust
#[tokio::test(flavor = "multi_thread")]
async fn my_store_passes_the_suite() {
    let store = Arc::new(MyStore::new(/* a database of the test's own */));
    aeacus::store::testing::suite(store.clone()).await;
    aeacus::methods::email_code::store::testing::suite(store.clone()).await;
    aeacus::methods::magic_link::store::testing::suite(store).await;
}
```

`tests/store.rs` runs it on `PgStore` and `SqliteStore`, a part to a database, and on a store with a deliberate fault
(a code deleted is put back, so it can be used twice), which the suite must fail. A method added to the
crate brings its part; a backend added passes them all.
