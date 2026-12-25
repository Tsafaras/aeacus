# Writing a store

For work on the crate: a backend added or changed. A host uses one of the two there are.

A store implements the core's traits (`store::Users`, `Identities`, `Sessions`, `AuditLog`, `Expiry`) and the store
trait of each method. The crate's security rests on what it does in one step, and a store that gets one subtly wrong
still signs users in. So **every store must pass the suite**, written against the traits, behind the `testing` feature:

- **`store::testing::suite(store)`**, the core's part: one user to an address and one owner to a way in; the interval
  claimed once; a user's metadata held to its size; never the last way in removed; linking; sessions, tickets and steps
  made as granted or not at all; refresh tokens rotated and reuse detected; the limits on a session's age and number;
  bans; sign-outs; ended sessions kept to be told of; each audit entry written with its step; and `delete_expired`
  deleting nothing still needed.
- **`methods::<name>::store::testing::suite(store)`**, each method's: a proof used once by one of the requests that come
  at once, and not used up by a step that makes nothing; tries at once each counted; a code reached by its own request
  alone; a new link replacing the one before; no proof taken for another kind's.

To run it, use a runtime with several threads, a pool wide enough for `store::testing::TASKS` tasks to meet in the
database, and a database of its own, since it deletes what has run out. On SQLite, give each call a store of its own:
the writers of one would wait for each other before reaching the database.

`tests/store.rs` runs it on each backend, and on a store with a deliberate fault, which the suite must fail. It also
makes commits and audit entries fail, and checks that nothing is then done.
