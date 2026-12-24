# Writing a method

A way to sign in is a type that implements `methods::SignInMethod`, in the crate or in the host's own
code; the core and the router are not changed to add one. `tests/each/methods.rs` has a whole one, as short as a method
can be. A method gives:

- **its name** (`name`): what a session's steps, the audit log and `GET /settings` call it. Two methods
  of one name are refused when the service is made.
- **its `amr` value** (`amr`): what a token's `amr` says of it, a value of RFC 8176's registry.
- **its routes** (`routes`, with the `axum` feature): pairs of a path and a handler, under a prefix of
  its own. Each must be in `openapi.json`, or `tests/each/openapi.rs` fails.
- **its proof**: a type of its own that implements `methods::Proof`: whose it is, and `redeem`, the one
  store call that uses it up and makes what the core grants (`store::Grant`: a session, a ticket for
  the second step, a step of a session that exists), which the method's store passes on as it is given.
  Only the method's own routes can make one, so no other method's proof is taken for it. A proof that
  is two factors by itself says so (`Proof::factor`).
- **its records**: a store trait of its own, beside the method (`email_code::store::EmailCodeStore`),
  which a backend implements, on tables of its own; what runs out it deletes itself
  (`SignInMethod::delete_expired`, a batch at a time with `core::expiry::in_batches`). What the trait
  must do in one step (what is used once, what is counted) it states as its part of the store suite
  (`email_code::store::testing::suite`, "Writing a store"), which every backend's store then passes.
  A step that changes something a user or an admin would ask after takes its audit entry too
  (`core::audit::AuditEntry`, made by `Core::entry`) and writes it with the change; a `Grant` has its
  own. The refusal of one is written after, by `Core::refused`.
- **its tables**: a `store::Migrations` of its own per backend, the numbered steps that make them,
  which the host passes to `migrate` (below).
- **its settings** (`settings`): what a client may read of it, the same for everyone.
- **its kind of way in**, if it adds one (a passkey, an account at a provider): identities of the kind of
  its name, which it finds with `Identities::user_by_identity` and adds while signed in with
  `Core::add_identity` (a fresh proof is asked first), or `Core::add_identity_with` when its store keeps a
  record of its own with the way in, added in the same step, with the audit entry it is given (a passkey's
  credential). The core does not know the kind. A method that
  vouches for an address (a provider) signs in with `Core::sign_in_vouched` and a `Vouched` (the account,
  the address, whether the provider verified it, and the step's `amr` if not the method's), never by
  matching addresses itself; with `Core::sign_in_vouched_with` when its store uses a proof of its own up
  in the same step as the linking (a provider's code). A method may not
  be named `email`, the address's kind.

A handler checks what was sent and hands the proof, or the refusal, to `Core::sign_in`, with the
request's bearer token if it has one. That is the only way to a session, and to a step of one: the ban
check, the second step, the claims hook, the tokens and the audit entry are the core's, once, for
every method. What a method must hold to is under "What it holds to": one refusal for every
cause, the store deciding what is used once, and no answer that depends on whether an address has a
user. The rules of that last are written once, in the documentation of `methods` ("What no method
tells"), and `tests/each/leaks.rs` holds every route to them: a method supplies its part of the harness
(`common::leaks::Part`: a probe of each route and the rule it is held to, and what it keeps in each
situation of the address), and a route without a probe fails it. `tests/each/methods.rs` shows one for a
method of the host's own.
