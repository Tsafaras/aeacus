# Writing a method

A way to sign in is a type that implements `methods::SignInMethod`, in the crate
or in the host's own code. Neither the core nor the router changes.
`tests/each/methods.rs` has a whole one, as short as a method can be.

A method gives:

- **its name** (`name`), used in a session's steps, the audit log and
  `GET /settings`. No two are the same, and none is `email`;
- **its `amr` value** (`amr`), from RFC 8176's registry;
- **its routes** (`routes`, with the `axum` feature), under a prefix of its own
  (and `/admin/`), each in `openapi.json`;
- **its proof**, a type of its own that implements `methods::Proof`: whose it
  is, and `redeem`, the one store call that uses it up and makes what the core
  grants (`store::Grant`). Only its own routes can make one. A proof that is two
  factors by itself says so (`Proof::factor`);
- **its store trait**, on tables of its own, with its part of
  [the store suite](writing-a-store.md) and what runs out deleted by
  `SignInMethod::delete_expired`;
- **its tables**, a [`store::Migrations`](schema.md#migrations) for each
  backend;
- **its settings** (`settings`): what a client may read, the same for everyone.

A handler checks what was sent and hands the proof, or the refusal, to
`Core::sign_in`, with the request's bearer if there is one. The ban check, the
second step, the claims hook, the tokens and the audit entry are the core's.

**A method with its own kind of way in** (a passkey) finds it with
`Identities::user_by_identity` and adds it with `Core::add_identity`, or
`Core::add_identity_with` when its store keeps a record of its own in the same
step. One whose ways in are accounts at providers says which
(`SignInMethod::provider_of`), and what each is called in every language
(`SignInMethod::title_of`). What the user's e-mails call any other is
[a word](emails.md#each-e-mail) under its name.

**A method that vouches for an address** (a provider) signs in with
`Core::sign_in_vouched` and a `Vouched`, or `Core::sign_in_vouched_with` when it
uses up a proof of its own in the same step. It never matches addresses itself.

## What it must hold to

- One refusal for every cause, the same to the byte.
- The store decides what is used once and counts the tries, in one step, before
  anything is compared.
- No answer depends on whether an address has a user. The rules are in the
  documentation of `methods` ("What no method tells"), and the harness in
  `tests/common/leaks.rs` holds every route to them: a method supplies its part
  (`common::leaks::Part`), and a route without one fails.
- A step that changes something takes its audit entry (`Core::entry`) and writes
  it with the change; a `Grant` has its own. A refusal is written after, by
  `Core::refused`.
