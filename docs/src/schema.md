# The schema

Every table is in the `auth` schema (on SQLite: named `auth_`, so `auth_users`), and each has one owner,
whose numbered steps make it:

| Owner | Table | Columns |
|---|---|---|
| core | `migrations` | `owner`, `step`, `applied_at`: each step applied |
| core | `users` | `id`, `email` (one user to an address, kept as the crate normalises it, lower-cased, and looked up by equality, never by PostgreSQL's collation-bound `lower()`), `confirmed_at`, `email_sent_at`, `last_sign_in_at`, `user_metadata`, `app_metadata`, `banned` and `banned_until` (a timed ban's end; the zero time, the epoch, for a ban with no end), `signed_up` (made by signing up, not by an admin), `created_at`, `updated_at` |
| core | `identities` | `id`, `user_id`, `kind` (`email`, or the method's name), `subject` (what that method knows it by), `created_at`: a user's ways in, each one user's (`kind`, `subject` unique) |
| core | `sessions` | `id`, `user_id`, `amr` (how it was authenticated: a step each, newest first, `{"method", "amr", "at", "again"?, "factor"?}`), `account_role`, `created_at`, `refreshed_at`, `device_name` and `address` (where it was last used from, each null unless the host keeps it) |
| core | `ended_sessions` | `session_id`, `user_id`, `tries`, `claimed_at`: the sessions that ended, written by a trigger on `sessions`, kept until the host's back ends are told, then deleted |
| core | `second_step_tickets` | `token_hash`, `user_id`, `session_id` (when the first step was made while signed in), `step` (the first), `account_role`, `created_at`: what a first step leaves for the second |
| core | `refresh_tokens` | `id`, `token_hash`, `session_id`, `parent_hash`, `created_at`, `revoked_at`: hashes only (SHA-256) |
| core | `audit_log_entries` | `id`, `payload`, `ip_address`, `created_at` |
| `email_code` | `email_codes` | `user_id`, `confirmation`, `code_hash`, `attempts`, `again` (asked for to prove the user again), `session_id` (the session that asked, for such a code), `created_at`: a sign-in's code and a confirmation's, a user's one of each, and beside them one to prove the user again |
| `email_code` | `email_code_tries` | `user_id`, `attempts`, `attempted_at`: a user's tries at codes to prove itself again, since the last quiet spell, whichever codes; deleted with the right code, or by `delete_expired` once a quiet spell is past |
| `magic_link` | `magic_link_tokens` | `user_id`, `confirmation`, `again`, `token_hash`, `flow_id`, `created_at`: likewise, for links |
| `magic_link` | `magic_link_flows` | `id`, `user_id`, `code_challenge`, `created_at`, `auth_code_hash`, `code_issued_at`, `code_used_at`, `session_id` (the session its code made), `asked_by` (the session that asked, for a link to prove the user again): the PKCE flows |

| `totp` | `totp_secrets` | `user_id`, `secret` (encrypted: the nonce, then the ciphertext), `key_id` (the id of the host's key it is under), `confirmed_at`, `last_step` (the time step of the last code accepted), `attempts`, `attempted_at`, `created_at`: a user's one |
| `totp` | `totp_recovery_codes` | `user_id`, `code_hash`: hashes only (SHA-256), a row deleted as its code is used |
| `passkeys` | `passkeys` | `identity_id` (its way in, which it goes with), `credential` (the credential record, as webauthn-rs keeps it: the public key, the flags, the counter), `sign_count`, `name`, `created_at` |
| `passkeys` | `passkey_challenges` | `id`, `user_id` (a registration's; none for a sign-in's), `state` (the ceremony's, the challenge in it), `created_at`: a row deleted as its challenge is used |
| `clients` | `clients` | `id` (its `client_id`), `user_id`, `name`, `scope` (space-separated), `public_key` (a JWK, its public half) or `issuer` and `subject`, `created_at`, `expires_at`, `revoked_at`, `used_at` (to the hour): a row deleted `expired_retention` after it was revoked or ran out |
| `clients` | `client_assertions` | `client_id`, `jti_hash`, `expires_at`: the assertions of a client's key used, by the SHA-256 of their `jti`, each deleted as it runs out |
| `oidc` | `oidc_flows` | `id`, `kind` (`sign_in` or `link`), `start_hash` (a link's, until its browser is sent), `state_hash` (null once answered), `browser_hash`, `provider`, `code_challenge` (the app's), `redirect_to`, `again` (started to prove a user again: its code never makes a session), `created_at`, `code_hash`, `code_issued_at`, `subject`, `email`, `email_verified` (the account the provider vouched for, until the code is traded), `code_used_at`, `session_id` (the session a sign-in's code made), `user_id`, `link_session_id` (a link's user and session, the row going with either): hashes only (SHA-256), a row kept until its code would have run out; the provider's tokens never |

A user's rows go with it (`ON DELETE CASCADE`), a session's refresh tokens with the session. The steps
are SQL files, `stores/<backend>/migrations/<owner>/NNNN_name.sql`, built into the backend's crate,
and each is a `store::Migrations`: `aeacus_postgres::CORE`, `EMAIL_CODE`, `MAGIC_LINK`, `TOTP`,
`PASSKEYS`, `OIDC`, `CLIENTS`, and the same names in `aeacus_sqlite`. A step once released never changes; a change is a step
added. Nothing is released yet, so each owner has one step, the tables as they are: the steps of 0.7.0 and
before were made into it, and a database an earlier build migrated is refused (it has steps recorded
that this build does not know) and is made again.

`aeacus_postgres::migrate(&pool, methods)` applies the core's steps, always, and those of each set it is
given: the methods the host names, and a method of its own with its own steps. It applies what is not
recorded in `auth.migrations` yet, in order, each step in a transaction of its own together with its
record, under an advisory lock, so two servers starting at once apply each step once. The lock is held
by a connection that is closed when `migrate` ends, however it ends, never returned to the pool: a
`migrate` dropped midway (a start timed out) leaves no pooled connection holding it. It answers how
many it applied; run at every start, it applies none when there is nothing new. A method named later has
its tables made then. A host's own method:

```rust
const FAKE: Migrations = Migrations {
    owner: "fake", // its name
    steps: &[include_str!("migrations/postgres/0001_fake_tokens.sql")],
};
aeacus_postgres::migrate(&pool, &[aeacus_postgres::EMAIL_CODE, FAKE]).await?;
```

It refuses, and changes nothing, when the schema has a step recorded that this build does not know (a
newer build migrated it), and when the `auth` schema has tables but no record of migrations.

`aeacus_sqlite::migrate(&pool, methods)` does the same for SQLite, recording in `auth_migrations`. All of
a run is one transaction that holds the write lock: it applies every step or none, and of two servers
starting at once the second waits and finds nothing left to do. It refuses a step recorded that the
build does not know; tables of the host's own in the same file are not its concern.

**There is no upgrade from 0.1.0.** Its schema was another server's (`schema/schema.sql`, 26 tables), made once
and never changed; `migrate` refuses it. A host on 0.1.0 starts from an empty `auth` schema, and its
users are made again.
