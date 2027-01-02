# The schema

The tables are in the `auth` schema; on SQLite, they are named `auth_`
(`auth_users`). Each has one owner, whose numbered steps make it. Codes, tokens
and keys are there only as hashes (SHA-256). Every table but `migrations` has a
`created_at`, unless its columns say otherwise.

## The core's

| Table | Columns |
|---|---|
| `migrations` | `owner`, `step`, `applied_at` |
| `users` | `id`, `email` (unique, in lower case), `confirmed_at`, `email_sent_at`, `last_sign_in_at`, `user_metadata`, `app_metadata`, `banned`, `banned_until` (the epoch for none, or for a ban with no end), `signed_up` (not made by an admin), `language` (of its e-mails, a tag; null until known), `created_at`, `updated_at` |
| `identities` | `id`, `user_id`, `kind` (`email`, or the method's name), `subject`, `created_at`: a user's ways in; `kind` and `subject` are unique together |
| `sessions` | `id`, `user_id`, `amr` (its steps, newest first: `{method, amr, at, again?, factor?}`), `account_role`, `created_at`, `refreshed_at`, `device_name`, `address` |
| `refresh_tokens` | `id`, `token_hash`, `session_id`, `parent_hash`, `created_at`, `revoked_at` |
| `second_step_tickets` | `token_hash`, `user_id`, `session_id` (when signed in already), `step`, `account_role`, `created_at` |
| `ended_sessions` | `session_id`, `user_id`, `tries`, `claimed_at`: written by a trigger on `sessions`, kept until the host's back ends are told |
| `audit_log_entries` | `id`, `payload`, `ip_address`, `created_at` |

## The methods'

| Owner | Table | Columns |
|---|---|---|
| `email_code` | `email_codes` | `request_hash`, `user_id` and `code_hash` (neither, for tries at a request with no code), `attempts`, `session_id` (that asked, to prove the user again), `created_at` |
| `email_code` | `email_code_tries` | `user_id`, `attempts`, `attempted_at`: tries at codes to prove the user again |
| `magic_link` | `magic_link_tokens` | `token_hash`, `user_id`, `confirmation`, `flow_id`, `created_at` |
| `magic_link` | `magic_link_flows` | `id`, `user_id`, `code_challenge`, `created_at`, `auth_code_hash`, `code_issued_at`, `code_used_at`, `session_id` (that its code made), `asked_by` (the session that asked, to prove the user again) |
| `passkeys` | `passkeys` | `identity_id`, `public_key` (a COSE_Key), `sign_count`, `backup_eligible`, `backup_state`, `name`, `created_at` |
| `passkeys` | `passkey_challenges` | `id`, `user_id` (a registration's), `challenge`, `created_at` |
| `oidc` | `oidc_flows` | `id`, `kind` (`sign_in`, `link`), `start_hash`, `state_hash`, `browser_hash`, `provider`, `code_challenge`, `redirect_to`, `again`, `created_at`, `code_hash`, `code_issued_at`, `subject`, `email`, `email_verified`, `authenticated_at`, `code_used_at`, `session_id` (that its code made), `user_id` and `link_session_id` (a link's) |
| `totp` | `totp_secrets` | `user_id`, `secret` (encrypted), `key_id`, `confirmed_at`, `last_step`, `attempts`, `attempted_at`, `created_at` |
| `totp` | `totp_recovery_codes` | `user_id`, `code_hash` |
| `clients` | `clients` | `id`, `user_id`, `name`, `scope`, `public_key` or `issuer` and `subject`, `created_at`, `expires_at`, `revoked_at`, `used_at` |
| `clients` | `client_assertions` | `client_id`, `jti_hash`, `expires_at` |

A user's rows go with it (`ON DELETE CASCADE`), and a session's refresh tokens
with the session.

## Migrations

`migrate(&pool, methods)` applies the core's steps, then those of each method
named (`postgres::EMAIL_CODE`, `MAGIC_LINK`, `TOTP`, `PASSKEYS`, `OIDC`,
`CLIENTS`; the same in `sqlite`), and answers how many. Run it at every start:
it applies only what is not recorded, and a method named later has its tables
made then. A host's own method brings its own:

```rust
const FAKE: Migrations = Migrations {
    owner: "fake", // the method's name
    steps: &[include_str!("migrations/postgres/0001_fake_tokens.sql")],
};
postgres::migrate(&pool, &[postgres::EMAIL_CODE, FAKE]).await?;
```

- **Servers starting at once apply each step once.** On PostgreSQL each step is
  a transaction with its record, under an advisory lock; on SQLite the whole run
  is one transaction with the write lock.
- **It refuses, and changes nothing**, when an owner it is given has more steps
  recorded than this build knows, or, on PostgreSQL, when the `auth` schema has
  tables but no record of migrations.
- **`pending(&pool, methods)` says how many steps `migrate` would apply**, for a
  host that copies its database before an upgrade. It decides as `migrate` does,
  refuses what it refuses, and changes nothing.
- **A step once published never changes**: a change is a step added. A database
  made by version 0.11 or older must be made again: each owner's steps were
  merged into one, and not every such database is refused.
