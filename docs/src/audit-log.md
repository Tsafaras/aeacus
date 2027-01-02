# The audit log

An entry in `auth.audit_log_entries` for each event below, to answer whether
someone tried to get in, and why someone who should can't. `created_at` is its
time, `ip_address` the client's address or empty, and `payload` its JSON:
`action`, `user_id`, `reason` and the details named here. A sign-in's has its
`method`, and a provider's its `provider`.

- **What is done has its entry, or is not done.** The step of the store that
  does it writes it. If the log can't be written the request fails, and nothing
  is used up.
- **A refusal is written after, by itself**, unless it ends a session. If that
  can't be written it is logged as an error, and the answer stands. So are an
  e-mail sent, a back end not told, and the sum of everyone's sessions ended.
- **Nothing secret is in an entry**: no token, code, link, hash, e-mail text or
  metadata value.
- **An entry names a user by `user_id`.** An address is kept, as `email`, only
  where no user has it.
- **A malformed request leaves no entry.**
- **The client's address** comes only from `AuthConfig::client_address_header`;
  by default none is recorded. Name a header only if the proxy in front sets it
  on every request, over whatever came in. Of a list, the last address is taken.
- **An entry goes before it is older than `audit_retention`** (90 days), while
  the host runs `delete_expired`.
- **`by: admin`** means the host's admin key. Which person it was for is the
  host's to record.

A refusal's `reason` is one named here, or else the
[error code](api.md#refusals) answered.

## Signing in

| `action` | Written when | Details and reasons |
|---|---|---|
| `sign_in_requested` | an e-mail was sent | `sent: confirmation`; `again: true` to prove a user again |
| `sign_in_request_refused` | one was asked for and not sent | `no_user`, `not_invited`, `not_confirmed`, `too_soon`, `hourly_limit`, `send_failed`, `nothing_to_confirm` |
| `signed_up` | a user was made by signing up | |
| `link_opened` | an e-mailed link landed with its code | |
| `provider_answered` | a provider's answer was taken | a link's: `by: user`, `kind` |
| `second_step_asked` | a first step was passed: a ticket, and no session | `second_step`; `session_id` when signed in already |
| `signed_in` | a session was made | `session_id`, `account_role`; `sessions_ended` when the proof confirmed the address |
| `sign_in_refused` | a proof got no session | [below](#why-a-proof-was-refused) |
| `proved_again` | a proof was added to a session | `session_id`; `weak: true` for [the weaker proof](holds/oidc.md#the-weaker-proof) |
| `proof_again_refused` | one was not | as `sign_in_refused`; `other_user`, `not_started_again`, `not_authenticated_again` |

## Sessions

| `action` | Written when | Details and reasons |
|---|---|---|
| `token_refreshed` | a session was renewed | `session_id`, `account_role` |
| `token_refresh_refused` | a refresh token got nothing | `banned`, `session_unused`, `session_too_old`; `session_id`, `account_role` |
| `refresh_token_reuse_detected` | a used one was sent again, and the session ended | `refresh_token_reused`; `session_id`, `account_role` |
| `session_ended` | one ended with no sign-out | `session_id`; `too_many_sessions` and `replaced` ([by a sign-in](holds/sessions.md#signing-in-again)) with `for_session`; `code_reused` |
| `signed_out` | one ended by its user or an admin | `session_id`; `revoked` (`refresh_token`, `access_token`); `scope`, `sessions_ended`; `by_session`; `by: admin` |
| `sign_out_refused` | none ended | `insufficient_user_authentication`, `session_not_found` |
| `all_signed_out` | an admin ended everyone's, after each user's `signed_out` | `by: admin`, `users`, `sessions_ended` |
| `logout_not_told` | a back end was not told | `session_id`; `refused` with `receiver`, `unreachable` |

## Ways in and the second step

| `action` | Written when | Details and reasons |
|---|---|---|
| `identity_added`, `identity_removed` | a way in added or removed | `kind`, `identity_id`, `by`: `user`, `admin`, `sign_in` (a vouched address linked it), `address_confirmed` (removed as one was confirmed) |
| `identity_add_refused`, `identity_remove_refused` | or not | `insufficient_user_authentication`, `identity_taken`, `identity_linked`, `identity_not_found`, `last_identity`; a passkey's or a provider's reasons, as [below](#why-a-proof-was-refused), with `credential_id_too_long`, and a link's `no_start`, `other_session` |
| `passkey_renamed`, `passkey_rename_refused` | a passkey named again, or not | `identity_id`; `identity_not_found` |
| `second_step_added`, `second_step_add_refused` | a second step turned on, or not | `by: user`; `no_ticket`, `insufficient_user_authentication`, `second_step_on`, `second_step_invalid` |
| `second_step_removed`, `second_step_remove_refused` | turned off, or not | `by`; `with`: `recovery_code`, `fresh_proof` (a passkey's); a second step's reasons, `insufficient_user_authentication`, `second_step_not_found` |
| `recovery_codes_renewed`, `recovery_codes_renew_refused` | new recovery codes, or not | `by`; `with`, and the reasons, as for turning it off |

## Clients

| `action` | Written when | Details and reasons |
|---|---|---|
| `client_added`, `client_add_refused` | a client made, or not | `by`, `client_id`, `kind` (`key`, `issuer`); `insufficient_user_authentication`, `too_many_clients`, `user_not_found` |
| `client_revoked`, `client_revoke_refused` | revoked, or not | `by`, `client_id`; `client_not_found` |
| `client_token_issued`, `client_token_refused` | a client got a token, or not | `grant`, `client_id`, `issuer`; `no_client`, `wrong_kind`, `revoked`, `expired`, `banned`, `unknown_or_used`, `malformed`, `bad_signature`, `bad_key`, `wrong_algorithm`, `wrong_type`, `wrong_issuer`, `wrong_audience`, `no_exp`, `expired_assertion`, `assertion_too_long`, `not_yet`, `no_jti`, `invalid_scope`; a subject token's `unknown_issuer`, `wrong_subject`, `expired_token`, `unknown_key`, `discovery_failed`, `keys_failed`; the claims hook's |

## The admin

| `action` | Written when | Details and reasons |
|---|---|---|
| `user_created`, `user_changed`, `user_deleted`, `link_generated` | an admin did so | `by: admin`; `changed`, by name; `ban` (`timed`, `no_end`) |
| `user_changed` | a user changed itself (`PATCH /me`) | `by: user`; `changed`, by name; `keys` of its metadata, by name; its `language` |
| `admin_refused` | the admin API was called without an admin key | `not_admin`, `token_invalid`, `token_missing` |

## Why a proof was refused

The reasons of `sign_in_refused`, by what was tried:

| | `reason` |
|---|---|
| anything | `banned`, `unknown_or_used` (used up by another request first), or the claims hook's code |
| an e-mailed code | `wrong_code`, `expired`, `no_code` (its request has none, so it is about nobody), `too_many_attempts`, `too_many_attempts_again` (the user's tries), `other_session` (a code to prove a user again, tried without its session), `way_in_removed` |
| a link | `expired`, `no_flow`, `flow_expired`, `wrong_verifier`, `code_reused`, `link_not_opened`, `link_token_posted` (a PKCE link's token), `other_session`, `way_in_removed` |
| a second step (`method: totp`) | `wrong_code`, `code_reused`, `too_many_attempts`, `no_ticket`, `no_second_step`; `with: recovery_code` when one was tried |
| a passkey | `no_challenge`, `expired`, `unknown_credential`, `wrong_origin`, `wrong_rp_id`, `wrong_challenge`, `wrong_ceremony`, `bad_signature`, `user_not_present`, `user_not_verified`, `counter_backwards`, `other_user_handle`, `invalid_answer` |
| a provider's answer | `no_state`, `no_flow`, `wrong_provider`, `expired`, `other_browser`, `provider_error`, `no_code`, `discovery_failed`, `keys_failed`, `token_refused`, `no_id_token`, `wrong_issuer`, `no_issuer`, `wrong_audience`, `wrong_nonce`, `expired_token`, `bad_signature`, `invalid_id_token`, `wrong_subject` (UserInfo's), `userinfo_failed`, `api_failed` (GitHub's), `provider_not_found`, `not_authenticated_again` |
| a provider's code | `no_flow`, `flow_expired`, `wrong_verifier`, `code_reused`, `no_code` and `no_verifier` (a landing without them), `not_signed_in` (a proof again, with nobody signed in) |
| an address vouched for | `unverified_address`, `no_user`, `not_invited` |
