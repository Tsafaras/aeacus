# The audit log

An entry in `auth.audit_log_entries` for each event below: `created_at` is its time, `payload` its JSON
(`action`, `user_id`, `reason` and the details named here), `ip_address` the client's address or empty.
They answer whether someone tried to get in, and why someone who should get in can't. Every sign-in
entry names its method (`email_code`, `magic_link`, `passkeys`, `oidc`, or the host's own) as `method`, and
a provider's sign-in its provider as `provider`.

| `action` | Written when | `reason`, details |
|---|---|---|
| `sign_in_requested` | a sign-in or confirmation e-mail was sent | `method`; `sent: confirmation` for a confirmation; `again: true` for one asked for by the user signed in, to prove itself again |
| `signed_up` | an address no user had asked for an e-mail, or was verified by a provider as it signed in, and a user was made for it | `method`; `provider` for a provider's |
| `sign_in_request_refused` | one was asked for and not sent (the answer was the same, but a 429 for `again: true`) | `no_user` (sign-up off, or the address no longer a way in), `not_confirmed` (sign-up off), `too_soon` (the address's interval), `hourly_limit` (about the address when no user was made), `send_failed`, `nothing_to_confirm` |
| `link_opened` | an e-mailed link was opened, and landed with its code | `method` |
| `provider_answered` | a provider's answer was taken, and the browser landed with its code: a sign-in's names nobody yet, a link's its user | `method`, `provider`; a link's `by: user`, `kind` |
| `signed_in` | a session was made | `session_id`, `method` (the second step's, when one was made); `account_role` if one was named; `sessions_ended` when a method's proof confirmed the address and the user's other sessions ended |
| `second_step_asked` | a first step was passed by a user with a second: a ticket was given, and no session | `method`, `second_step`; `session_id` when the user was signed in already |
| `proved_again` | a proof was added to the session of a user signed in | `session_id`, `method`; `weak: true` for the weaker proof (`Provider::weak_proof_again`: GitLab's by its preset, another provider's if the host says so) |
| `proof_again_refused` | a proof sent with a user's token got no step | as `sign_in_refused`; `other_user` (the proof is not the caller's); `not_started_again` (a provider's code of a flow not started to prove a user again, sent with a token: not used up); `not_authenticated_again` (the provider's `auth_time` is not after the session's sign-in: not used up) |
| `sign_in_refused` | a proof got no session | `banned` and `unknown_or_used` (used up by another request first), for any method; for an e-mailed code or link, `way_in_removed` (the user's address is no longer a way in); a code: `wrong_code`, `too_many_attempts`, `too_many_attempts_again` (the user's tries at codes to prove itself again are spent), `other_session` (only a code to prove the user again waits, for another session's token: not tried), `no_code` (none waiting, or used), `no_user`, `expired`; a link: `unknown_or_used`, `expired`, `link_token_posted` (a PKCE link's token posted), `no_flow` (no flow, or no such link's code), `link_not_opened`, `flow_expired`, `other_session` (a link to prove the user again traded without the token of the session that asked: not used up), `wrong_verifier` (the code is used up by it), `code_reused` (a link's code used again: the session it made is ended); a second step (`method: totp`): `no_ticket` (unknown, used or run out: it names nobody), `no_second_step`, `wrong_code`, `code_reused`, `too_many_attempts`; `with: recovery_code` when one was tried; a passkey: `no_challenge` (unknown, used or run out), `expired`, `unknown_credential` (it names nobody), `wrong_origin`, `wrong_rp_id`, `wrong_challenge`, `wrong_ceremony`, `bad_signature`, `user_not_present`, `user_not_verified`, `counter_backwards`, `other_user_handle`, `invalid_answer`; a provider's answer (`provider`): `no_state`, `no_flow` (unknown or used), `wrong_provider`, `expired`, `other_browser`, `provider_error`, `no_code`, `discovery_failed`, `token_refused`, `no_id_token`, `wrong_issuer`, `no_issuer`, `wrong_audience`, `wrong_nonce`, `expired_token`, `bad_signature`, `invalid_id_token`, `not_authenticated_again` (asked to authenticate the user again, the ID token has no `auth_time`, or one from before the flow was started), `wrong_subject` (UserInfo's `sub` is not the ID token's), `userinfo_failed`, `api_failed` (GitHub's), `provider_not_found`; a provider's code: `no_flow`, `wrong_verifier`, `flow_expired`, `no_code` and `no_verifier` (a landing without its code, or without the cookie that keeps its verifier), `code_reused` (traded again: `sessions_ended` says if the session it made was ended), `not_signed_in` (a flow started to prove a user again landed with nobody signed in: not used up); a method that vouches for an address: `unverified_address`, `no_user` (no user has the account, nor the verified address, and sign-up is off: the address is kept), `unknown_or_used` (what matched changed meanwhile); or the error code answered (a hook's refusal: its own code, or `hook_refused`) |
| `token_refreshed` | a session was renewed | `session_id`; `account_role` if one was named |
| `token_refresh_refused` | a refresh token got no session | `banned`, `session_unused` or `session_too_old` (the session was past a limit of its age, and was ended), or the error code answered |
| `refresh_token_reuse_detected` | a used refresh token was sent again, and the session was ended | `session_id` |
| `user_metadata_changed` | a user saved metadata | `keys`: the names of the keys, not their values |
| `session_ended` | a session was ended by the store, with no sign-out: to make room for a new one, or because the code that made it was used again | `session_id`; `too_many_sessions`, with `for_session`, the one it gave way to; `code_reused`, beside the `sign_in_refused` of whoever used it again |
| `signed_out` | a session ended: revoked, or by `DELETE /session`, or by `DELETE /session/{id}`; or an admin ended a user's | `session_id`; `revoked` (`refresh_token`, `access_token`) for a revocation that ended one, `scope` (`others`, `all`) and `sessions_ended` (how many, none among them) for `DELETE /session`, `by_session` (the caller's) for `DELETE /session/{id}`; an admin's: `by: admin`, and `session_id` for one session, or `scope: all` and `sessions_ended`, for each user when everyone's are ended |
| `sign_out_refused` | `DELETE /session`, `DELETE /session/{id}` or `DELETE /admin/users/{id}/sessions/{session}` ended nothing | `session_id` and `scope`, `by_session`, or `by: admin`; `insufficient_user_authentication` (no fresh proof), `session_not_found` |
| `all_signed_out` | an admin ended every session of every user: each user's `signed_out` came before it | `by: admin`, `users`, `sessions_ended` (how many of each) |
| `logout_not_told` | a back end of the host's was not told that a session ended | `session_id`; `refused` (it answered so; `receiver` names it), `unreachable` (given up after five tries) |
| `second_step_added` | a user turned its second step on: the first code of a secret was right | `by: user` |
| `second_step_add_refused` | a secret was asked for and not made | `no_ticket`, or the error code: `insufficient_user_authentication`, `second_step_on`, `second_step_invalid` (a ticket's user has one on) |
| `second_step_removed`, `second_step_remove_refused` | a second step was turned off by its user, or removed by an admin; or was not | `by`: `user`, `admin`; a refusal's reason as a second step's below, or `second_step_not_found` |
| `recovery_codes_renewed`, `recovery_codes_renew_refused` | a user got new recovery codes; or did not | `by: user`; `with: recovery_code` when one was tried; a refusal's reason as a second step's |
| `identity_added`, `identity_removed` | a way in was added to a user or removed | `kind`, `identity_id`, `by`: `user`, `admin`, `sign_in` (a vouched address linked it), `address_confirmed` (removed as a vouched address confirmed the user's) |
| `identity_add_refused`, `identity_remove_refused` | one was asked for and refused | `by`; the error code: `insufficient_user_authentication`, `identity_taken`, `identity_linked`, `identity_not_found`, `last_identity`; a passkey's answer refused, as a passkey's sign-in (`no_challenge`, `wrong_origin`, ...); a provider's link (`provider`): its start (`no_start`, `no_flow`: unknown, used, run out or another provider's, naming nobody; `provider_unavailable`), its answer as a sign-in's (`other_browser`, `wrong_nonce`, ...), its code (`no_flow`, `other_session`, `wrong_verifier`, `flow_expired`, `code_reused`; `no_code` and `no_verifier` for a landing without its code or its cookie) |
| `passkey_renamed`, `passkey_rename_refused` | a user named one of its passkeys again; or did not | `identity_id`; `identity_not_found` |
| `admin_refused` | the admin API was called without an admin key | the user, if the bearer was a user's token; the reason: `not_admin`, or `token_invalid`, `token_missing` |
| `client_added`, `client_add_refused` | a client was made for a user; or was not | `by`: `user`, `admin`; `client_id`, `kind` (`key`, `issuer`); the error code (`insufficient_user_authentication`, `too_many_clients`) |
| `client_revoked`, `client_revoke_refused` | a client was revoked; or was not | `by`, `client_id`; `client_not_found` |
| `client_token_issued`, `client_token_refused` | a client got a token; or did not | `method: clients`, `grant`, `client_id`, `issuer` for a token exchange; `no_client`, `wrong_kind`, `revoked`, `expired`, `banned`, `unknown_or_used` (an assertion used, or the client revoked or its user banned meanwhile), `malformed`, `bad_signature`, `wrong_algorithm`, `wrong_type`, `wrong_issuer`, `wrong_audience`, `no_exp`, `expired_assertion`, `assertion_too_long`, `not_yet`, `no_jti`; a subject token's `unknown_issuer`, `wrong_subject`, `expired_token`, `unknown_key`, `discovery_failed`, `keys_failed`; `invalid_scope` |
| `user_created`, `user_changed`, `user_deleted`, `link_generated` | an admin did so | `by: admin` (`testing` for a user a host's test made); `changed`: what, by name; `ban`: a ban's kind, `timed` or `no_end` |

An entry with `by: admin` was the admin key's, so the host's: which person of the host's it was for,
if any, is the host's to record.

- **Nothing secret is in an entry**: no token, code, link, hash or e-mail text, and no metadata value.
- **An e-mail address only for want of an id.** An entry about a user names it by `user_id`. Only where
  no user has the address someone typed is the address itself kept, as `email`: without it, "nothing
  arrives" and "someone is trying addresses" could not be told from the log.
- **A link or token nobody knows names nobody**: it is recorded, with no user.
- **A malformed request leaves no entry**: it attempted nothing.
- **The client's address only from a header the host trusts** (`AuthConfig::client_address_header`; by
  default none is recorded). A client writes any header it likes, so a header says where a request came
  from only if the proxy in front of the server sets it itself on every request, replacing what came in;
  trusted blindly, it lets whoever is being logged choose the address the log shows, their own hidden or
  someone else's framed. Behind Envoy with `use_remote_address`, `x-envoy-external-address` is such a
  header. Of a list of addresses the last is taken (the nearest proxy's), and a value that is not an
  address is dropped.
- **An entry is never older than `audit_retention`** (90 days) while a host runs `delete_expired` on its
  schedule: each run deletes what would pass that age before the next, so an entry goes at an age between
  the retention less the schedule's interval, and the retention. (Deleting only what is already past it
  would leave entries up to an interval older.)
- **What is done has its entry, or is not done.** The entry of something done (a session made, renewed
  or ended; a user, a way in, a second step or a client added, changed or removed; a landing's code, an
  admin's link) is written by the step of the store that does it, so there are both or neither. A log that
  can't be written, on a full disk or by a host's own rule on its table, fails the request: a 500, or a
  503 when it may be asked again, and nothing is used up.
- **What is no step of the store's is written after it, by itself**: a refusal, an e-mail sent
  (`sign_in_requested`), a back end not told (`logout_not_told`), the sum of everyone's sessions ended
  (`all_signed_out`). If that can't be written, it is logged as an error and the request's answer stands: a
  refusal is no less one for want of its entry. So a server asked for more than its disk does may miss the
  entry of an attempt it refused, never of one that got in. OWASP ASVS 5.0, 16.3.1, asks for both, "successful and
  unsuccessful attempts": of a refusal's entry lost, the server's own log says which action it was.
