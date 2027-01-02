# The API

`openapi.json` describes it in full (OpenAPI 3.1), and a test holds the router
to it. A route exists only when the host names its method; any other is a 404
with no body. In the tables, a field with `?` may be left out, and
**fresh proof** marks a route that wants
[the user proved again](holds/users.md#proving-oneself-again).

## The server

| Route | |
|---|---|
| `GET /health` | the server's name, version and description |
| `GET /settings` | the ways to sign in, each with its terms; [who may sign up](holds/users.md#signing-up): `public`, `invitation` or `off`; `languages`, [those of the e-mails](emails.md#which-language), the default first; the second step, if any |
| `GET /.well-known/jwks.json` | the public keys |

## The caller

| Route | |
|---|---|
| `POST /session/refresh` | `{refresh_token, account_role?}`: the session renewed |
| `POST /session/revoke` | a form, `token=…`: signs out ([below](#signing-out)) |
| `GET /session` | the caller's sessions, newest first |
| `DELETE /session/{id}` | one of them ended; fresh proof |
| `DELETE /session?scope=others\|all` | the others ended, or all (the default); fresh proof |
| `PATCH /me` | `{user_metadata?, language?}`: metadata merged over the keys held, [2,048 bytes at most](holds/users.md#metadata); [the language of the user's e-mails](emails.md#which-language), or `null` to forget it |
| `GET /me/identities` | the caller's ways in, oldest first |
| `DELETE /me/identities/{id}` | one removed, never the last; fresh proof |

## Signing in

| Route | |
|---|---|
| `POST /email-code` | `{email, request?}`: a code e-mailed; answers its terms and its `request` ([a code belongs to one](holds/email-code.md#one-code-to-a-request)) |
| `POST /email-code/resend` | the same: the confirmation's code again |
| `POST /email-code/verify` | `{request, code, account_role?}`: a [proof](#what-a-proof-answers) |
| `POST /magic-link` | `{email, code_challenge, code_challenge_method: "S256", redirect_to?}`: a link e-mailed; answers its terms |
| `POST /magic-link/resend` | the same: the confirmation's link again |
| `GET /magic-link/open` | the link opened: a 303 to the page, with a code or why not |
| `POST /magic-link/session` | `{code, code_verifier, account_role?}`: a proof |
| `POST /magic-link/verify` | `{token, confirmation?, account_role?}`: an admin's link's token, a proof |
| `POST /passkeys/challenge` | anyone's challenge: `{challenge_id, options}` |
| `POST /passkeys/verify` | `{challenge_id, credential, account_role?}`: a proof |
| `GET /oidc/{provider}/authorize` | `?code_challenge&code_challenge_method=S256&redirect_to?&intent?`: a 303 to the provider. `intent=again` proves a user again |
| `GET /oidc/{provider}/callback` | the provider's answer: a 303 to the page, with a code or the one refusal |
| `POST /oidc/session` | `{code, code_verifier, account_role?}`: a proof |
| `GET /oidc/{provider}/start` | `?redirect_to?&account_role?&intent?`: `authorize` for [a host that renders its pages](holds/oidc.md#a-host-that-renders-its-pages-on-the-server); `intent` is `again` or `link` |
| `GET /oidc/{provider}/landing` | where that flow lands |

## Ways in and the second step

| Route | |
|---|---|
| `GET /passkeys` | the caller's passkeys, oldest first |
| `POST /passkeys/register` | a registration's challenge; fresh proof |
| `POST /passkeys` | `{challenge_id, credential, name}`: the passkey added; fresh proof |
| `PATCH /passkeys/{id}` | `{name}`: one named again |
| `POST /oidc/{provider}/link` | `{code_challenge, code_challenge_method: "S256", redirect_to?}`: `{url, expires_in}`, where to send the browser; fresh proof |
| `GET /oidc/{provider}/link?start` | the browser sent on to the provider |
| `POST /oidc/link` | `{code, code_verifier}`: the account added; fresh proof |
| `GET /totp` | `{on, recovery_codes}`: whether the caller has a second step, and its recovery codes left |
| `POST /totp/enroll` | `{ticket?}`: a secret, once: `{secret, uri}`; fresh proof, or the ticket |
| `POST /totp/verify` | `{ticket?, code}` or `{ticket?, recovery_code}`: a proof; the first code turns it on and answers `recovery_codes` too |
| `POST /totp/recovery-codes` | `{code}`, `{recovery_code}`, or `{}` after a fresh proof by a passkey: ten new ones, once |
| `POST /totp/disable` | `{code}`, `{recovery_code}`, or `{}` after a fresh proof by a passkey: turned off |

## Clients

| Route | |
|---|---|
| `POST /clients/token` | a form: [a client's proof](holds/clients.md), for an access token |
| `GET /clients` | the caller's clients, oldest first |
| `POST /clients` | `{name, scope?, expires_at?}` with `jwk`, or with `issuer` and `subject`: one made; fresh proof |
| `DELETE /clients/{id}` | one revoked |

## The admin

These take [the admin key](holds/tokens.md#the-admin-key) alone.

| Route | |
|---|---|
| `GET /admin/users` | `?email&per_page&after`: a page of users ([below](#listing-users)) |
| `POST /admin/users` | a user made |
| `GET`, `PATCH`, `DELETE /admin/users/{id}` | a user read, changed (a ban: `banned`, `ban_duration?`), deleted |
| `GET /admin/users/{id}/identities` | its ways in |
| `DELETE /admin/users/{id}/identities/{identity}` | one removed, never the last |
| `GET`, `DELETE /admin/users/{id}/sessions` | its sessions; all of them ended |
| `DELETE /admin/users/{id}/sessions/{session}` | one ended |
| `DELETE /admin/sessions` | every session of every user ended |
| `DELETE /admin/users/{id}/totp` | its second step removed |
| `GET`, `POST /admin/users/{id}/clients` | its clients; one made |
| `DELETE /admin/users/{id}/clients/{client}` | one revoked |
| `POST /admin/magic-links` | `{email, redirect_to?}`: a link's token, answered and not e-mailed |

A host that signs users in by code alone can keep `/admin/magic-links` and
`/magic-link/verify` with `MagicLink::admin_links(store, settings)`, which
e-mails nothing and is not in `GET /settings`.

## Who is asking

A route for a user takes its access token as `Authorization: Bearer`, or, where
the host serves the routes with
[`SessionCookies::api`](holds/sessions.md#sessions-in-cookies), its cookie.

## What a proof answers

One of three things, each a 200:

- **a session**:
  `{access_token, token_type: "bearer", expires_in, expires_at, refresh_token, user}`;
- **a ticket**: `{second_step, ticket, expires_in, enroll}`, when the user has a
  second step to make first. It is no session;
- **`{auth_time}`**, when the request carried a user's token: the proof is now a
  step of that session. No token is issued: the one held is good for what needed
  the proof, and the next renewal's says so. Another user's proof is refused
  (`other_user`), and not used up.

A user is:

```text
{id, email, confirmed_at, user_metadata, app_metadata, banned,
 ban_seconds_left, language, last_sign_in_at, created_at, updated_at}
```

`ban_seconds_left` is rounded up, and 0 for a ban with no end. A change that
would leave `user_metadata` larger than [its limit](holds/users.md#metadata),
the user's or an admin's, is a 400 `user_metadata_too_large`, and none of it is
saved.

## Refusals

A refusal is an RFC 9457 problem, `application/problem+json`:

```json
{"type": "about:blank", "status": 401, "title": "Unauthorized", "code": "code_invalid", "detail": "The code is wrong or has run out"}
```

`code` is what a client switches on: `invalid_request`, `invalid_json`,
`token_missing`, `token_invalid`, `user_not_found`, `session_ended`,
`user_banned`, `not_admin`, `cross_site_request`, `code_invalid`,
`second_step_invalid`, `second_step_on`, `second_step_not_found`,
`passkey_invalid`, `link_invalid`, `link_without_flow`, `not_public`,
`provider_invalid`, `provider_not_found`, `provider_unavailable`,
`invalid_grant`, `refresh_token_invalid`, `refresh_token_reused`, `email_taken`,
`user_metadata_too_large`, `no_user`, `other_user`,
`insufficient_user_authentication`, `identity_not_found`, `session_not_found`,
`identity_taken`, `identity_linked`, `last_identity`, `hook_refused`,
`too_many_emails`, `too_many_clients`, `client_token`, `client_revoked`,
`client_not_found`, `invalid_client`, `invalid_scope`, `invalid_target`,
`unsupported_grant_type`, `server_error`, `temporarily_unavailable`. The host's
claims hook may refuse with codes of its own.

- **A refusal that must not tell its causes apart** is the same to the byte for
  each, `detail` too. A body that is not the JSON asked for is told where it is
  wrong, and never quoted.
- **A database function's own refusal** is told under `database` of a
  `server_error`, only when the host's code raised it on purpose (SQLSTATE
  `P0001` or `PTxxx`; on SQLite, `RAISE(ABORT, …)`).
- **503 `temporarily_unavailable`** means the database can't be asked now, and
  may be soon: ask again after `Retry-After` (five seconds).
  **500 `server_error`** is any other failure. After either, what was asked may
  have been done. **502 `provider_unavailable`** means a provider can't be
  reached.

An answer that can carry a token or a code has `Cache-Control: no-store`, its
refusals too (RFC 6749 section 5.1).

## Signing out

`POST /session/revoke` is RFC 7009's revocation: a form, with one `token`.

- A **refresh token** ends its session, whether live or already renewed.
- An **access token** ends its session too, if it would pass as a bearer. An
  expired one ends nothing.
- **Every token gets the same 200** with no body, an unknown one too. Only a
  request without exactly one `token` is refused (`invalid_request`).
  `token_type_hint` is ignored.
- **There is no client authentication**: a session's client is public, and
  holding the token is what allows revoking it.

## Listing users

`GET /admin/users` answers `{users, total, next?}`, newest first. `email` keeps
the users whose address holds it, as written and in any case. `per_page` is 1 to
1000 (50). `next`, given back as `after`, asks for the page that follows; the
last page has none. There are no page numbers: a `page` is refused, not ignored.
