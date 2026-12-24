# The API

`openapi.json` describes it (OpenAPI 3.1), and `tests/each/openapi.rs` holds the router to it, route for route,
and its list of the crate's own codes to the crate's.

| Route | What it does |
|---|---|
| `GET /health` | the server's name and version |
| `GET /settings` | the ways to sign in that are on, each with its terms, whether sign-up is, and the second step if there is one: `{"methods": {"email_code": {...}, "magic_link": {...}}, "sign_up": true, "second_step": {"totp": {...}}}` |
| `GET /.well-known/jwks.json` | the public keys |
| `POST /session/refresh` | `{"refresh_token", "account_role"?}`: the session renewed |
| `POST /session/revoke` | a form, `token=…&token_type_hint=…`: RFC 7009's revocation, the way to sign out (below); 200, no body |
| `DELETE /session?scope=others\|all` | ends the caller's other sessions, or all the user's (`all` unless named), after a fresh proof; 204 |
| `GET /session` | the caller's sessions, the newest made first: `{"sessions": [{"id", "created_at", "refreshed_at", "auth_time", "amr", "current"}]}`, with `device_name` and `address` where the host keeps them |
| `DELETE /session/{id}` | one of the caller's sessions ended, whichever, after a fresh proof; 204 |
| `PATCH /me` | `{"user_metadata"}`: the caller's metadata, over the keys held |
| `GET /me/identities` | the caller's ways in: `{"identities": [{"id", "kind", "subject", "created_at"}]}`, oldest first |
| `DELETE /me/identities/{id}` | one of them removed, after a fresh proof, never the last (204) |
| `POST /email-code` | `{"email"}`: a code e-mailed; answers the code's terms; with the caller's token and its own address, a code to prove it again, at once (below) |
| `POST /email-code/resend` | `{"email"}`: the confirmation's code again |
| `POST /email-code/verify` | `{"email", "code", "confirmation"?, "account_role"?}`: a session; with the caller's token, the caller proved again (below) |
| `POST /magic-link` | `{"email", "code_challenge", "code_challenge_method": "S256", "redirect_to"?}`: a link e-mailed; answers the link's terms; with the caller's token and its own address, a link to prove it again, at once (below) |
| `POST /magic-link/resend` | the same: the confirmation's link again |
| `GET /magic-link/open?token&confirmation?&redirect_to` | the link opened: a 303 to the landing page, with a code or why not |
| `POST /magic-link/session` | `{"code", "code_verifier", "account_role"?}`: an opened link's code, for a session, or the caller proved again |
| `POST /magic-link/verify` | `{"token", "confirmation"?, "account_role"?}`: an admin's link's token, for a session, or the caller proved again |
| `GET /totp` | whether the caller has a second step, and its recovery codes left: `{"on", "recovery_codes"}` |
| `POST /totp/enroll` | `{"ticket"?}`: a secret for an authenticator app, shown once: `{"secret", "uri"}` |
| `POST /totp/verify` | `{"ticket"?, "code"}` or `{"ticket"?, "recovery_code"}`: the second step, for the session, or as a step of the caller's; the first code of a secret turns it on and answers `recovery_codes` too |
| `POST /totp/recovery-codes` | `{"code"}` or `{"recovery_code"}`: ten new recovery codes for the caller, shown once, the old ones stopped: `{"recovery_codes"}` |
| `POST /totp/disable` | `{"code"}` or `{"recovery_code"}`: the caller's second step turned off (204) |
| `DELETE /admin/users/{id}/totp` | a user's second step removed (204) |
| `POST /passkeys/challenge` | a sign-in's challenge, for anyone: `{"challenge_id", "options"}`, `options` WebAuthn's `{"publicKey"}` in JSON |
| `POST /passkeys/verify` | `{"challenge_id", "credential", "account_role"?}`: the device's answer, for a session, or the caller proved again |
| `POST /passkeys/register` | a registration's challenge for the caller, after a fresh proof: `{"challenge_id", "options"}` |
| `GET`, `POST /passkeys` | the caller's passkeys, `{"passkeys": [{"id", "name", "created_at"}]}`, oldest first; `{"challenge_id", "credential", "name"}`, the device's answer to a registration: the passkey added, after a fresh proof |
| `PATCH /passkeys/{id}` | `{"name"}`: one of the caller's passkeys named again (204); removed as any way in (`DELETE /me/identities/{id}`) |
| `GET /oidc/{provider}/authorize?code_challenge&code_challenge_method=S256&redirect_to?&intent?` | a sign-in at the provider: a 303 there, and the browser's cookie; with `intent=again`, a flow to prove again the user whose token its code is traded with |
| `GET /oidc/{provider}/callback` | the provider's answer: a 303 to the landing page with a code, or the one refusal |
| `POST /oidc/session` | `{"code", "code_verifier", "account_role"?}`: the code traded for a session, or, the code of a flow started with `intent=again`, the caller proved again |
| `GET /oidc/{provider}/start?redirect_to?&account_role?&intent?` | for a host that renders its pages on the server (with `Oidc::landing`): as `authorize`, the PKCE verifier made by the server and kept in a second cookie of the browser's; with `intent=again` to prove again the user signed in on the browser, with `intent=link` to link an account to it |
| `GET /oidc/{provider}/landing?code&redirect_to?&account_role?&intent?` | where such a flow lands: the code traded with the cookie's verifier, and the session, the step added, the account linked, or the refusal, given to the host's `Landing`, which answers |
| `POST /oidc/{provider}/link` | `{"code_challenge", "code_challenge_method": "S256", "redirect_to"?}`: the caller starts linking an account at the provider, after a fresh proof: `{"url", "expires_in"}`, where to send the browser |
| `GET /oidc/{provider}/link?start` | the browser sent with a link's start: a 303 to the provider, and the browser's cookie, or the callback's one refusal |
| `POST /oidc/link` | `{"code", "code_verifier"}`: a link's code, with the token that started it, for the account added as a way in: the identity, after a fresh proof |
| `GET`, `POST /admin/users` | a page of users (`?email&per_page&after`), `{"users", "total", "next"?}` (below); a user made |
| `GET`, `PATCH`, `DELETE /admin/users/{id}` | a user; changed (a ban, `banned` and `ban_duration`, ends its sessions; below); deleted (204) |
| `GET /admin/users/{id}/identities` | a user's ways in, as `/me/identities` |
| `DELETE /admin/users/{id}/identities/{identity}` | one of them removed, never the last (204) |
| `GET`, `DELETE /admin/users/{id}/sessions` | a user's sessions, as `GET /session`; every one of them ended: `{"sessions_ended"}` |
| `DELETE /admin/users/{id}/sessions/{session}` | one of them ended (204) |
| `DELETE /admin/sessions` | every session of every user ended: `{"sessions_ended"}` |
| `POST /admin/magic-links` | `{"email", "redirect_to"?}`: a link's token for a user, answered and e-mailed to nobody, for `/magic-link/verify` |
| `POST /clients/token` | a form: a client's proof, its key's assertion (`client_credentials`) or an issuer's token (token exchange), for `{"access_token", "token_type": "bearer", "expires_in", "scope"?}` and no refresh token (below) |
| `GET`, `POST /clients` | the caller's clients, `{"clients": [...]}`, oldest first; `{"name", "scope"?, "jwk"}` or `{"name", "scope"?, "issuer", "subject"}`, and `"expires_at"?`: a client made, after a fresh proof |
| `DELETE /clients/{id}` | one of the caller's clients revoked, at once (204) |
| `GET`, `POST /admin/users/{id}/clients`; `DELETE /admin/users/{id}/clients/{client}` | a user's clients; one made; one revoked |

`/admin/*` take the admin key alone: the host itself, since no user is an admin (Tokens and admins).

Every route that takes a bearer takes the session's cookie in its place, for a host that serves
the routes with `SessionCookies::api` and for no other ("A session can be kept in the browser's
cookies", below).

A method's routes exist only when the host names the method: `/email-code*` with `EmailCode`,
`/magic-link*` and `/admin/magic-links` with `MagicLink`, `/passkeys*` with `Passkeys`, `/oidc/*` with `Oidc`, `/totp/*` and
`/admin/users/{id}/totp` with a second step (`Totp`), `/clients*` and `/admin/users/{id}/clients*` with
`Clients`. A `MagicLink` made by
`MagicLink::admin_links(store, settings)`, with no mailer or templates, e-mails nothing, has
`/admin/magic-links` and `/magic-link/verify` alone, and `GET /settings` does not list it: a host that
signs users in by code alone keeps an admin's way to a session. Any route that does not exist is a 404 with no body: there is no password, anonymous or phone
sign-in, no implicit flow, and no route of sign-up's own (below).

A session is `{"access_token", "token_type": "bearer", "expires_in", "expires_at", "refresh_token",
"user"}`. A user is `{"id", "email", "confirmed_at", "user_metadata", "app_metadata",
"banned", "ban_seconds_left", "last_sign_in_at", "created_at", "updated_at"}`, the times RFC
3339 or `null`. `banned` says whether the user is banned now; `ban_seconds_left` is what a timed ban
has left, rounded up so that one still on never reads 0, and 0 for a ban with no end or for none.

`GET /admin/users` lists the users newest first, and by id, highest first, among those made at once:
the same order on every call. `email` keeps only the users whose address holds it, in any case, as
written (`%` and `_` are no wildcards). `per_page` is 1 to 1000, 50 if not given. The answer has
`total`, how many users the filter holds in all, and `next` unless the page is the last: given back
as `after`, it asks for the page that follows, from the last user of this one, so a user made while
an admin reads neither repeats one nor hides one, and a host never asks for an empty page. There
are no page numbers: a host counts pages from `total` and `per_page`, and goes from one to the next.
A `page` in the query is refused (`invalid_request`, 400), not ignored: ignored, every number would
answer the first page, and a host that counts pages up would never reach the last.

A route that takes a proof (`/email-code/verify`, `/magic-link/session`, `/magic-link/verify`, a
method's own) answers one of three things, each a 200:

- a session, as above;
- `{"second_step", "ticket", "expires_in", "enroll"}` when the user has a second step to make first
  (below): no session, and nothing a host could take for one;
- `{"auth_time"}` when the request carried the token of a user signed in (`Authorization: Bearer`):
  the proof was added to that session as a step, the user **proving itself again**. Nothing new is
  issued: the session's next renewal gives a token whose `auth_time` and `amr` say so, and the crate's
  own check reads the session, so the token already held is good for what needed the proof. A proof
  that is another user's is refused (`other_user`, 403), and a token that is no good as any bearer's
  is (`token_invalid` and the rest); neither uses the proof up. A provider's code is one only if its
  flow was started for it (`intent=again`, below): what a provider answers to a sign-in may be a
  session still open there, where a code e-mailed or a passkey's answer is made as it is given.

A refusal is an RFC 9457 problem, `Content-Type: application/problem+json`, of type `about:blank`:
its `title` is the HTTP status phrase, the same at every occurrence (RFC 9457 sections 3.1.3 and
4.2.1: "the title SHOULD be the same as the recommended HTTP status phrase"), and what is said of this
one is its `detail`:

```json
{"type": "about:blank", "status": 401, "title": "Unauthorized", "code": "code_invalid", "detail": "The code is wrong or has run out"}
```

`code` is what a client switches on: `invalid_request`, `invalid_json`, `token_missing`,
`token_invalid`, `user_not_found`, `session_ended`, `user_banned`, `not_admin`, `cross_site_request`, `code_invalid`, `second_step_invalid`, `second_step_on`, `second_step_not_found`,
`passkey_invalid`, `link_invalid`, `link_without_flow`, `not_public`, `provider_invalid`, `provider_not_found`, `provider_unavailable`, `invalid_grant`, `refresh_token_invalid`, `refresh_token_reused`,
`email_taken`, `no_user`, `other_user`, `insufficient_user_authentication`, `identity_not_found`, `session_not_found`,
`identity_taken`, `identity_linked`, `last_identity`, `hook_refused`, `too_many_emails`, `too_many_clients`, `client_token`,
`client_revoked`, `client_not_found`, `invalid_client`, `invalid_scope`, `invalid_target`,
`unsupported_grant_type`, `server_error`, `temporarily_unavailable`. The host's claims hook may refuse with codes of its own, beside these. A refusal that
must not tell its causes apart is the same to the byte, `detail` too, for every cause. A `detail` never quotes what the client sent: a body
that is not the JSON asked for is told where and of what kind, not with the parser's words, which
would quote it. A database's own refusal is told under `database` (`{"code", "message", "detail"?,
"hint"?}`) of a `server_error` only when a function of the host application (a trigger's) raised it on
purpose (SQLSTATE `P0001`, `RAISE EXCEPTION`'s, or `PTxxx`): a constraint's own error names the row it
met, a user's id among them, and is not told. On SQLite a trigger's `RAISE(ABORT, 'message')` is such a
refusal, told under the same code, `P0001`: the answer is the same on both backends.

**A server that failed answers one of two things.** A 503 `temporarily_unavailable`, with `Retry-After`,
when its database can't be asked now and may be soon: no connection to it or none free in time, a server
stopping, starting or with no room for one more, or on SQLite a write whose time did not come. RFC 9110
section 15.6.4 has 503 for a server "currently unable to handle the request due to a temporary overload or
scheduled maintenance"; the code is the one RFC 6749 section 4.1.2.1 gives the same. `Retry-After` is five
seconds, as long as `connect`'s pools wait for a connection: how long it will be, the server can't know.
Any other failure is a 500 `server_error`, which asking again will not mend. After either, what was asked
may have been done: a connection can be lost as the answer comes.

Every answer of a route that can carry a token or a code (`/session/refresh`, `/session/revoke`,
`/email-code/verify`, `/magic-link/open`, `/magic-link/session`, `/magic-link/verify`,
`/admin/magic-links`, `/totp/enroll`, `/totp/verify`, `/totp/recovery-codes`, `/totp/disable`, and a passkey's
challenges and sign-in, `/passkeys/challenge`, `/passkeys/register`, `/passkeys/verify`, and a provider's
routes, `/oidc/{provider}/authorize`, `/oidc/{provider}/callback`, `/oidc/session`, `/oidc/{provider}/start`, `/oidc/{provider}/landing`, `/oidc/{provider}/link`, `/oidc/link`, and `/clients/token`), its refusals too, has `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749
section 5.1: "in any response containing tokens, credentials, or other sensitive information"), so its
headers say nothing of which it was. A list of ways in carries no secret (an address, a credential's id, an account at a provider)
and is not marked: it answers only a request with `Authorization`, and a shared cache "MUST NOT use a
cached response to a request with an Authorization header field to satisfy any subsequent request"
(RFC 9111 section 3.5).

**Signing out is revoking a token** (RFC 7009). `POST /session/revoke` takes a form
(`application/x-www-form-urlencoded`, as section 2.1 defines the request, unlike the rest of the API):
`token`, once, and `token_type_hint`, which is ignored, since the type is told by the token itself
(section 2.1: the server "MAY ignore this parameter"). A refresh token of a session (live, or revoked
by a renewal) ends that session: its refresh tokens go with it, and the bearer check refuses its access
tokens (`session_ended`), as section 2.1 says the server "SHOULD also invalidate all access tokens
based on the same authorization grant". An access token ends its session too ("the server MAY revoke
the respective refresh token as well"), once verified exactly as the bearer check verifies one (key,
algorithm, `typ`, `iss`, `aud`, an `exp` not passed); an admin key is no access token. **An expired
access token ends nothing**: it is already "an invalid token", for which section 2.2 answers 200
because "the purpose of the revocation request, invalidating the particular token, is already
achieved"; its session is ended with its refresh token. Every token, live, already revoked, expired,
malformed or unknown, is answered the same 200 with no body (section 2.2), `no-store`; a token nobody
has is looked for once, by its hash, whatever its shape. Both types are supported, so
`unsupported_token_type` (section 2.2.1) is never answered. A request without exactly one `token` is
refused, `invalid_request` (400; RFC 6749 section 5.2: "missing a required parameter", "repeats a
parameter").

**There is no client authentication.** Section 2.1 has the server validate "the client credentials
(in case of a confidential client)" and check that the token "was issued to the client making the
revocation request". The clients of sessions are public, with no registration and no credentials
(their one `client_id` is a setting, above), so there is nothing to validate, and every session's
token was issued to the one client there is: holding the token is what allows revoking it. A refresh
token's holder could end its session anyway, by using it twice. A user's client (below) is revoked as
a client, by its user or an admin; its token is no session's, and revoking it ends nothing.

`DELETE /session` keeps what RFC 7009 does not cover: ending the caller's other sessions (`others`)
or all of them (`all`), with its bearer token and after a fresh proof (below). OWASP ASVS 5.0
requirement 7.4.3 asks for "the option to terminate all other active sessions after a successful
change or removal of any authentication factor": the user who has just changed one has just proved
itself, so the option needs no second proof.
