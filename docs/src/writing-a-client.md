# Writing a client

What a client must do for the rules above not to work against its own user. These move to the
documentation when there is one.

- **Trade a link's code once.** The page a link lands on gets `?code=…`; trade it at
  `POST /magic-link/session`, then take it out of the address bar. A second trade (a reload, a double
  click, an effect that runs twice) ends the session the first one made, as RFC 6749 section 4.1.2
  asks: a code seen twice may have been stolen.
- **Keep one refresh token per installation, and renew in one place at a time.** A refresh token is
  good once (RFC 9700 section 4.14.2), and the server allows no interval unless its host names one:
  two requests renewing with the same token look like a thief and the user, and the session ends at
  the next renewal of whichever was left with the token that gave way. So:
  - renew ahead of time, from one place: the session's `expires_at` says when the access token runs
    out, and a renewal a minute before it, by a timer, keeps requests from finding it run out;
  - when a request does find it run out (a 401 `token_invalid`), have every such request wait for one
    renewal and use its answer, not send its own;
  - between tabs, hold a lock for the renewal (`navigator.locks.request`, the Web Locks API) and keep
    the tokens where every tab reads them, so the tab that waited finds the new pair and sends nothing;
  - a host that renders its pages on the server does none of this: the crate's cookies renew once for
    the requests a browser sends at once (`cookies::SessionCookies`).
- **A refresh that got no answer may be sent again**, with the same token: while the token it issued was
  never used, it renews. Use the token of the answer that arrives last.
- **A 503 is no refusal**: the server can't answer now. Keep what is held, wait the seconds its
  `Retry-After` gives, and send the request again. A refresh is sent with the same token, as one that
  got no answer. A 500 is no refusal either, but is not mended by sending it again at once.
- **A 401 `refresh_token_reused` is the end of the session**, and of every token of it: sign the user
  in again, and send nothing more with what is held.
- **Sign out by revoking the refresh token** (`POST /session/revoke`, a form with `token`, as any OAuth
  library sends it), then forget both tokens. The answer is 200 whatever the token was. A 503 means it
  is still good, as far as the client knows (RFC 7009 section 2.2.1: "the client must assume the token
  still exists and may retry after a reasonable delay"): send it again after the seconds its
  `Retry-After` gives, before forgetting it.
- **Before a change to the user's ways in, have the user prove itself again**: a 401
  `insufficient_user_authentication` asks for it. Ask for the code or the link with the access token
  too (`POST /email-code`, `POST /magic-link`), so it is sent at once; send the proof (a code, a link's
  code) to the route that takes it, with the access token; the answer is `{"auth_time"}`, and the change
  may be sent again with the token already held. Renew the session if the host's services read
  `auth_time`. A 429 `too_many_emails` there means the server's e-mails for the hour are spent: show
  the wait its `Retry-After` gives, in seconds.
- **An answer with a `ticket` is not a session.** Ask the user for the code of its authenticator app
  and trade both at `POST /totp/verify`; with `"enroll": true`, show the secret of `POST /totp/enroll`
  first. Show the recovery codes when they are answered: they are not answered again. `GET /totp` says
  whether to offer turning it on or off, and when the recovery codes run low.
- **Hand the device what the server answers, and the server what the device gives.** With a
  passkey's challenge, `PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)` (or
  `parseCreationOptionsFromJSON` to add one) makes the options, and `credential.toJSON()` the answer
  to send with the `challenge_id`. A sign-in's challenge names nobody: ask for it as the sign-in page
  opens, with `mediation: "conditional"` for the browser to offer passkeys in an address field's
  autofill, or without for a dialog. A challenge is good for five minutes, and once.
- **Sign in with a provider by a navigation**, not a fetch: send the browser to
  `/oidc/{provider}/authorize` with a PKCE challenge kept in the app and the page to land on; trade the
  `?code=` it lands with at `POST /oidc/session` with the verifier, then take it out of the address bar.
  One sign-in at a provider at a time in a browser: a second started in another tab takes the cookie.
  A host that renders its pages on the server links to `/oidc/{provider}/start` instead, by a full page
  load, and writes a `Landing` (above): no challenge, no verifier and no trade of its own.
- **Link an account at a provider to a user signed in** in three steps: once it has proved itself
  again, `POST /oidc/{provider}/link` with its token and a PKCE challenge kept in the app; send the
  browser to the `url` answered by a navigation; post the `?code=` it lands with to `POST /oidc/link`
  with the verifier and the same token, within the fresh proof's window (five minutes by default).
  A host that renders its pages on the server keeps its session in cookies (`SessionCookies`), or
  says who is signed in (`Landing::signed_in`), and links, from its own pages, to `/oidc/{provider}/start?intent=again` to prove the user again, then
  to `/oidc/{provider}/start?intent=link` at the other provider, within the same window.
- **Count the tries**: `GET /settings` says how many a user has. After them the right code is refused
  too, for five minutes after the last try; for codes asked for to prove the user again, the tries are
  the user's across those codes, so a new code does not bring them back.
- **Prove the user again with the token that asked**: a code or link asked for with a session's token
  is taken only with that same token (the access token renewed in the same session will do), at
  `/email-code/verify` and `/magic-link/session`; without it, it is refused as a wrong code.
- **After removing a way in that was compromised**, offer to sign the other sessions out
  (`DELETE /session` with the scope `others`): removing a way in ends no session it made.
- **A script, a service or a CI job is a client of its user's.** Make one with its public key (`jwk`)
  or with its CI's issuer and `sub`; then any OAuth library's client credentials with
  `private_key_jwt`, `aud` the issuer (not the token endpoint), or a token exchange with the job's
  token (in GitLab, `id_tokens` with `aud` the issuer), at `POST /clients/token`. Ask for a new token as
  the last runs out: there is no refresh token. A client's token is for the host's services, not the
  API's own routes.
- **A page whose host keeps the session in cookies sends no token**: it asks the API's routes from
  the host's own origin, and the browser sends the cookies. A 403 `cross_site_request` is a
  request that changes something from an origin the host did not name (`site_url`, the issuer).
  It never renews: the server does, and sets the new cookies with any answer.
- **A refusal is switched on by its `code`**, never by its `title` or `detail`.
