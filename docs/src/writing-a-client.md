# Writing a client

What an app must do for the rules not to work against its own user. Switch on a
refusal's `code`, never its `title` or `detail`.

## Holding a session

- **Renew in one place at a time.** A refresh token is good once: two renewals
  with the same one look like a thief.
  - Renew by a timer, a minute before `expires_at`.
  - When a request does get a 401 `token_invalid`, have every such request wait
    for one renewal.
  - Between tabs, hold a lock (`navigator.locks.request`) and keep the tokens
    where every tab reads them.
  - A page whose host keeps the session in cookies does none of this: the server
    renews.
- **A renewal that got no answer may be sent again**, with the same token. Use
  the token of the answer that arrives last.
- **A 503 is no refusal.** Keep what is held, wait `Retry-After`, and send the
  request again. A 500 is none either, but sending it again won't mend it.
- **A 401 `refresh_token_reused` is the end of the session.** Sign the user in
  again.
- **Sign out with `POST /session/revoke`** and the refresh token, then forget
  both. After a 503 the token is still good: try again before forgetting it.
- **Signing in again makes another session.** Once it is there, end the one it
  replaces with `POST /session/revoke` and that one's refresh token, whoever's
  it was ([ASVS 7.2.4](holds/sessions.md#signing-in-again)). The server can't
  know that the app gives it up, and it would live on, held by nobody. A page
  whose host keeps the session in cookies does none of this either.

## Signing in

- **Say what signing in will do**: `sign_up` in `GET /settings` is `public`
  where anyone can make an account, `invitation` where one has to be invited,
  `off` where accounts are made for people. An address that may not sign up is
  answered as any other, so say beside the field that the e-mail comes only to
  those who may.
- **Trade a code from the address bar once**, then take it out of the address
  bar. A second trade (a reload, an effect that runs twice) ends the session the
  first one made.
- **An answer with a `ticket` is not a session.** Ask for the authenticator
  app's code and trade both at `POST /totp/verify`. With `"enroll": true`, show
  the secret of `POST /totp/enroll` first. Show the recovery codes when they
  come: they come once. Offer a passkey beside the code: it is two factors by
  itself, so `POST /passkeys/verify` answers the session, without the ticket.
- **Offer a passkey wherever a fresh proof is asked**, sent with the user's
  token. After one, `POST /totp/disable` and `POST /totp/recovery-codes` take
  `{}`, for a user whose phone is lost.
- **Keep the `request` that asking for a code answers**, and send it with the
  code typed. Keep it in the tab's own storage (`sessionStorage`), which
  outlives the tab's reload when a phone goes to read the e-mail, and never in
  an address. Send it when asking again too: the code waiting is replaced only
  if a new one is sent. A code is typed where it was asked for: another device
  asks for its own.
- **Count the tries**: `GET /settings` says how many a user has. After them the
  right code is refused too. For a sign-in's code, ask for a new one. At the
  second step, wait: five minutes after the last try, by default.
- **With a passkey**,
  `PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)` makes the
  options (`parseCreationOptionsFromJSON` to add one), and `credential.toJSON()`
  the answer to send. Ask for the challenge as the page opens, with
  `mediation: "conditional"`, to offer passkeys in the address field.
- **With a provider**, go by a navigation and not a fetch: send the browser to
  `/oidc/{provider}/authorize` with a PKCE challenge, and trade the `?code=` at
  `POST /oidc/session`. Do one at a time in a browser, since a second takes the
  cookie. A host that renders its pages links to `/oidc/{provider}/start`
  instead.
- **To mark the way in last used**, keep its name in the browser
  (`localStorage`) once a session is there, never when a button is pressed: a
  provider's has to wait for the trade of its `?code=`. Keep no address with it,
  leave it at a sign-out, and go on showing every way in. Nothing in the API
  says it, since that would tell who has an account. A host with cookies has
  [one for it](holds/sessions.md#sessions-in-cookies).

## Proving the user again

A 401 `insufficient_user_authentication` asks for it.

1. Ask for the code or the link **with the access token**, so that it is sent at
   once.
2. Send the proof with the same session's token; without it, it is refused as a
   wrong one. The answer is `{"auth_time"}`.
3. Send the change again, with the token already held. Renew first only if the
   host's services read `auth_time`.

A 429 `too_many_emails` means the hour's e-mails are spent: show the wait in
`Retry-After`. The tries are counted across such codes, so a new code does not
bring them back; five minutes without one do, by default.

- **To link an account at a provider**: prove the user again,
  `POST /oidc/{provider}/link`, send the browser to the `url`, then post its
  `?code=` to `POST /oidc/link` with the same token, all within the fresh
  proof's window (five minutes by default). A host that renders its pages links
  to `start?intent=again`, then `start?intent=link`.
- **After removing a way in that was compromised**, offer to end the other
  sessions: removing it ends none.

## In a page whose host uses cookies

Send no token: ask from the host's own origin, and the browser sends the
cookies. A 403 `cross_site_request` is a change asked for from another origin.

## A script, a service or a CI job

Make a [client](holds/clients.md) with its public key or its CI's issuer and
`sub`. Any OAuth library can then ask `POST /clients/token`: client credentials
with `private_key_jwt`, or token exchange with the job's token. The `aud` is the
issuer in both, not the token endpoint. There is no refresh token: ask again as
one runs out. The token is for the host's services, not this API.
