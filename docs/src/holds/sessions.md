# Single use, and sessions

- **Single use is decided by the database.** A code, a link's token, a link's
  code and a refresh token are each used up by the statement that deletes or
  locks their row. Of two requests at once, one wins. A token is signed before
  its proof is used up, so a hook's refusal uses nothing up.
- **One lock order**: the user's row, then what is the user's (a code, a link, a
  flow, a way in), then a session, then its refresh tokens. No two steps
  deadlock.
- **The claims hook can't rename the user.** It may add claims, but not change
  `sub`, `iss`, `exp`, `iat`, `jti`, `sid`, `amr` or `auth_time`, nor add a
  `typ` or an `act`. It may add audiences to `aud`, not drop ours, and must
  leave a `client_id`. A client's token keeps its `client_id`, `scope` and lack
  of an `acr` too. Otherwise the token is not signed (`server_error`).

## Refresh tokens

A refresh token is good once (RFC 9700 section 4.14.2). One sent again:

- **while none issued from it was used** gets a new token, and the unused one
  before it is revoked. This is a **deviation from RFC 9700 section 4.14.2**,
  which has every reuse be a breach: a client whose answer was lost would be
  signed out for it. Nothing is given up, since whoever holds the token that
  gave way sends it at its next renewal, which is reuse;
- **within `refresh_reuse_interval` of its first use** gets a sibling, and
  nothing is revoked. There is no interval by default (sixty seconds at most). A
  host that names one gives a thief that long to go unnoticed;
- **otherwise is reuse**: the session is deleted with its refresh tokens, and
  its access tokens are refused (`session_ended`).

## How long a session lives

- **`session_inactivity`**: how long it may go unrenewed. A week by default;
  five minutes to a year, and longer than an access token lasts (RFC 9700
  section 4.14.2; ASVS 7.3.1).
- **`session_lifetime`**: how long it may live at all, whatever renews it. None
  by default; when set, no shorter than `session_inactivity`, and ten years at
  most. **A deviation from guidance**: ASVS 7.3.2 and NIST SP 800-63B-4 section
  2.1.3 ask for one. No standard does, and reuse detection bounds a stolen
  token. A host that follows them sets it.
- **`max_sessions`**: how many a user may have at once (ASVS 7.1.2). None by
  default. A sign-in past it is never refused, which would lock the user out:
  the sessions unused longest end to make room, in the same step. The session
  that [the sign-in replaces](#signing-in-again) still counts then, so another
  browser's may end for it.

A renewal past a limit is refused with `session_ended`, and deletes the session.

## Signing in again

- **A browser holds one session.** Once a sign-in has made the new one, the one
  it held is ended, whoever's it was (ASVS 7.2.4: a sign-in "terminates the
  current session token"). Its refresh token names it, so an access token that
  ran out hides nothing. `SessionCookies::keep` [does it](#sessions-in-cookies).
  Other browsers' sessions stay.
- **What the browser held is never told.** The answer is the same for a live
  session, one that ended and a made-up token.
- **A first step alone ends nothing**: nobody is signed in before the second.
- **If the store fails to end it**, the sign-in stands, since it is made by
  then. The session lives until `session_inactivity` at the latest. The server's
  log says so; the audit log has the `signed_in` and no `session_ended`.
- **A client without cookies ends the old one itself**, by
  `POST /session/revoke` ([how](../writing-a-client.md#holding-a-session)). The
  API makes a session for a proof, and can't know that an app gives up another
  for it.
- **A proof made again keeps the session and its tokens. A deviation from
  guidance**: 7.2.4 asks for a new token then too. The refresh token is replaced
  at the next renewal, and reuse detection bounds a stolen one.

## Seeing and ending sessions

- **A user lists its sessions** (`GET /session`) and ends one, the others, or
  all, after a fresh proof (ASVS 7.5.2), so a stolen session can't pick off the
  rest. Giving up a token by `POST /session/revoke` needs no proof, and ends
  that token's session alone.
- **An admin does the same** for a user, or for everyone (ASVS 7.4.5):
  `/admin/users/{id}/sessions` and `/admin/sessions`. Everyone's are ended a
  user at a time, each under its lock. A sign-in made meanwhile is a new
  session, which may stay.
- **Another user's session is no session** (`session_not_found`), as one that
  never was.
- **A ban ends the user's sessions**, in the step that sets it (ASVS 7.4.2), and
  none is made behind it. It is timed (`ban_duration`, `1h30m`) or, without one,
  lasts until an admin lifts it (`"banned": false`, which lifts either kind).
  `ban_duration` without `"banned": true` is refused, and so is one that ends
  after 9999-12-30T22:00:00Z.

## What is kept of a device

Nothing, unless the host turns it on. Two settings, both off by default:

- **`session_device_name`**: a browser and a system in the crate's own words
  (`Firefox on macOS`), read from `User-Agent`. Nothing of the header's own text
  is stored.
- **`session_address`**: the whole address, from `client_address_header`, which
  must then be named. It is personal data in many places (ASVS 14.1).

Both say where a session was last used from: a renewal replaces them. They are
what the client says of itself, so they are shown (`GET /session`, the admin's
list) and never trusted: no session is refused for them, and no token or log
line has them. They are compared only to
[tell the user of a new one](users.md#what-the-user-is-told).

## Telling the host's back ends

An access token is self-contained: the crate's own check refuses an ended
session's at once, but a service that checks the signature alone takes it until
it runs out. So each receiver the host names
(`AuthServiceBuilder::logout_receiver`) is told of every session that ends, by
OpenID Connect Back-Channel Logout 1.0.

- **However it ended.** A trigger on `sessions` records it in the same step, so
  none is forgotten, and a restart loses nothing.
- **The logout token** (section 2.4) has `iss`, `aud` (the `client_id`), `iat`,
  `exp` (two minutes), `jti`, `events`, `sub` and `sid`, and is typed
  `logout+jwt`, so it is never taken for an access token. The claims hook has no
  say in it.
- **`logout::HttpLogoutReceiver`** posts it as section 2.5 says: HTTPS only, no
  redirect followed, ten seconds waited. 200 or 204 is done, 400 is refused. A
  host in the same process implements `LogoutReceiver`. Either checks the token
  as section 2.6 says.
- **Sent once the request is answered**, and again by `delete_expired`: at least
  a minute apart, five times at most. A session refused or given up is an audit
  entry (`logout_not_told`). A receiver may be told twice, when another was
  away.

**Deviations**: the crate is no OpenID Provider, so there is no discovery
document and no registered `backchannel_logout_uri` (sections 2.1 and 2.2), the
`sid` is in the access token, not an ID token, and every receiver is told of
every session (section 2.3).

## Sessions in cookies

`cookies::SessionCookies` keeps a session in the browser's cookies, for a host
that renders its pages on the server. `http::router` alone never reads the
session's cookies.

- **Three cookies**: the session's, `aeacus_access` and `aeacus_refresh`, and
  `aeacus_ticket`, where a second step's ticket waits; or the host's names
  (`named`). `HttpOnly`, `SameSite=Lax`, host-only, `Path=/`; over `https` also
  `Secure`, with the `__Host-` prefix (draft-ietf-httpbis-rfc6265bis). `Lax`,
  not `Strict`, since a provider's redirect back must carry them. A token too
  big for a cookie (4096 bytes) is logged, and that session renews at every
  request.
- **Three layers.** `guard(service, routes)` passes only a user signed in, with
  `Authenticated` in the request's extensions, and otherwise answers the host's
  refusal (`refusing`; by default a 401 problem). `open(service, routes)` passes
  nobody too. `api(service)` is the crate's own routes, taking the cookie beside
  the bearer.
- **A bearer comes first.** With an `Authorization` header, the cookies are not
  read.
- **A request that changes something must come from the host's own pages.**
  `SameSite` is not enough (the draft's section 8.8.1). So a request with a
  session's cookie and an unsafe method needs an `Origin` that is `site_url`'s
  or the issuer's; or, with none, a `Sec-Fetch-Site` of `same-origin` or
  `same-site`. Anything else is a 403 `cross_site_request`. The same holds for
  `GET /oidc/{provider}/start?intent=link`, which acts though it is a `GET`. The
  crate sets no CORS header, and a host must not allow credentials on these
  routes.
- **A run-out access token is renewed** by any layer, exactly as
  `POST /session/refresh` does.
- **Requests at once are renewed once.** A browser sends every request of a page
  with the same refresh token, so for two seconds each gets the pair the first
  got. The pairs are in the instance's memory: a host with several instances
  sends a browser to one of them, or names a `refresh_reuse_interval`.
- **A session's cookies that are no good are cleared**, both, with the refusal.
  A ticket's stays. So a request that another tab sent just before a sign-in,
  with the cookies of the session it replaced, may clear the new ones: that
  browser signs in again.
- **A store that can't be asked is a 503, never a sign-out**: the cookies stay.
- **Answers are `Cache-Control: no-store`** to a caller its cookies named,
  unless the route says otherwise.
- **Signing in** is the host's route: it calls the method, or is given what a
  provider's sign-in got (`Landing::landed`), and hands the `SignedIn` to
  `cookies.keep(...)`, whatever it is:
  - a session: its cookies are set, the session held before is
    [ended](#signing-in-again), and the ticket cleared;
  - a second step to make: the ticket is kept for as long as it is good, and the
    session held is left;
  - a step added to the session: its cookies are left, and the ticket cleared.
- **The second step** is one more such route: it sends `cookies.ticket(...)`
  with the code typed.
- **Signing out** is `cookies.sign_out(...)`, in a `POST` route behind `guard`
  or `open`. It clears these three cookies.
- **The way in last used** can be remembered, for the sign-in page to mark:
  `remembering_last_used()` has `keep` set a fourth cookie, `aeacus_last_used`,
  with the attributes of the others, and `cookies.last_used(...)` reads it.
  - It is a method's name (`email_code`, `magic_link`, `passkeys`) or
    `oidc:{provider}`, and never who signed in.
  - Only a session made sets it. After a second step it is the first step's way
    in, and a proof made again leaves it.
  - It is kept a year, and signing out leaves it: that is when it is of use. So
    it is off by default. Whoever opens the browser next sees which way in was
    used there, and the host may have to tell its users of the cookie, or ask
    them first.
  - It is a hint the browser sends, and decides nothing but what the page shows.
    It may name a way in since removed: show the others too.
  - The server is never asked which way in an address used last: the answer
    would tell who has an account.
- **The host still decides** its pages and its `Content-Security-Policy`: an
  injected script can't read the cookies, but can ask with them.

## Deleting what has run out

`AuthService::delete_expired` deletes it, a batch at a time. The host calls it
on a schedule; on tokio,
`tokio::spawn(runtime::delete_expired_every(service.clone(), Duration::from_secs(3600)))`
is one: at once, then every hour. A failed run is logged and the next goes on.

- A revoked refresh token's hash is kept a year by default, since detecting
  reuse needs it. A live one is never deleted while its session lives.
- A used link's or provider's code is kept `expired_retention` (a day) past its
  end, so that a second use is told apart.
- A user signed up and never confirmed goes `expired_retention` after its last
  proof ran out. One an admin made never does.
