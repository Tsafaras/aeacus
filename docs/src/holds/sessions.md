# What it holds to: single use, and sessions

- **Single use, decided by the database.** A link's token, a code, a link's code and a refresh token are
  each used up by the statement that deletes or locks their row: of two requests at once, one wins. Each
  method keeps its proofs in tables of its own, which no other method's store reads. A
  token is signed before its proof is used up and thrown away if that fails, so a hook's refusal uses
  nothing up.
- **One lock order.** A step that locks rows takes them in one order: the user's row, then what is the
  user's (a code, a link, a flow, a way in), then a session, then its refresh tokens. A sign-in's use of its proof,
  a sign-out and a code used twice lock the user's row first, as a user's deletion does; a renewal finds
  its session unlocked, locks it, then locks and reads its token again. So no two of them deadlock, and
  none answers a 500 for it.
- **Refresh token reuse is detected.** A token is revoked as it is first used, and has been used when
  a token was issued from it. A used token sent again:
  - while none of the tokens issued from it has been used (the answer was lost), gets a new token, and
    the unused tokens issued from it before are revoked: a token has one live child at most, however
    often it is sent. **A deviation from RFC 9700 section 4.14.2, on purpose**: the RFC has every
    used token sent again be a breach, and a client whose answer was lost on the way (a phone
    between two networks) would be signed out for it. Nothing is lost by it: whoever holds the token
    that gave way sends it at its next renewal, which is reuse, and the session ends then;
  - within `refresh_reuse_interval` of its first use, if the host names one, gets a new token, a
    sibling of the one issued before, and nothing is revoked: only hashes are kept, so that token
    can't be given again, and every sender holds a live one. **There is no interval by default**, as
    the RFC has none. A host names one (sixty seconds at most) for clients that send one token twice
    at once and can't be changed, knowing what it gives up: a thief who sends a stolen token within
    the interval of its owner's renewal holds a live token of its own, and is not found out;
  - otherwise it is reuse, and so is a token that was revoked without being used (one that gave way to
    a newer one): the session is ended, deleted with its refresh tokens, so nothing of it renews, and
    the bearer check refuses its access tokens (`session_ended`). RFC 9700 section 4.14.2: the server
    "cannot determine which party submitted the invalid refresh token, but it will revoke the active
    refresh token", which forces the client to sign in again. A thief who renews at once after reuse
    is detected finds no session.
- **A session ends for being unused, and for being old if the host says so.** Two settings of
  `AuthConfig`, both counted by the store's own columns (`sessions.refreshed_at`, `created_at`):
  - `session_inactivity`, a week by default (five minutes to a year, and longer than an access token
    lasts, since a renewal is the only use of a session the server sees): how long a session may go
    unrenewed. Each renewal starts it over. RFC 9700 section 4.14.2: "Refresh tokens SHOULD expire if
    the client has been inactive for some time", and "the expiration time is at the discretion of the
    authorization server"; a week is the figure of OAuth 2.1's own example (draft 17, section 1.3.2:
    "extended as long as the refresh token is used at least once every 7 days"). It is also OWASP
    ASVS 5.0, 7.3.1. A device put away, or a token stolen and not yet used, is out in a week.
  - `session_lifetime`, none by default (when set: no shorter than `session_inactivity`, ten years
    at most): how long a session may live at all, from the sign-in that made it. Nothing starts it
    over, neither a renewal nor a proof made again. **A deliberate deviation from guidance**: OWASP
    ASVS 5.0, 7.3.2, asks for "an absolute maximum session lifetime", and NIST SP 800-63B-4 section
    2.1.3 for an overall timeout of 30 days at most at AAL1 (24 hours at AAL2). No standard asks for
    one: RFC 9700 names inactivity alone. With none, a session renewed at least weekly lives until it
    is revoked, and what bounds a stolen token is reuse detection (above), which ends the session the
    first time thief and owner both renew. A host that follows ASVS or NIST sets it.

  A renewal of a session past either is refused as any session that has ended is (`session_ended`,
  told only to whoever holds its token; the audit log says `session_unused` or `session_too_old`),
  and the session is deleted in that step, the step that would have renewed it
  (`Sessions::rotate_refresh_token`). Reuse is still told as reuse, first. The bearer check refuses
  its access tokens the same (`session_ended`), and `delete_expired` deletes such sessions, so none
  waits to be tried.
- **The host's back ends are told when a session ends** (`core/logout.rs`): OpenID Connect
  Back-Channel Logout 1.0. An access token is signed and self-contained: the crate's own check reads
  the session and refuses a revoked one's token at once, but a host's service that checks the
  signature alone goes on taking it until it runs out, an hour by default (RFC 7009 section 3 leaves
  that to the deployment). So each receiver the host names (`AuthServiceBuilder::logout_receiver`, a
  `LogoutReceiver`) is given a logout token for every session that ends, and drops what it holds of
  that session.
  - **Every session that ends, however it ended**: revoked, signed out, ended by its user or an
    admin, reused, past a limit of its age, given way to a new one, or gone with a ban or with its
    user. The store records it itself, in the step that ends the session (a trigger on `sessions`
    writes `ended_sessions`), so no step, and no cascade, can forget to; the suite holds a store to
    it. What is to be told therefore survives a restart.
  - **The logout token** is section 2.4's: `iss`, `aud` (the host's application, `client_id`), `iat`,
    `exp`, `jti`, `events` with the one member `http://schemas.openid.net/event/backchannel-logout`
    and an empty object, and both `sub` and `sid`, the `sid` every access token of the session
    carries. No `nonce` ("PROHIBITED"). Its header is typed `logout+jwt` ("It is RECOMMENDED that
    Logout Tokens be explicitly typed"), and it is signed with the key the access tokens are, found in
    the same JWKS. It is good for two minutes (section 4: "preferably at most two minutes in the
    future"). Its type is what keeps it from being taken for an access token: the bearer check takes
    `at+jwt` alone. The claims hook has no say in it, and it holds nothing of the session's tokens.
  - **A receiver** validates the token as section 2.6 says (signature, `iss`, `aud`, `iat`, `exp`,
    the event, no `nonce`), ends what it holds for the `sid`, and answers. Over HTTPS
    (`logout::HttpLogoutReceiver`, the `logout` feature) it is section 2.5's request: a POST of the
    form `logout_token=…` to the receiver's URL, HTTPS only and with no fragment (section 2.2), no
    redirect followed, ten seconds waited. 200 or 204 is a logout that succeeded (section 2.8), 400
    one that was refused. A host whose services are in this process implements the trait itself.
  - **Sent once the request is answered** (`ports::Background`), and again at each
    `delete_expired`. A receiver that refuses a token is not sent it again. One that is away, or
    answers anything else, is sent it again a minute later at the soonest, five times in all
    (section 2.5: the OP "SHOULD delay retransmission", and sends again only when the failure may
    pass); then the session is given up, and the audit log says which (`logout_not_told`). Of two
    servers at once, one tells of a session (the store's claim is one step). A receiver may be told
    twice of one session, when another receiver was away: section 2.7 has it answer the same ("the
    logout is considered to have succeeded"). A receiver found away is asked once in a run, not once
    for each session.
  - With no receiver, nobody is told, and what ended is forgotten at each `delete_expired`.

  **Deviations**, each for a reason. The crate is no OpenID Provider: it issues no ID Token, serves no
  discovery document, and registers no clients, so there is no `backchannel_logout_uri` registered
  (section 2.2) and no `backchannel_logout_supported` published (section 2.1): the receivers are the
  host's own back ends, named where the service is built. The `sid` is in the access token, where the
  specification puts it in the ID Token. And every receiver is told of every session, since the crate
  keeps no record of which back end saw which session (section 2.3).
- **A user sees its sessions, and ends any one after proving itself again.** OWASP ASVS 5.0, 7.5.2:
  "users are able to view and (having authenticated again with at least one factor) terminate any or
  all currently active sessions". `GET /session` lists the caller's user's sessions, the newest made
  first: each one's id (its tokens' `sid`), when it was made and last renewed, its `auth_time` and
  `amr` as its tokens say them, and which is the caller's. Nothing else is kept of a session to show,
  unless the host turns it on (below). `DELETE /session/{id}` ends one of them, the caller's own or another, with its
  refresh tokens, after a fresh proof (`Core::require_fresh_proof`; refused as RFC 9470 section 3
  says, as a way in's removal is): whoever holds a stolen session does not pick off the user's others
  by it. A session of another user's is no session (`session_not_found`), as one that never was. The
  audit entry says which session ended and from which (`signed_out`: `session_id`, `by_session`).
  `DELETE /session?scope=others|all` asks the same fresh proof: 7.5.2 says "any or all", and a proof
  asked for one session and not for all of them would stop nobody. The requirement names no window,
  and does not say a proof is spent by its use: a proof is fresh for `AuthConfig::fresh_proof` (five
  minutes; one to fifteen), as for a way in changed, so a user who has proved itself ends one session
  after another within it, from the session the proof was made in, and is asked again after. Only
  `POST /session/revoke` needs none: whoever holds a token may give it up (RFC 7009), and it ends
  that token's session alone.
- **A session keeps a device's name and the client's address only if the host turns each on.** A
  list of ids and times does not let a user pick the session to end. 7.5.2 says users "view" their
  sessions and nothing of what is shown; no standard does. So both are settings, each off by
  default: a host that turns neither on stores nothing more, and its list is as it was.
  - **`session_device_name`: a browser and a system, in the crate's own words.** The request's
    `User-Agent` is read (`core::audit::Device`) for the first browser it names among Edge, Opera,
    Firefox, Chromium, Chrome and Safari, and the first system among Windows, Android, iOS,
    iPadOS, macOS, ChromeOS and Linux; the name is `Firefox on macOS`, one of the two alone, or
    none. RFC 9110 section 10.1.5 gives the header's grammar and no meaning to its products: which
    stands for which browser is only what browsers send (MDN, "Browser detection using the user
    agent string"), and the list is the crate's to keep up. Not the header as sent, which Supabase
    Auth, better-auth and Ory Kratos keep (read in their sources): it is long, hard to read, and
    "the risk of a user being identified against their wishes" (10.1.5) is in its detail. Not a
    name the client sends: every route that takes a proof would take one more field. Because the
    words are the crate's, nothing of the client's text is stored: a name is 20 characters at the
    longest, the column holds 64, and a header of any length or content yields a known word or
    nothing.
  - **`session_address`: the address, whole.** From `client_address_header` only, as the audit
    log's is, and the settings are refused if it is on with no header named: a client writes any
    other header itself. An address is personal data in many places, and OWASP ASVS 5.0 chapter 14
    leaves what may be kept to "local laws and regulations", asking that the host know what it
    keeps (14.1.1, 14.1.2). So the promise is one a host can state: on, the whole address of the
    session's last use; off, none. Cut short, or as a place, are other promises, and the crate
    makes neither.
  - **The latest only.** Both are set by the sign-in, in the step that makes the session, and
    replaced by each renewal's (`POST /session/refresh`), by nothing if that request gave none:
    the list says where a session was last used from, not where it was opened. A proof made again
    while signed in changes neither.
  - **Shown, never trusted.** Both are what the client says of itself. `GET /session` and the
    admin's list show them (`device_name`, `address`; `null` for none; no such member when the
    setting is off, even for what was kept while it was on), as JSON text for a page to escape.
    They are never compared, no session is refused or ended for them, nothing before a proof
    depends on them, they are in no token and no log line, and they are deleted with the session's
    row.
- **An admin sees a user's sessions, ends one, all, or everyone's.** OWASP ASVS 5.0, 7.4.5:
  "application administrators are able to terminate active sessions for an individual user or for all
  users". `GET /admin/users/{id}/sessions` lists a user's sessions as `GET /session` does (none
  of them `current`), and `DELETE /admin/users/{id}/sessions/{session}`
  ends one of them, with its refresh tokens, in the step `DELETE /session/{id}` takes: the laptop
  stolen, the phone's session stays. A session of another user's is no session
  (`session_not_found`), as one that never was, so no id guessed says anything of another user, and
  none is ended through the wrong user's path. Its audit entry says which (`signed_out`:
  `session_id`, `by: admin`), or why nothing ended (`sign_out_refused`). A host's own
  routes call `AuthService::admin_sessions` and `AuthService::admin_end_session`, after
  `authorize_admin` or a check of their own.
  `DELETE /admin/users/{id}/sessions` ends every session of one user, with their refresh tokens, and
  leaves the user and its ways in as they were: for a device lost, when a ban or a deletion is too
  much. `DELETE /admin/sessions` ends every session of every user, for a signing key or a database
  feared read: the sessions made by the time of the request, a user at a time, each under the user's
  lock as any sign-out is, so none is skipped for being renewed just then and no request waits for
  the whole of it. A sign-in made while it runs is a new session, which may stay. Both answer how
  many ended, and leave an audit entry for each user (`signed_out` with `by: admin`); everyone's leaves
  one more, for the whole (`all_signed_out`). As after
  any revocation, the crate's own check refuses the sessions' access tokens at once, and the host's
  back ends are told (above).
- **A ban ends the user's sessions.** OWASP ASVS 5.0, 7.4.2: "the application terminates all active
  sessions when a user account is disabled or deleted". A ban set (`PATCH /admin/users/{id}`,
  `"banned": true`) deletes the user's sessions and their refresh tokens in the step that sets it, as a
  deletion does, so none works again when the ban is over: the user signs in again. No session is
  made behind a ban either: the store's step that uses a proof up makes none for a user banned since
  the proof was checked, and uses nothing up. A ban is timed, with `ban_duration` (`1h30m`), or has
  no end, without one (or with `0s`): it lasts until an admin lifts it (`"banned": false`, which
  lifts either kind), and no host has to make one up out of a very long time. `ban_duration` without
  `"banned": true` is refused. Either kind is refused at sign-in the same way. The audit entry is the
  ban's (`user_changed`, `banned` and `ban: timed` or `no_end`; `ban_lifted`).
- **A user may have any number of sessions at once, unless the host sets a limit.** OWASP ASVS 5.0,
  7.1.2, asks that this be decided and written down, with what happens at the maximum. The default is
  no limit: a phone, a laptop and a tablet are three sessions already, a limit set too low signs
  people out for no reason they understand, and what bounds the number is that sessions unused end
  (above). A host may name one, `AuthConfig::max_sessions` (at least one). A sign-in past it is never
  refused, or whoever holds one session could lock the user out: the sessions last used longest ago
  (renewed, or made if never renewed) are ended to make room, in the step that makes the new one and
  under the user's lock, so sign-ins at once never pass the limit together. Each is an audit entry
  (`session_ended`, `too_many_sessions`), written in the same step by the store, which alone knows
  which they were.
- **A session can be kept in the browser's cookies** (`cookies.rs`, the `axum` feature), for a host
  that renders its pages on the server, or whose pages' script must never hold a token. The glue is
  the same in every host and each mistake in it a security bug, so the crate has it:
  `cookies::SessionCookies`, made from the settings (`SessionCookies::new(&config)`). A host that
  keeps tokens its own way names none of it, and nothing of it runs: `http::router` never reads a
  cookie.
  - **The two cookies**, one for the access token and one for the refresh token: `aeacus_access`
    and `aeacus_refresh`, or the host's names (`named`). Nothing else is the host's to set. Both
    are `HttpOnly` (RFC 6265 section 4.1.2.6: no script reads them), `SameSite=Lax`, host-only,
    with `Path=/`. Over `https` they are `Secure` and carry the `__Host-` prefix
    (`__Host-aeacus_access`), which has a browser take them only with `Secure`, `Path=/` and no
    `Domain`: no other host, and no page in the clear, sets them. With an issuer in the clear,
    which the settings allow on this machine alone (`http://localhost`), they are neither: what
    is a secure channel "is defined by the user agent", and not every browser takes a `Secure`
    cookie there. `SameSite` and the prefix are not RFC 6265's but those of the draft that is to
    replace it (draft-ietf-httpbis-rfc6265bis-22 sections 4.1.2.7 and 4.1.3.2, in the RFC Editor's
    queue and not yet an RFC), which browsers follow. `Lax`, not `Strict`: a provider's redirect
    back is a navigation from another site, and must carry them. The access token's cookie lasts
    as its token does, the refresh token's as long as a session may go unrenewed
    (`session_inactivity`). OWASP ASVS 5.0 asks the same as guidance (3.3.1 to 3.3.4). A token
    with so many claims that its cookie passes 4096 bytes is not kept by a browser (RFC 6265
    section 6.1; ASVS 3.3.5): that is logged, and such a session renews at every request.
  - **Three layers, one set of rules.** `cookies.guard(service, routes)` is for the host's routes
    for users signed in: a request passes with its caller in its extensions
    (`core::service::Authenticated`, so the route authenticates nothing) and its access token as
    its bearer, for what the host calls with one; anyone else gets the host's refusal
    (`refusing`: a redirect to its sign-in page, for pages; by default the 401 problem a bearer's
    route answers). `cookies.open(service, routes)` is the same for routes anyone may ask: nobody
    signed in passes, with no caller. `cookies.api(service)` is the crate's own routes
    (`http::router`) taking the cookie beside the bearer: `/session`, `/me`, `/totp/*`
    and every method's route that takes a bearer, each judging
    the cookie's token exactly as it judges a bearer's.
  - **A bearer comes first.** A request with an `Authorization` header is judged by it alone, as
    without the layer: its cookies are not read, renewed or cleared. A good cookie does not
    rescue a bad bearer.
  - **A request that changes something comes from the host's own pages.** `SameSite=Lax` keeps
    another site's `POST` from carrying the cookies, and the draft itself says not to stop there
    (section 8.8.1: it should not be "the extent of a site's defense against CSRF"; a sibling
    host of the same site is not another site). So a request that carries either cookie with a
    method that is not safe (RFC 9110 section 9.2.1: any but `GET`, `HEAD`, `OPTIONS`, `TRACE`)
    must pass one check, `http::from_the_host`, the same on the host's routes and the crate's:
    its `Origin` (RFC 6454 section 7; Fetch section 3.2 has a browser send it with every request
    whose method is neither `GET` nor `HEAD`) is exactly the origin of `site_url` or of the
    issuer; or, with no `Origin`, its `Sec-Fetch-Site` is `same-origin` or `same-site` (Fetch
    Metadata Request Headers section 2.3). Anything else is a 403 `cross_site_request`, the
    cookies left as they are: `null`, another origin, `cross-site`, `none`, and **neither header
    at all**, which is a browser too old to send them or no browser, and a client that is no
    browser sends a bearer. A request with a bearer is not checked: no other site's page can
    make a browser send one. `GET /oidc/{provider}/start?intent=link`, a safe method that acts,
    is held to the same check. No standard asks for it; OWASP ASVS 5.0 does, as guidance (3.5.1,
    3.5.3). **No answer is readable from another origin**: the crate sets no CORS header
    anywhere, and a host must not add one that allows credentials to these routes (ASVS 3.4.2).
  - **A session is renewed when its access token ran out**, or its cookie did, by any of the
    three layers, exactly as `POST /session/refresh` renews one: the refresh token rotated, its
    reuse detected, the audit entry written. The new pair is set with the answer and the route
    is handed the new token. Only a token that is missing, has run out or is not this server's
    is renewed: a client's token (`act`) is refused as everywhere (`client_token`), whatever
    refresh token is beside it.
  - **Requests at once with one run-out token are renewed once.** A browser sends every request
    of a page, and every tab it restores, with the same refresh token, and a refresh token is
    good once: renewed one by one, all but the first would be reuse. So the layer renews once,
    and for two seconds gives every request that comes with that token the pair the first got:
    the same pair, so whichever answer the browser keeps last it holds the session's one live
    token, and the audit log has one `token_refreshed`. The two seconds are the crate's own
    figure, no standard's: long enough for what a page sends at once to arrive. A thief who
    sends the cookie in those seconds is given the pair too, and is found out at the next
    renewal, the user's or its own, which ends the session. Past them the old cookie is reuse
    as for any client (RFC 9700 section 4.14.2): the session ends and the cookies are cleared.
    **The pairs are kept in the instance's memory**, by the hash of the token they were renewed
    for: requests at once that a balancer sends to two instances are renewed by each, as for an
    answer lost ("Refresh token reuse is detected", above), and the browser may keep the pair
    that gave way, which ends the session at its next renewal. A host with several instances
    sends a browser to one of them (a sticky route), or names a `refresh_reuse_interval`.
  - **Cookies that are no good are cleared, both**, with the refusal: a forged token, a client's,
    a session ended (a ban ends them), a refresh token reused or unknown. `guard` answers the
    host's refusal; `open` passes the request as nobody's; `api` hands the route the access
    token it came with, so that the route says why, as of a bearer.
  - **A request that could not be checked is never passed, and never taken for a sign-out.**
    When the store cannot be asked, every layer answers the server's failure (a 503 problem, or a 500),
    keeps the cookies, and does not ask the host's refusal: a database that is down sends
    nobody to the sign-in page, and signs nobody out.
  - **An answer to a caller its cookies named is not stored**: `Cache-Control: no-store`, unless
    the route set a `Cache-Control` of its own. RFC 9111 section 3.5 keeps a shared cache from
    reusing an answer to a request with `Authorization`, and says nothing of a cookie.
  - **Signing in** is the host's route, on its server: it calls the method (`EmailCode::verify`,
    ...) or is given the session by `Landing::landed`, and keeps it with
    `cookies.set(response.headers_mut(), &session)`, so no token is in a body a script reads, or
    in a URL. **Signing out** is `cookies.sign_out(&service, &request_headers,
    response.headers_mut())` in a route of the host's behind `guard` or `open` (a `POST`, so
    held to the check above): the session ended as `POST /session/revoke` ends one, both cookies
    cleared. If the session could not be ended the cookies stay, and signing out is tried again.
  - **Proving a user again, and linking an account, need no token code** (below, "A host that
    renders its pages on the server"): the provider's two routes are among those `api` serves,
    so they know who is signed in, renewed if need be; `Landing::signed_in` is the trait's own.
    A code or a link to prove the user again is asked for and traded by the page's own requests
    to the crate's routes, which the cookie authenticates.
  - **What the host still decides**: its pages and its sign-in routes; how a refusal looks;
    where a second step's ticket is kept between the two steps; that its pages and the API are
    on one host (the cookies are host-only), the API's routes reached through `api`; and its
    own `Content-Security-Policy`, since a script injected into a page cannot read the cookies
    but can still ask with them.
- **A user's account is the hook's to name.** The hook is told the token's claims (above). It may add
  claims and change the user's own; it may not change `sub`, `iss`, `exp`, `iat`, `jti`, `sid`, `amr`
  or `auth_time`, nor add a `typ` (the header's) or an `act`, which marks a client's token; it may name more audiences in `aud` but not drop
  ours, and must leave a `client_id`. Otherwise the token is not signed (`server_error`).
- **What has run out is deleted, and nothing a session needs.** `AuthService::delete_expired` applies
  the rules of `core/expiry.rs`, then each method deletes from its own tables by its own
  (`SignInMethod::delete_expired`), a batch at a time; a host
  calls it on a schedule (the library starts no task). On tokio, with the `tokio` feature,
  `tokio::spawn(runtime::delete_expired_every(service.clone(), Duration::from_secs(3600)))` is that
  schedule: a run at once, then one an hour (a second at least) for as long as the task lives, each
  told the hour as `next_run_in`; a run that fails is logged and the next goes on, and a run late moves
  the next ones on rather than making up for it, so audit entries may outlive `audit_retention` by that
  lateness. Aborting the task, or dropping the future, stops it. A revoked refresh token's hash is kept a year by
  default, because detecting reuse needs its row: for that long, a revoked token sent again ends its
  session, and the client of a stolen session may come back only after months away. Once deleted it is a
  token nobody knows, which gets no session either. A token that is not revoked is never deleted while
  its session lives, and a session goes when it has no refresh token left, or is past a limit of its
  age (above), its tokens with it, or at once, when reuse ends it. A link's code
  used is kept until it would have run out, so that its second use is told apart. A ticket for a
  second step goes as it runs out. A user signed up and
  never confirmed goes `expired_retention` after the last proof e-mailed to it ran out (ten minutes
  after it was sent, the longest either method allows); a user an admin made is never deleted by it.
