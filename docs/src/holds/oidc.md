# What it holds to: providers

- **An account at a provider is a way in** (`methods/oidc/`, the `oidc` feature): OpenID Connect Core
  1.0 (incorporating errata set 2) with any provider set up from its discovery document (OpenID Connect
  Discovery 1.0, errata set 2), and GitHub by OAuth 2.0 and its API, with the `openidconnect` (4.1) and
  `oauth2` (5) crates, not by hand. The authorization code flow with PKCE `S256` (RFC 7636 section 4.2)
  and nothing else: no implicit flow (RFC 9700 section 2.1.2), no password grant.
  - **The settings** (`OidcSettings`): the providers, each a `Provider` with its name (in the routes and
    `amr`), its client id, its client secret (a `Secret`) and its scopes; how long a sign-in at the
    provider is good for (`lifetime`, ten minutes; one to thirty), its code once answered
    (`code_lifetime`, five minutes; thirty seconds to ten, RFC 6749 section 4.1.2), and a call to a
    provider (`timeout`, ten seconds; one to sixty); and `roots`, the root certificates (PEM) a
    provider's certificate is checked against in place of the system's, for a provider under the host's
    own authority. A provider has two more settings, for a flow that proves a user again (below):
    `weak_proof_again` (off, but in `Provider::gitlab`), by which a host takes a weaker proof from a
    provider that cannot or does not say when the user authenticated, and `again_parameters`, what more its authorization endpoint is sent for such a flow;
    `sign_in_parameters` is what more it is sent for every other flow (a sign-in, a link), and
    `Provider::google` sets `prompt=select_account` in both (OpenID Connect Core section 3.1.2.1: the
    provider "SHOULD prompt the End-User to select a user account"), since a browser holds several
    Google accounts at once and Google otherwise picks one with no way to another. An issuer
    or endpoint not `https://`, two providers of one name, a name not of lower-case letters, digits,
    `-` and `_`, an OpenID Connect provider not asked for `openid`, or an `again_parameters` or `sign_in_parameters` that names what the crate sends itself (`state`,
    `max_age`, `claims`, ...; RFC 6749 section 3.1: a parameter "MUST NOT be included more than once"), is
    refused when the method is made.
  - **The presets**: `Provider::google` (the issuer `https://accounts.google.com`, the scopes `openid
    email`: [Google's OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)),
    `Provider::gitlab` (`https://gitlab.com`, `openid email`: [GitLab as an OpenID Connect
    provider](https://docs.gitlab.com/integration/openid_connect_provider/); a GitLab of the host's own is
    `Provider { protocol: Protocol::OpenIdConnect { issuer }, ..Provider::gitlab(id, secret) }`, which
    keeps its proof again, below), and `Provider::github`: GitHub's OAuth apps have no ID
    token, so the account is its user's id (`GET /user`) and the address the one its emails API marks
    `primary`, counted as verified only if it is marked `verified` too (`GET /user/emails`, the scope
    `user:email`; [authorizing OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps),
    which takes PKCE `S256` since July 2025; [the emails API](https://docs.github.com/en/rest/users/emails)).
    **Adding a provider** is `Provider::openid_connect(name, issuer, client_id, secret)` for any OpenID
    Connect provider, or a `Provider` with `Protocol::GitHub` and its URLs for a GitHub Enterprise
    Server; register `{issuer}/oidc/{name}/callback` with it as the redirection URI.
  - **The flow.** The app sends the browser to `GET /oidc/{provider}/authorize` with its own PKCE
    challenge and the page to land on (held to the allow list, as a link is). The server keeps the flow
    and sends the browser on to the provider with a `state` (256 random bits), a PKCE challenge of its
    own and, for OpenID Connect, a `nonce`; the browser keeps a random key in a cookie (`aeacus_oidc`:
    `HttpOnly`, `Secure`, `SameSite=Lax`, its path the provider routes'), which is that PKCE verifier,
    and whose hash the nonce is (OpenID Connect Core section 15.5.2): only hashes are stored. Asking is,
    as a passkey's challenge, an answer to anyone that waits on the store (to keep the flow) and on the
    provider's discovery document, about no user. The provider answers at `GET
    /oidc/{provider}/callback`; the browser lands on the page with a code (256 random bits, its hash
    kept), which the app trades with its verifier at `POST /oidc/session`. A page that merely saw a
    redirect holds neither verifier.
  - **A proof again is asked for as the flow is started**, by one rule on both routes that start
    one: `authorize?intent=again` for an app, `start?intent=again` for a host that renders its pages
    on the server (below). The flow is kept as such on the server, and what its code is for is the
    flow's to say, never the request that trades it:
    - Its code never makes a session. Traded with the token of a user signed in (`POST
      /oidc/session` with the bearer; at the landing, the token `Landing::signed_in` names), it is
      added to that session as a step. Without one it is `token_missing`; a token that is no good is
      refused as a bearer's is everywhere; a proof that is another user's is `other_user` (403).
      None uses the code up, and none falls back to a new sign-in.
    - **A sign-in's code is no proof again.** `POST /oidc/session` with a bearer and the code of a
      flow started without the intent is refused (`invalid_request`, 400; `not_started_again` in
      the audit log), and the code is not used up: without the bearer it is still the sign-in it
      was started as. The provider was not asked to authenticate the user, so its answer may be a
      session still open there; and a session made in place of the proof the app asked for is
      what the app would not expect. At the landing, where a cookie is there at any sign-in and
      names nobody on purpose, such a code is a new sign-in and the cookie is not looked at.
    - **The provider is asked to authenticate the user**, not only to say a session is still open
      there: the flow is sent with `max_age=60` (OpenID Connect Core section 3.1.2.1: past
      `max_age` "the OP MUST attempt to actively re-authenticate the End-User"). It is the minute
      between clocks that the check below allows, so it lets in nothing the check would not; and
      not 0, which the section makes "equivalent to prompt=login", because doorkeeper-openid_connect
      (GitLab's) holds 0 to one second, finds the sign-in it has just asked for older than that as
      the user comes back, and asks again for ever. (GitLab can ask for ever at 60 too, for a
      reason of its own: below.) `max_age` is the one sent because of what it lets this server check: with
      it "the ID Token returned MUST include an auth_time Claim Value" (and section 2: the claim is
      then "REQUIRED"), where `prompt=login` alone promises nothing in the answer. It is sent with
      `claims={"id_token":{"auth_time":{"essential":true}}}` too (section 5.5.1: `auth_time` as
      an Essential Claim, which section 2 makes "REQUIRED" as well): a provider that does not
      take the parameter "SHOULD return a set of Claims ... it believes would be useful" (section
      5.5), and one provider answers `auth_time` for it alone (Google, below). The answer is
      taken only if its ID token has an `auth_time` not before the flow was started (section
      3.1.3.7, step 13: "the Client SHOULD check the auth_time Claim value"; a minute between the
      two clocks is allowed, the claim being in whole seconds): without one, or with an older one,
      it is refused as any answer of the provider's (`provider_invalid`; the audit log says
      `not_authenticated_again`). RFC 9700 says nothing of authenticating again.
    - **Asked to authenticate the user, a provider may end its own session first.** How it
      re-authenticates is the provider's (section 3.1.2.1 says only that it "MUST attempt to
      actively re-authenticate"), and some sign the user out before asking again: GitLab does
      (its `reauthenticate_resource_owner` signs the user out, then shows its sign-in page). From
      then the user is signed out of the provider in that whole browser, every tab, until it signs
      in there again; one who leaves the flow unfinished stays signed out there. Its session here
      is not touched: nothing here ends a session at a provider. A host that sends its users to
      prove themselves again says so where it sends them.
    - **The proof is a sign-in at the provider after the session's.** The `auth_time` is kept with
      the account until the code is traded, and the trade refuses it if it is not after the sign-in
      that opened the caller's session (401 `insufficient_user_authentication`, the code not used
      up; the audit log says `not_authenticated_again`): that sign-in, or an older one, is no
      "full reauthentication" (OWASP ASVS 5.0 requirement 7.5.1), though it be within the minute
      `max_age` allows. The step added is of the `auth_time`, not of the trade, so the session's
      `auth_time` says "when the End-User authentication occurred" (OpenID Connect Core section 2),
      and `fresh_proof` runs from then.
    - **A provider with no ID token cannot say when the user authenticated**: plain OAuth 2.0 has
      no `auth_time` (of the presets, GitHub; any `Protocol::GitHub` of the host's own). So
      `intent=again` is refused for it at the start (`invalid_request`), from the settings: a
      session still open there would pass for a proof, and a proof made again is to be the user
      authenticating again (OWASP ASVS 5.0 requirements 7.5.1, "full re-authentication", and
      7.5.2, "having authenticated again with at least one factor", as guidance). The users of
      such a provider prove themselves again another way (a passkey, an e-mailed code).
    - **A host whose users have no other way may take a weaker proof from such a provider**, or
      from one whose ID token has no `auth_time` (Google, below):
      `Provider { weak_proof_again: true, ..Provider::github(id, secret) }`, for each provider,
      off unless set. **A deliberate deviation from guidance**, the host's to choose and named for
      what it is. The flow is the same one, started with `intent=again`, bound to its browser,
      its code traded with the user's token; what is taken for the proof is that this new round
      trip came back as **an account the user already has as a way in**. The account's address is
      not looked at, so an account the user does not have yet is `no_user` (403) and links
      nothing, though its verified address be the user's. What that shows: the browser that holds
      the user's session here also holds a session at the provider for the user's account there,
      now. A token or a cookie of this server's, stolen alone, does not pass. What it does not
      show: that the user typed anything. Someone at a browser left signed in at both passes, which
      is what ASVS 7.5.1 and 7.5.2 ask a proof again to stop; a host that follows them leaves the
      setting off and gives its users a passkey or an e-mailed code. No standard is departed from:
      OpenID Connect's `max_age` and `auth_time` are an ID token's, and a provider with an ID token
      is then sent no `max_age` and no `claims`, so no `auth_time` is asked for that would go
      unchecked.
      The proof is told apart wherever it is recorded: its step's `amr` is
      `oidc:{provider}:session` (above), and its audit entry (`proved_again`) has `"weak": true`.
      `require_fresh_proof` takes it as any proof again: that is what the host turned on.
    - **A provider with an ID token is held to its `auth_time`** unless `weak_proof_again` is
      named for it, by the host or by its preset (`Provider::gitlab`, below): nothing else lowers
      that.
    - **Google departs from OpenID Connect Core here.** Its discovery document lists no
      `auth_time` among `claims_supported`, and its ID token has none for `max_age` (sections
      3.1.2.1 and 15.1 ask both of every provider). It gives `auth_time` only for the `claims`
      request above, and only to an app that is published, verified, and has *Session age
      claims* turned on in the Google Auth Platform's settings
      ([security bundle](https://developers.google.com/identity/siwg/security-bundle#setup)); and
      it says "Google does not support Google Account reauth requests", so `max_age` makes no
      one sign in again. Its `auth_time` is when the user last signed in to Google on that
      browser: a proof again with Google is taken only when that is after the flow was started.
      A host whose app gives no `auth_time` takes the weaker proof from Google, if it chooses to
      (`Provider { weak_proof_again: true, ..Provider::google(id, secret) }`).
    - **GitLab cannot be held to `auth_time`, so its preset takes the weaker proof.** GitLab
      (doorkeeper-openid_connect 1.10 in its `Gemfile.lock`) gives the user's `current_sign_in_at`
      as `auth_time` (`auth_time_from_resource_owner(&:current_sign_in_at)` in its
      [`config/initializers/doorkeeper_openid_connect.rb`](https://gitlab.com/gitlab-org/gitlab/-/blob/master/config/initializers/doorkeeper_openid_connect.rb)),
      and records a sign-in there at most once an hour: `User#update_tracked_fields!` writes under
      `Gitlab::ExclusiveLease.throttle`, whose period is an hour
      ([`app/models/user.rb`](https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/user.rb),
      [`lib/gitlab/exclusive_lease.rb`](https://gitlab.com/gitlab-org/gitlab/-/blob/master/lib/gitlab/exclusive_lease.rb)).
      Past `max_age` it signs the user out, shows its sign-in page and sends the user back to the
      same address, `max_age` still in it: a user whose last sign-in there was recorded within
      the hour comes back with the same old `auth_time`, is past `max_age` again, and is asked
      again, for ever, never back at the host. `prompt=login` (section 3.1.2.1: the provider
      "SHOULD prompt the End-User for reauthentication") is asked once: doorkeeper-openid_connect
      takes it out of the address the user comes back to (its `return_without_oidc_prompt_param`)
      and goes on to the code. So `Provider::gitlab` sets `weak_proof_again`, and `prompt=login`
      in `again_parameters`, and its flow is sent no `max_age` and no `claims`. GitLab makes the
      user sign in again; but nothing in its answer says so, and whoever holds the browser can
      take `prompt=login` out of the address on the way. What is taken is the weaker proof above:
      `oidc:gitlab:session`, `"weak": true`. A fresh `auth_time`, when GitLab happens to give one,
      is not asked for: one who drops `prompt=login` would not give it, so it raises no bar. A
      host that knows its GitLab gives the `auth_time` of each sign-in sets `weak_proof_again` to
      `false` on the preset: `max_age`, `claims` and the check of `auth_time` are back
      (`prompt=login` stays, and asks for nothing more). Against GitLab as it is, such a flow
      completes only for a user whose last sign-in there was recorded more than an hour before.
    - `again_parameters` is what more the provider is sent for such a flow, when it has a
      parameter that makes the user pick the account or act (`Provider::gitlab`'s `prompt=login`,
      above). `Provider::github` sets
      `prompt=select_account`, which GitHub's documentation says "forces the account picker to
      appear" ([authorizing OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps));
      it documents none that makes the user authenticate, and nothing in its answer says the
      picker was shown, so this is a nudge to the user and not part of the proof.
  - **A host that renders its pages on the server** (axum with Leptos, askama, ...) has no client to
    hold that verifier, and the glue that holds it on the server is the same in every host, each
    mistake in it a security bug. With `Oidc::new(...).landing(hook)` (the `axum` feature) the crate
    has it, as two more routes, and the host writes a link and the hook:
    1. The host links to `GET /oidc/{provider}/start?redirect_to=...`, opened by a navigation (a full
       page load, never a client-side route). Without a `redirect_to` the allow list has, the
       sign-in lands on the site: never on the page the link was on (the `Referer`), which is the
       host's sign-in page. It is `authorize` with the verifier made by the server
       (RFC 7636 section 4.1: 256 random bits) and kept in a cookie of its own, `aeacus_oidc_verifier`
       (`HttpOnly`, `Secure`, `SameSite=Lax`, its path the provider routes', gone with the flow's
       lifetime). Only its challenge is kept; the verifier never leaves the server and that cookie.
       The answer depends on the request's shape and the settings, as `authorize`'s.
    2. The callback lands the code on `GET /oidc/{provider}/landing`, which trades it with the
       cookie's verifier exactly as `POST /oidc/session` does (the linking rules, sign-up, the second
       step; the code used up in the step that makes the session), clears the cookie whatever the
       answer, and gives what it came to to the host's `methods::oidc::Landing`:
       `landed(outcome, redirect_to)`. For `Ok(SignedIn::Session)` the host keeps the session in
       cookies (`SessionCookies::set`, above) and answers a 303 to `redirect_to`; for `Ok(SignedIn::SecondStep)` it keeps the
       ticket and shows the page that asks for the step; for `Err` it shows its own page.
       `redirect_to` is held to the allow list at the start and again at the landing (its query is
       the browser's to change): a page not allowed is the site.

    A refusal reaches the hook as one of two errors, each the same whatever the cause, the audit log
    saying which: `provider_invalid` for the provider's answer (for a browser that has the verifier's
    cookie the callback gives it to the hook, with the site as `redirect_to`, in place of the
    redirect with the error in its query), and `invalid_grant` for the code (`no_verifier` and
    `no_code` in the audit log for a landing without its cookie or its code). `start` gives the hook
    its own refusals too (`provider_not_found`, `provider_unavailable`). Every answer of the hook's is
    sent with `Cache-Control: no-store`. `start` takes an `account_role` as `POST /oidc/session` does (the role the session is for, the claims
    hook's to grant), and carries it to the landing in its query. The two routes are
    there only with a hook; an app that holds its own verifier uses `authorize` and `session` as
    before, beside them.

    **A user signed in on such a host proves itself again, and links an account, by the same two
    routes.** Its browser holds no token to send, so the hook says who is signed in on it:
    `Landing::signed_in(&headers)`, the user's access token as the host keeps it. By default it
    is the request's bearer: nobody, for a browser's navigation; and, for a host that serves the
    routes with `SessionCookies::api` (above), the user its cookies name, the session renewed
    first if its access token ran out. Such a host writes nothing here. One that keeps its
    session another way reads it there. What a flow is for is said at the start, in `intent`, and **kept with the
    flow on the server**, beside the state and the challenge: the landing's query does not decide
    it. A host that names nobody, and sends no `intent`, gets what it got before.
    - `start?intent=again` **proves the user again**, by the rule above ("A proof again is asked
      for as the flow is started"): the provider asked to authenticate the user and held to its
      `auth_time`, or, for a provider with no ID token, refused unless the host takes the weaker
      proof. At the landing its code is added as a step to the session of the token `signed_in`
      names, exactly as `POST /oidc/session` adds one for a bearer, and the hook's `landed` is
      given `SignedIn::Step`: what asks for a fresh proof (ending a session, removing a way in, a
      link, a passkey or a client added) is then open to that session. Such a flow never makes a
      session. A proof that is another user's is refused (`other_user`, 403); a token that is no
      good as a bearer's is refused as it is everywhere (`token_invalid` and the rest), and nobody
      named as a route without its bearer is (`token_missing`); none falls back to a new sign-in,
      and none uses the code up. A sign-in started without `intent` is a new sign-in, whoever's
      cookie the browser still has: `signed_in` is not looked at for it.
    - `start?intent=link` **links an account at the provider to the user signed in**, in the place
      of `POST /oidc/{provider}/link` and `POST /oidc/link`, whose bearer a navigation cannot
      carry. It is the same flow of the link's kind: kept bound to the user and the session
      `signed_in` names, after a fresh proof, with its browser bound by the cookie at once. The
      landing adds the account as `POST /oidc/link` does (the same token, a fresh proof still, the
      code used up in the step that adds it) and gives the outcome to the hook's
      `linked(outcome, redirect_to)`: by default a 303 to `redirect_to` for an account added, and
      `landed`'s page for a refusal, the start's too. So a host takes its user through two
      navigations: `start?intent=again` at a provider the user has, then, within the fresh
      proof's window, `start?intent=link` at the other. This start acts for whoever the browser's
      cookies name, by a `GET`, so it is taken only by a navigation from a page of the host's own
      (`http::from_the_host`, the check of every request that acts by a cookie, above):
      `Sec-Fetch-Site: same-origin` or `same-site` (Fetch Metadata Request Headers, section 2.3),
      and `invalid_request` without the header, from another site, or from a link outside the
      browser (`none`). That is what OWASP ASVS 5.0 requirement 3.5.3 asks, as guidance, of a
      safe method used so: "strict validation of the Sec-Fetch-* request header fields". The
      landing's query carries `intent=link` only to say where the code is looked for: a link's
      code is of its own kind in the store, so a sign-in's code landed with it, or a link's
      without it, is `invalid_grant`, and neither is used up.

    The two refusals of the landing stay the two: what such a user is refused beside them is its
    own (`other_user`, a bearer's refusals, `insufficient_user_authentication`, `identity_taken`,
    `identity_linked`), as on the routes that take a bearer.
  - **The answer is checked** before anything is kept: the `state` is one the store has, made for this
    provider, not run out, for the browser that sent it (its cookie's hash); then the code is traded at
    the provider's token endpoint with the verifier, and the ID token taken only with a good signature by
    the provider's published keys, its `iss` exactly the issuer, this client in `aud` and no audience it
    does not trust, an `exp` not passed and this sign-in's `nonce` (OpenID Connect Core section 3.1.3.7,
    steps 2, 3, 6, 9 and 11). The address and whether it is verified are the ID token's when it has both;
    else, both are asked of the provider's UserInfo endpoint with its access token (section 5.4: with an
    access token issued, the `email` scope's claims "are returned from the UserInfo Endpoint"), whose
    `sub` must be the ID token's exactly, or nothing of it is used and the answer refused (section 5.3.2:
    "MUST be verified to exactly match"). GitLab's documentation has `email` and `email_verified` in
    both, when the application has the `email` scope and the user a public address; any provider that
    gives them at UserInfo alone is served the same. The provider's tokens are then thrown away, never
    stored: what they open is not this server's business.
  - **The answer is taken only from the provider it was asked of** (RFC 9700 section 4.4.2, against
    mix-up): each provider has its own redirection URI (section 4.4.2.2) and the flow names its
    provider; the answer's `iss` (RFC 9207 section 2.4) must be the issuer, compared as strings, and is
    required of a provider whose discovery document says it sends one
    (`authorization_response_iss_parameter_supported`); and the ID token's `iss` is the issuer's.
    GitHub, which publishes no issuer and sends no `iss`, is held apart by its redirection URI alone,
    the defense section 4.4.2.2 leaves for a server without either. A provider's `error` is not taken
    to be its own (RFC 9207 section 2.4) and is refused as any answer.
    Discovery's `issuer` must be the one asked for (Discovery section 4.3), so Google's ID tokens are
    taken with the `iss` its document names, `https://accounts.google.com`, never the bare
    `accounts.google.com` its documentation also allows.
  - **A `state` is good once**: the store uses it up in the one statement that issues the code, so of
    two answers with one state one gets a code; the code is used up in the store's step that links the
    account and makes the session (`OidcStore::redeem`), of two trades one wins. A state is never a
    link's token nor the other way round: each method keeps its own in its own table, which no other
    method's store reads.
  - **Every refusal of the callback is the same**, to the byte: a 303 to the site with `error=access_denied`,
    `error_code=provider_invalid` and its `error_description`, the cookie cleared, whatever went wrong
    (a state unknown, used, run out, of another provider or another browser; the provider's error; a
    token refused; an ID token of another key, issuer, audience or nonce, or run out; a UserInfo of
    another `sub`; the provider unreachable). The audit log says why. Every refusal of a code is
    `invalid_grant` (400): unknown, run out, used, or a wrong verifier. A traded code is remembered until
    it would have run out, with the session it made: traded again, it is refused and that session ended,
    with its refresh tokens (RFC 6749 section 4.1.2: the server "SHOULD revoke (when possible) all tokens
    previously issued based on that authorization code"), the audit log saying `code_reused`. The account
    it vouched for is forgotten as it is traded.
  - **Whose account it is, is the core's** (`Core::sign_in_vouched_with`, the linking rules above): the
    account is the issuer and `sub` together (GitHub's: its origin and the user's id), an address
    counts only if the provider says it is verified (`email_verified`), and a verified address no user
    has signs one up when sign-up is on. Then as any first step: the ban check, the second step if the user has one, the
    tokens. With the token of a user signed in, the account of a flow started for it proves the user
    again (above).
  - **A user signed in links an account to itself**, whatever address the account has: the user has
    proved itself, so the provider's address is not looked at, verified or not. A browser's redirect
    carries no bearer, so the flow is started by the app and taken to the browser by a token:
    1. `POST /oidc/{provider}/link` with the user's token and a fresh proof (refused as RFC 9470 section
       3 says, `insufficient_user_authentication`; OWASP ASVS 5.0 requirement 7.5.1), the app's PKCE
       challenge and the page to land on. The flow is kept **bound to the user and to the caller's
       session** (it goes with either), and answered is `{"url", "expires_in"}`: `GET
       /oidc/{provider}/link?start=...`, a start token of 256 random bits, its hash kept, good once and
       for `lifetime`.
    2. The app sends the browser there by a navigation. The start is used up in the statement that
       keeps the state's and the browser key's hashes in its place, and the browser is **bound by the
       cookie** and sent to the provider exactly as a sign-in's: the same `state`, PKCE and `nonce`
       (RFC 9700 section 4.7.1: a CSRF token "that links the request to the redirection URI to the user
       agent session"). A start unknown, used, run out or of another provider lands the browser where the
       callback's refusal does, the same to the byte.
    3. The provider answers at the same `/oidc/{provider}/callback`, with every check of a sign-in's
       (the state, the browser, `iss`, the ID token and its nonce, UserInfo's `sub`); the browser lands
       on the link's page with a code, or the one refusal, the same to the byte as a sign-in's.
    4. `POST /oidc/link` with the code, the app's verifier and the token of **the same user and
       session**: the account is added to the user as a way in (`Core::add_identity_with`: a fresh proof
       still, `identity_added` with `by: user`, the notice e-mailed), the code used up in the one step
       of the store that adds it (`OidcStore::add_linked`, under the user's lock). Every refusal of the
       code is `invalid_grant`, as a sign-in's: unknown, a sign-in's, another session's or user's, run
       out, used, or a wrong verifier. An account that is another user's way in is refused,
       `identity_taken` (409); one that is the caller's already is told so, `identity_linked` (409),
       rather than answered as if added: nothing was, and no notice goes. Neither, nor a stale proof,
       uses the code up.

    **A link's flow and a sign-in's are two kinds** (`oidc_flows.kind`), and every statement about a
    code reads its own kind alone: a link's code traded at `/oidc/session`, or a sign-in's posted to
    `/oidc/link`, finds nothing. The state is the one thing they share, at the one redirection URI
    each provider has, and the code it issues keeps the flow's kind. The account a link's code carries
    is forgotten as it is used. Removing it is removing any way in (`DELETE /me/identities/{id}`, after
    a fresh proof, never the last).
  - **Calls to a provider** go over HTTPS only, follow no redirect (openidconnect's documentation:
    following one "opens the client up to SSRF"), have the timeout, and each goes only to the URL it is
    for, the discovery document's: the document itself, its `jwks_uri`, its `token_endpoint` and its
    `userinfo_endpoint` (for GitHub, its settings' three URLs). The client authenticates with `client_secret_basic`, Discovery's default, unless
    the provider lists only `client_secret_post`; to GitHub, in the body.
  - **What is kept of a provider**: its discovery document and its keys, in memory, each for its
    answer's `Cache-Control: max-age` (RFC 9111 sections 4.2.1 and 5.2.2.1) held between five minutes
    and a day, an hour without one, and five minutes for `no-store` or `no-cache`. A fresh document
    is always fetched from the issuer, so a changed one points no call elsewhere. Sign-ins at once share
    one fetch (a lock to each issuer), and a fetch that fails keeps nothing and leaves what was kept as
    it was: those that waited on it make no fetch of their own (what is kept and fresh serves them, else
    they are refused as it was), and the next tries again, so a provider that is down never has
    sign-ins wait one behind another, each on a fetch of its own. An ID token whose `kid` the kept keys lack has them fetched again from `jwks_uri` (OpenID
    Connect Core section 10.1.1, a key rotated in), at most once a minute for each issuer, so tokens of
    made-up `kid`s can't have the provider asked at every request.
