# Providers

An account at a provider is a way in: any OpenID Connect provider, by its
discovery document, and GitHub by OAuth 2.0 and its API. The flow is the
authorization code with PKCE `S256`, and nothing else. The client is the crate's
own; [what it follows](#what-the-client-follows) is named by section.

## Setting one up

- **Add one** with `Provider::openid_connect(name, issuer, client_id, secret)`,
  and register `{issuer}/oidc/{name}/callback` with it, where `{issuer}` is this
  server's. A GitHub Enterprise Server is a `Provider` with `Protocol::GitHub`
  and its URLs.
- **Presets**: `Provider::google` and `Provider::gitlab` (OpenID Connect, scopes
  `openid email`; a GitLab of the host's own is that one with
  `protocol: Protocol::OpenIdConnect { issuer }`), and `Provider::github` (scope
  `user:email`), whose account is the user's id and whose address is the primary
  one, verified only if GitHub marks it so.
- **`title`** is what the user's e-mail calls a provider when an account at it
  is added or removed: `Google`, `GitLab` and `GitHub` for the presets, the name
  for any other unless the host gives one.
- **`OidcSettings`**: `lifetime` of a sign-in at the provider (ten minutes; one
  to thirty), `code_lifetime` (five minutes; thirty seconds to ten), `timeout`
  of a call (ten seconds; one to sixty), and `roots`, certificates to trust in
  place of the system's.
- **More for the provider's authorization endpoint**: `sign_in_parameters` for a
  sign-in or a link, `again_parameters` for a proof again. The Google preset
  sends `prompt=select_account` in both, or Google picks an account itself.
- **Refused when the method is made**: an issuer or endpoint not over HTTPS, two
  providers of one name, a name not of lower-case letters, digits, `-` and `_`,
  no `openid` scope, or a parameter the crate sends itself.

## The flow

1. The app sends the browser to `GET /oidc/{provider}/authorize` with its own
   PKCE challenge and the page to land on (held to the allow list).
2. The server keeps the flow and sends the browser on, with a `state`, a PKCE
   challenge of its own and a `nonce`. The browser keeps a random key in a
   cookie (`aeacus_oidc`: `HttpOnly`, `Secure`, `SameSite=Lax`), which is that
   PKCE verifier, and whose hash is the nonce.
3. The provider answers at `/oidc/{provider}/callback`, and the browser lands on
   the page with a code.
4. The app trades the code with its own verifier at `POST /oidc/session`.

Every one of these secrets is 256 random bits, and only hashes are stored.

- **The answer is checked before anything is kept**: a `state` the store has,
  for this provider and this browser, not run out; then the code traded with the
  verifier, for a token of the type `Bearer` (RFC 6749 section 7.1); then the ID
  token's signature, `iss`, `aud`, `exp` and `nonce` (OpenID Connect Core
  section 3.1.3.7).
- **An ID token has a signature, never a MAC.** That section lets a client
  register for `HS256`, `HS384` or `HS512`, whose key is the client secret. None
  is taken, even from a provider that lists them: whoever can check a MAC can
  also make one. Register the client for `RS256` or another signature.
- **Its algorithm is its key's** (RFC 8725 section 3.1), one of
  [those an issuer's key may have](clients.md#by-a-token-of-an-issuer-the-host-trusts).
  The provider's `id_token_signing_alg_values_supported` is not read. A token
  without a `kid` is taken only if the provider has one key (Core section 10.1).
- **Its `typ`**, if it has one, is `JWT` or `JOSE`: a token of another kind is
  never taken for an ID token (RFC 8725 section 3.11).
- **What is not read is ignored**, whatever its type: a claim, or a member of
  the document or of an answer. What is read is held to its type.
- **The address** is the ID token's, if it says both the address and whether it
  is verified. Otherwise both are asked of UserInfo, whose `sub` must match
  (section 5.3.2). An access token with a character none may have (RFC 6749
  appendix A.12) is not sent there: the answer is refused. So is a UserInfo
  answer that is signed or encrypted: register the client for a plain one, which
  is the default (Core section 5.3.2).
- **The provider's tokens are thrown away**, never stored.
- **Mix-up is prevented** (RFC 9700 section 4.4.2): each provider has its own
  redirection URI, and the answer's `iss` must match when it is there, and must
  be there if the provider's document says so (RFC 9207). GitHub sends none, and
  is held apart by its URI.
- **A `state` and a code are each good once.** A code traded twice is refused,
  and the session it made is ended (RFC 6749 section 4.1.2).
- **Every refusal of the callback is the same**, to the byte: a 303 to the site
  with `error=access_denied` and `error_code=provider_invalid`, or the page of
  [a host with a `Landing`](#a-host-that-renders-its-pages-on-the-server). Every
  refusal of a code is `invalid_grant`. The audit log says why.
- **Whose account it is** is [the linking rules'](users.md#linking-an-account)
  to say.

## Proving a user again

Started with `intent=again`. The flow is kept as such on the server, so the
request that trades its code can't say otherwise.

- **Its code never makes a session.** It is traded with the token of the user
  signed in, and becomes a step of that session. Without a token it is
  `token_missing`; for another user, `other_user`. Neither uses it up, nor falls
  back to a new sign-in.
- **A sign-in's code is no proof again**: with a bearer it is refused
  (`invalid_request`), and not used up.
- **The provider is asked to authenticate the user**, by `max_age=60` and a
  `claims` request for `auth_time` (OpenID Connect Core sections 3.1.2.1 and
  5.5.1). The answer is taken only if its `auth_time` is not before the flow
  started, give or take a minute, and is after the session's oldest step. The
  step added is of that time.
- **Why `max_age=60`**: it is the minute the check allows. Zero makes some
  providers ask for ever.
- **The provider may sign the user out of itself first**, in the whole browser.
  A host should say so where it sends its users.

### The weaker proof

A provider with no `auth_time` can't prove this, so `intent=again` is refused
for it. A host whose users have no other way can set
`Provider::weak_proof_again`. **A deviation from guidance** (ASVS 7.5.1 and
7.5.2), off unless named:

- What is taken is that the round trip came back as an account the user already
  has. An account it does not have is `no_user`, and links nothing.
- It shows that this browser holds a session at the provider for that account,
  so a token stolen alone does not pass. It does not show that the user typed
  anything: someone at a browser left signed in passes.
- It is told apart everywhere: `amr` is `oidc:{provider}:session`, and the audit
  entry has `"weak": true`. `require_fresh_proof` accepts it.

| Provider | Proof again |
|---|---|
| Google | held to `auth_time`, which it gives only to a published, verified app with [*Session age claims*](https://developers.google.com/identity/siwg/security-bundle#setup) on. It never makes the user sign in again, so it passes only for one who just did |
| GitLab | the preset takes the weaker proof, with `prompt=login`. GitLab records a sign-in at most once an hour, so held to `auth_time` it can ask for ever. For a GitLab that gives each sign-in's time, set `weak_proof_again` to `false` |
| GitHub | refused, unless the host takes the weaker proof. The preset then sends `prompt=select_account`, a nudge and no proof |

## Linking an account

A user signed in links an account whatever its address, since the user has
proved itself.

1. `POST /oidc/{provider}/link`, with the user's token, a
   [fresh proof](users.md#proving-oneself-again) and a PKCE challenge, answers a
   `url` with a start token, good once. The flow is bound to the user and its
   session.
2. The app sends the browser there. The browser is bound by the cookie and sent
   on as for a sign-in, with every check of a sign-in's answer.
3. `POST /oidc/link`, with the code, the verifier and the same session's token,
   adds the account, the code used up in the same step.

- An account that is another user's is `identity_taken`; one already the
  caller's, `identity_linked`. Neither uses the code up, nor does a stale proof.
- A link's code is good for nothing else, and a sign-in's does not link.

## A host that renders its pages on the server

With `Oidc::new(...).landing(hook)`, the server holds the verifier, and the host
writes a link and a hook:

- **`GET /oidc/{provider}/start`** is `authorize` with the verifier made by the
  server and kept in a cookie of its own (`aeacus_oidc_verifier`). Open it by a
  full page load. Without an allowed `redirect_to` it lands on the site.
- **`GET /oidc/{provider}/landing`** trades the code as `POST /oidc/session`
  does, clears the cookie, and gives the outcome to `Landing::landed`, which
  answers. A refusal is `provider_invalid` for the provider's answer or
  `invalid_grant` for the code, whatever the cause; or what any sign-in may be
  refused (`user_banned`, `no_user`, the claims hook's). `start`'s own refusals
  come here too.
- **A refusal of the callback comes to `landed` as well**, with the site as its
  `redirect_to`, but for a flow an app started, at `authorize` or by
  `POST /oidc/{provider}/link`: that one lands on the site, which reads
  `error_code`. A host may serve both, and the `state` says which it was: the
  provider gives it back (RFC 6749 sections 4.1.2 and 4.1.2.1), though the
  browser's cookies ran out. An answer with no `state` is `landed`'s. What the
  store has of the flow decides nothing here, or the answer would tell it.
- **`landed` keeps what the sign-in got** with
  [`SessionCookies::keep`](sessions.md#sessions-in-cookies), and is given the
  core and the request's headers for it. A host with cookies of its own ends the
  session they hold with `Core::revoke` ([why](sessions.md#signing-in-again)).
- **`Landing::signed_in(&headers)`** says who is signed in on the browser, for
  the two flows below. A host that serves the routes with `SessionCookies::api`
  writes nothing: its cookies say it. One that keeps its session another way
  reads it there.
- **`start?intent=again`** proves that user again, and `landed` is given
  `SignedIn::Step`, or a ticket first for a user with a second step.
- **`start?intent=link`** links an account to that user, after a fresh proof,
  and gives the outcome to `Landing::linked`; by default, a 303 to
  `redirect_to`. It acts by a `GET`, so it is taken only from the host's own
  pages (`Sec-Fetch-Site`; ASVS 3.5.3).

A flow started without `intent` is a new sign-in, whoever's cookie the browser
still has, and its session takes
[the place of that one](sessions.md#signing-in-again).

## Calls to a provider

- **Over HTTPS, following no redirect** (ASVS 15.3.2), with the timeout, and
  only to the URLs its discovery document names, or for GitHub its settings. The
  browser is sent over HTTPS too: a document whose `authorization_endpoint` is
  not `https://` is refused (OpenID Connect Discovery 1.0 section 3). The client
  authenticates with `client_secret_basic`, unless the provider lists only
  `client_secret_post`; to GitHub, in the body.
- **A good answer's status is 200**, and what the token endpoint, UserInfo or
  GitHub answers is `application/json`, if it says what it is (RFC 6749 section
  5.1, Core section 5.3.2).
- **No more than 1 MiB of an answer is read**: a longer one is refused.
- **Its document and keys are kept in memory** for its answer's `max-age`, held
  between five minutes and a day; an hour without one.
- **Sign-ins at once share one fetch.** One that fails keeps what was there, and
  those that waited on it make none of their own, so a provider that is down
  holds nobody in line.
- **An unknown `kid`** has the keys fetched again, once a minute at most for
  each issuer.
- **A key that can't be used is left out**, as
  [an issuer's](clients.md#by-a-token-of-an-issuer-the-host-trusts) is: an ID
  token under it is refused as one under a key the provider never published.

## What the client follows

| | |
|---|---|
| The discovery document | OpenID Connect Discovery 1.0 sections 3, 4 and 4.3; RFC 9207 section 3 |
| The browser sent to the provider | OpenID Connect Core sections 3.1.2.1 and 5.5; RFC 6749 section 4.1.1; RFC 7636 section 4.3 |
| The provider's `iss` | RFC 9207 section 2.4 |
| The code traded | Core sections 3.1.3.1 and 3.1.3.3; RFC 6749 sections 2.3.1, 4.1.3, 5.1 and 7.1; RFC 7636 section 4.5 |
| The ID token | Core sections 2 and 3.1.3.7; RFC 7515; RFC 7519; RFC 8725 sections 3.1 and 3.11 |
| The keys | Core sections 10.1 and 10.1.1; RFC 7517 section 5; RFC 7518 sections 3.3 to 3.5 |
| UserInfo | Core sections 5.3.1, 5.3.2 and 5.4; RFC 6750 section 2.1 |

Two things those sections leave to the client are not checked: `azp`, which only
an extension brings (Core section 3.1.3.7, step 4), and `at_hash` (section
3.1.3.8), since the access token came in the same answer.
