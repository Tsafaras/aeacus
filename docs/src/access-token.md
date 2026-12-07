# The access token

A JWT access token as RFC 9068 profiles it, signed with ES256.

| Part | Name | Value | Standard |
|---|---|---|---|
| header | `alg` | `ES256`, the signing key's | RFC 7515 section 4.1.1; RFC 8725 section 3.1 |
| header | `kid` | the signing key's, in the JWKS | RFC 7515 section 4.1.4 |
| header | `typ` | `at+jwt` | RFC 9068 section 2.1; RFC 8725 section 3.11 |
| claim | `iss` | `AuthConfig::issuer` | RFC 9068 section 2.2; RFC 7519 section 4.1.1 |
| claim | `exp` | `iat` plus `access_token_lifetime` | RFC 9068 section 2.2; RFC 7519 section 4.1.4 |
| claim | `aud` | `AuthConfig::audience`: the host's services | RFC 9068 sections 2.2 and 3; RFC 7519 section 4.1.3 |
| claim | `sub` | the user's id | RFC 9068 section 2.2; RFC 7519 section 4.1.2 |
| claim | `client_id` | `AuthConfig::client_id`, the site URL unless named | RFC 9068 section 2.2; RFC 8693 section 4.3 |
| claim | `iat` | when the token was signed | RFC 9068 section 2.2; RFC 7519 section 4.1.6 |
| claim | `jti` | a random UUID, new to each token | RFC 9068 section 2.2; RFC 7519 section 4.1.7 |
| claim | `auth_time` | when the user last proved itself: the session's newest step, the same at every renewal | RFC 9068 section 2.2.1; OpenID Connect Core section 2; RFC 9470 section 6.1 |
| claim | `amr` | the RFC 8176 value of each step of the session, in the order they were made: `otp` for a code and for a link, `pop` for a passkey; `oidc:{provider}` for an account at a provider, `oidc:{provider}:session` for the weaker proof again a host may take from a provider with no ID token (below) | RFC 9068 section 2.2.1; OpenID Connect Core section 2; RFC 8176 section 2; OpenID Connect EAP ACR Values 1.0 section 3 |
| claim | `acr` | only when the session has a second step, or a passkey's: the issuer followed by `/acr/second-step` | RFC 9068 section 2.2.1; OpenID Connect Core section 2; RFC 9470 section 6.1 |
| claim | `sid` | the session's id | OpenID Connect Front-Channel Logout 1.0 section 3 (IANA JWT claims registry) |
| claim | `email` | the user's address | OpenID Connect Core section 5.1 |
| claim | `email_verified` | whether the address is confirmed (`confirmed_at` set); never the user's own metadata | OpenID Connect Core section 5.1 |
| claim | `app_metadata`, `user_metadata` | the user's, as the hook leaves them | RFC 9068 section 2.2.2: the host's own, for its services alone |
| claim | `roles` | only when the user holds a role: each as `{"value": <its name>}`, in order | RFC 9068 section 2.2.3.1; RFC 7643 section 4.1.2 |

**`roles`** is the user's own list (Roles, below), which RFC 9068 section 2.2.3.1 has an
authorization server put in the claim of that name, encoded as RFC 7643 has the attribute: section
4.1.2's `roles` is a list of values each with a `value`, "a String or label", so `[{"value":
"admin"}]` and not `["admin"]`. It is absent for a user with none, so a host that gives no role has
the token it had, and its hook may still write a `roles` of its own. It is as old as the token: a
service that must know at once reads the user (`AuthService::authorize_admin` does).

A session keeps its steps in `auth.sessions.amr`, newest first, each `{"method", "amr", "at"}`: the
method's name, its RFC 8176 value, its time; and `"again": true` when it was made while signed in,
`"factor": "second"` for a second step (`"both"` for a way in that is two factors by itself). A proof
made again takes the place of its method's step before, so a session holds each method's newest. The
token's `amr` lists each step's value, oldest first, and is not made unique: a code e-mailed and a
code of an authenticator app are two `otp`, since the claim names "authentication methods used in
the authentication" (OpenID Connect Core section 2) and both were. Its `auth_time` is the newest
step's. A token is not changed by a step added after it was signed (RFC 9470 section 6.1: the two
"are established at user-authentication time and will not change in the event of access token
renewals"; here the authentication is the session's newest, which a renewal reads).

**`acr`** is absent from a session with one step, and for a session with a second step is one
absolute URI, the issuer's own (`https://example.com/auth/v1/acr/second-step`): OpenID Connect Core
section 2 asks for "an absolute URI or an RFC 6711 registered name", and leaves the meaning to the
parties ("will need to agree upon the meanings of the values used"). It means: a way in, then a second
step by something else, or a way in that is two factors by itself. It claims no level of a
registry's: an e-mailed proof is the first step, and OWASP ASVS 5.0 requirement 6.3.6 does not count
e-mail as a factor, so the class is not "multi-factor" and `amr` never says `mfa`. The hook may put
the host's own name for the class in its place. A resource that needs the second step answers as RFC
9470 section 3 says, with `acr_values`.

**Checking a token**, as a host's services should (RFC 9068 section 4, RFC 8725), and as the crate's own
bearer check does: the key is the JWKS's by `kid`, and the algorithm the key's (ES256), never the
header's to choose, so `none` and HS256 are refused; `typ` is `at+jwt` or `application/at+jwt`, in any
case; `iss` is exactly the issuer; `aud` holds the audience; `exp`, `sub` and `sid` are present and `exp`
not passed, or for a client's token (below) `client_id` and `act` in place of `sid`. The crate's own check further finds the user and the session still there and the user not
banned. An admin key (HS256, the shared secret) is a kind of its own, told apart by its key (RFC 8725
section 3.12): it is never a user's token, and a user's token is never an admin key, whatever its claims
(a user who is an admin is one by its role in the store, and its token stays a user's).
It too must have an `exp`, a number (RFC 7519 section 4.1.4: a NumericDate), not passed: a key without
one would never expire.

**A client's token** (`POST /clients/token`) is the same kind of token, signed and checked the same way
and completed by the same hook (told `authentication_method: clients`), with these differences:

| Claim | Value | Standard |
|---|---|---|
| `sub` | the user the client acts for: the user arranged the client beforehand, which RFC 6749 section 4.4 allows ("previously arranged with the authorization server"), so a resource owner is involved | RFC 9068 section 2.2 |
| `client_id` | the client's id | RFC 9068 section 2.2; RFC 8693 section 4.3 |
| `act` | `{"sub": <the client's id>}`: the client acting for the user | RFC 8693 section 4.1 |
| `scope` | the words the client was given, or the part of them asked for; absent when none | RFC 9068 section 2.2.3; RFC 8693 section 4.2 |
| `sid`, `auth_time`, `amr`, `acr` | absent: no user authenticated, and no session is there to end | RFC 9068 section 2.2.1 ("MAY be issued in the context of authorization grants involving the resource owner") |
| `roles` | absent, whatever roles the user holds: a client acts within its scope, and is never an admin | RFC 9068 section 2.2.3 |

The hook may change none of `client_id`, `act` or `scope`, nor add `sid`, `auth_time`, `amr` or `acr`.
The crate's own routes refuse a client's token (`client_token`, 403): a client never makes a client,
changes a way in or the second step, nor ends a session. A host's service that checks the token
alone takes it until it runs out (`access_token_lifetime`); a host's route that must see a revocation at
once asks `Clients::authenticate`, at the cost of a store call, which finds the client still good and its
user there and not banned, and answers the user, the client and the token's scope.

**A host's service holds a client to its scope.** A client's token has its user's `sub`: a service
that checks the signature and `sub` alone would let a client do all its user can. A token with `act`
is a client's, and is allowed only what its `scope` names; one with neither `sid` nor `act` is refused.

**Deviations from the standards**, each for a reason:

- **ES256 only**, where RFC 9068 section 2.1 says servers "MUST include RS256" among their algorithms:
  one asymmetric algorithm, chosen by the key, is the smaller surface (RFC 8725 section 3.2 lets an
  application choose); a resource server's library that verifies ES256 needs nothing more.
- **`client_id` names no registered OAuth client**: the API has no client registration, and the one
  client there is, the host's application, is named by a setting. RFC 8693 section 4.3 defines it as
  "the client identifier of the OAuth 2.0 client that requested the token"; the host's application is
  that client, under a name the host chooses.
- **`amr` is `otp` for a link too.** RFC 8176's registry has no value for a secret e-mailed and opened.
  A code is a one-time password as RFC 4949 defines one ("each password is used only once as
  authentication information"); a link's token is the same kind of secret, carried in a URL instead of
  typed, so `otp` is the least wrong of the registered values (OpenID Connect Core section 2: values
  "SHOULD be from those registered").
- **A passkey's user handle is the user's id**, 16 random bytes, where WebAuthn Level 3 section 14.6.1
  finds it "RECOMMENDED to let the user handle be 64 random bytes": webauthn-rs takes a UUID for it,
  and the user's id is random and names nothing personal, which is what the section asks ("MUST NOT
  include personally identifying information").
- **`amr` is `oidc:{provider}` for an account at a provider**, a value of no registry. OpenID Connect
  Core section 2 says the values "SHOULD be from those registered", and IANA's registry (RFC 8176
  section 6.1, last updated 2024-10-04) has none for a sign-in vouched for by another server: its
  values say how a user proved itself (`pwd`, `otp`, `hwk`, `pop`, ...), which the provider knows and
  does not say. Naming the method and the provider is what the server knows; the `:` keeps the value
  from ever being a registered one, none of which has it. RFC 8176 section 1 leaves room for it: its
  values "are not intended to be an exhaustive set", and those who use the claim "will need to
  agree upon the meanings of the values used, which may be context-specific". The weaker proof again
  of a provider with no ID token (`Provider::weak_proof_again`, below) is `oidc:{provider}:session`:
  what was shown is a session at the provider, not an authentication, and a resource server that
  asks for more than that reads it there.
- **No `acr` for one e-mailed step.** OpenID Connect Core section 2 asks for a value with an agreed
  meaning, an absolute URI or an RFC 6711 name; `0` there means "no confidence that the same person is
  actually there", which is not true either. OWASP ASVS 5.0 requirement 6.3.6 asks "that email is not
  used as either a single-factor or multi-factor authentication mechanism", so no assurance level is
  honest for an e-mailed code or link alone. A second step gives it the one value above.
- **`aud` is a setting, not a `resource` parameter** (RFC 9068 section 3): there is no authorization
  request to carry one. The host names its services in `AuthConfig::audience`, which has no default.
- **A token endpoint's refusal is a problem** (`/clients/token`), where RFC 6749 section 5.2 says it is
  a JSON object with `error`: it carries `error` too, the same value as its `code`, which an OAuth
  client's library reads, and is `application/problem+json`, as every refusal of the API is. Every
  refusal is a 400: `invalid_client` "MAY" be a 401, which would need a `WWW-Authenticate` for an
  `Authorization` header no client sends.
- **A revocation's refusal is a problem**, where RFC 7009 section 2.2.1 says its "error presentation
  conforms to" RFC 6749 section 5.2 (a JSON object with `error`): its `code` is the `error` value
  (`invalid_request`), as every refusal of the API carries it, so a client switches on one field
  everywhere.
