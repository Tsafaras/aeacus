# The access token

A JWT as RFC 9068 profiles it, signed with ES256 and typed `at+jwt`, under the
signing key's `kid`.

| Claim | Value |
|---|---|
| `iss` | `AuthConfig::issuer` |
| `aud` | `AuthConfig::audience`: the host's services |
| `sub` | the user's id |
| `client_id` | `AuthConfig::client_id`, the site URL unless named |
| `iat`, `exp` | when it was signed, and that plus `access_token_lifetime` |
| `jti` | a random UUID, new to each token |
| `sid` | the session's id |
| `auth_time` | when the user last proved itself: the session's newest step (RFC 9470 section 6.1) |
| `amr` | each step's value, oldest first: `otp` for a code, a link or an authenticator app, `pop` for a passkey, `oidc:{provider}` for an account at a provider, `oidc:{provider}:session` for [the weaker proof](holds/oidc.md#the-weaker-proof) |
| `acr` | `{issuer}/acr/second-step`, for a session with a second step or a passkey; otherwise absent |
| `email`, `email_verified` | the user's address, and whether it is confirmed |
| `app_metadata`, `user_metadata` | the user's, as the hook leaves them |

- **`acr` claims no registered level.** An e-mailed proof may be the first step,
  and ASVS 6.3.6 does not count e-mail as a factor, so `amr` never says `mfa`
  either.
- **`amr` can say `otp` twice**: it names the kind of each step, not the method,
  and RFC 8176 section 2 has the one value for both a link and an authenticator
  app. Check `acr` for a second step or a passkey, don't count `amr`.
- **A step added later** is in the next token, not in one already signed.
- **`roles`, `groups` and `entitlements`** are only there if
  [the host's hook](holds/tokens.md) writes them.

## Checking one

A host's service should check, as the crate does (RFC 9068 section 4, RFC 8725):

1. the signature, by the JWKS key the `kid` names, with that key's algorithm and
   never the header's;
2. `typ` is `at+jwt` or `application/at+jwt`, in any case;
3. `iss` is the issuer, and `aud` holds the service's audience;
4. `exp` is there and not passed;
5. `sub` is there, with `sid` for a user, or with `client_id` and `act` for a
   client. A token with neither `sid` nor `act` is refused.

The crate also checks that the user and the session are still there, and that
the user is not banned.

## A client's token

`POST /clients/token` gives the same kind of token, through the same hook, with
these differences:

| Claim | Value |
|---|---|
| `sub` | the user the client acts for |
| `client_id` | the client's id |
| `act` | `{"sub": <the client's id>}` (RFC 8693 section 4.1) |
| `scope` | what the client was given, or the part it asked for; absent when none |
| `sid`, `auth_time`, `amr`, `acr` | absent: no user authenticated |

- **A service must hold a client to its scope.** The `sub` is its user's, so a
  service that checks `sub` alone would let a client do all its user can.
- **The crate's routes for a user refuse it** (`client_token`, 403).
- **Revoking the client is seen when the token runs out.** A route that must see
  it at once asks `Clients::authenticate`, for a store call.

## Deviations from the standards

- **ES256 only**, where RFC 9068 section 2.1 asks for RS256 too. One algorithm
  is the smaller surface.
- **`client_id` names no registered client**: there is no registration, and the
  one client is the host's application.
- **`amr` is `otp` for a link**: RFC 8176 has no value for one, and a link's
  token is a secret good once, as a code is.
- **`amr` is `oidc:{provider}` for a provider**: RFC 8176 has no value for being
  vouched for. The `:` keeps it from ever being a registered one.
- **No `acr` for one e-mailed step**: no level is honest for it.
- **`aud` is a setting**, not a `resource` parameter (RFC 9068 section 3): there
  is no authorization request to carry one.
- **A refusal of `/clients/token` or `/session/revoke` is a problem** (RFC
  9457), where RFC 6749 section 5.2 has a JSON object with `error`. The token
  endpoint's carries `error` too, for OAuth libraries, and is a 400, unless the
  claims hook refuses with a status of its own.
