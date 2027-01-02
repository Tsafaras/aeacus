# Clients

A user's client is a script, a service or a CI job that calls the host's API as
the user, within a scope. It proves itself at `POST /clients/token` for a
short-lived token, never a session or a refresh token (RFC 6749 section 4.4.3).
No shared secret is made.

- **A client is made by its user, after a
  [fresh proof](users.md#proving-oneself-again)**, or by an admin. The user is
  e-mailed. It has a name, a scope (words of `ClientSettings::scopes`), what it
  proves itself by, and when it runs out, if it does: `expires_at`, an RFC 3339
  time up to 9999-12-30T22:00:00Z.
- **A user has `ClientSettings::most` at most** (twenty), counted in the step
  that adds one; past it, a 409 `too_many_clients`.
- **Revoking one takes effect at once** and needs no fresh proof, since a leaked
  key must stop now.

## By a key of its own

`client_credentials` with a `jwt-bearer` assertion (RFC 6749 section 4.4, RFC
7523, as RFC 10070 updates them). The server holds the public half of an EC
P-256 key (a JWK); one with its private part is refused. The client signs with
ES256:

| | |
|---|---|
| `iss`, `sub` | the client's id |
| `aud` | this server's issuer, alone, never the token endpoint (RFC 10070 section 4) |
| `exp` | an hour ahead at most |
| `nbf` | passed, if there |
| `jti` | remembered until the `exp`: an assertion is good once |
| `typ` | `client-authentication+jwt`, `JWT` or none |

## By a token of an issuer the host trusts

Token exchange (RFC 8693), for a CI job's token signed by its platform. The host
names the issuers (`ClientSettings::issuers`), such as `https://gitlab.com`,
`https://token.actions.githubusercontent.com` or a Kubernetes cluster's. A
client is made with one of them and the `sub` its tokens have (in GitLab,
`project_path:group/project:ref_type:branch:ref:main`), and the request names
the client by `client_id`.

- **The token is taken only** with a good signature by the issuer's published
  key, by that key's algorithm; its `iss` and `sub` exactly the client's; this
  server's issuer in its `aud`; its `exp` not passed, its `nbf` passed. The keys
  are fetched and kept as [a provider's](oidc.md#calls-to-a-provider).
- **A key's algorithm** is one of RS256, RS384, RS512, PS256, PS384, PS512,
  ES256 and ES384 (RFC 7518 section 3.1), or Ed25519: its `alg`, or, without
  one, the one its type and curve allow, RS256 for RSA. Ed25519 has two names,
  and a token says its key's: `Ed25519` (RFC 9864 section 2.2), or the older
  `EdDSA` (RFC 8037 section 3.1). A key without an `alg` is the same key by both
  (RFC 9864 section 5), so its tokens may say either.
- **An issuer's key that can't be used is left out** (RFC 7517 section 5), and a
  token under it is under no key (`unknown_key`): an RSA key under 2048 bits
  (RFC 7518 sections 3.3 and 3.5), an Ed25519 key not of 32 bytes (RFC 8032
  section 5.1.5), a point that is not on its curve, a key whose type or curve is
  not its `alg`'s, or one for another use than signatures.
- **It is not used up** (section 2.1): a job may trade it again while it is
  good.
- **`resource` and `audience`**, if sent, must be the host's services
  (`invalid_target`). An actor token is not taken.

## Refusals

- **Every refusal of a proof is the same**, to the byte: `invalid_client` for an
  assertion (RFC 7523 section 3.2), `invalid_request` for a subject token (RFC
  8693 section 2.2.2). A client nobody has is checked against a key nobody
  holds. The audit log says why.
- **A scope beyond the client's** is `invalid_scope`, told only to whoever
  proved the client.

When a client was last used is kept to the hour (`used_at`).
