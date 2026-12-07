# What it holds to: clients

- **A user's clients act for it, within a scope** (`methods/clients/`, the `clients` feature): a script,
  a service or a CI job calls the host's API as the user, with no person at an inbox or a device. No
  shared secret is ever made: a client proves itself in one of two ways, each traded at
  `POST /clients/token` for a token (above) and never a session or a refresh token (RFC 6749 section
  4.4.3: one "SHOULD NOT be included").
  - **A client is made by its user, after a fresh proof**, as a way in is added (`POST /clients`), or by
    an admin (the admin key with none; an admin signed in after its own); its user is told by the notice (`kind` `clients`). It has a name, a scope (of
    `ClientSettings::scopes`, the host's words, which its services read), when it runs out if it does,
    and what it proves itself by. A user has `ClientSettings::most` clients not revoked at most
    (twenty), counted by the store in the step that adds one, so requests at once add none more: else
    a 409 `too_many_clients`, and revoking one makes room. It is revoked by its user (no fresh proof: revoking takes a way to
    act for the user away, and a leaked key must stop at once) or by an admin, and stops at once: the
    store's step that uses it checks it under its row's lock.
  - **A key of its own** (`grant_type=client_credentials` with `client_assertion_type`
    `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`: RFC 6749 section 4.4, RFC 7523 section 2.2,
    as RFC 10070 updates them). The client is made with the public half of an EC P-256 key (a JWK, ES256,
    the crate's one algorithm); a JWK with its private part is refused and written nowhere. The server
    keeps no secret of the client's (RFC 9700 section 2.5: "authorization servers do not need to store
    sensitive symmetric keys"). The client signs an assertion: `iss` and `sub` its id (RFC 7523 section
    3, items 1 and 2), `aud` this server's issuer as its sole value (RFC 10070 section 4: "the token
    endpoint URL of the authorization server MUST NOT be used"), an `exp` at most an hour ahead (item 4
    lets the server refuse one "unreasonably far in the future"), `nbf` if any passed, and a `jti`, which
    the store remembers until the `exp` (item 7), in the step that issues the token: an assertion is good
    once, and of two requests with one, one gets a token. Its `typ` is `client-authentication+jwt` (RFC
    10070), `JWT`, or none, never another kind's (RFC 8725 section 3.11): RFC 10070 finds it "NOT
    RECOMMENDED for servers to reject JWTs that do not have explicit types".
  - **A token of an issuer the host trusts** (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
    RFC 8693): a CI job's token signed by its platform. The host names the issuers
    (`ClientSettings::issuers`: `https://gitlab.com` for GitLab's `id_tokens`,
    `https://token.actions.githubusercontent.com` for GitHub Actions, a Kubernetes cluster's); a client is
    made with one of them and the `sub` its tokens have (GitLab's
    `project_path:group/project:ref_type:branch:ref:main`), and the request names the client by
    `client_id`. The token (`subject_token_type` `urn:ietf:params:oauth:token-type:jwt` or `id_token`) is
    taken only with a good signature by a key of the issuer's (its discovery document, OpenID Connect
    Discovery 1.0 section 4, and its `jwks_uri`, over HTTPS only, kept as a provider's are, above), by
    that key's algorithm, its `iss` and `sub` exactly the client's, this server's issuer in its `aud`
    (RFC 7519 section 4.1.3), its `exp` not passed and `nbf` passed. Nothing is stored that could be
    stolen. It is not used up: the exchange "has no impact on the validity of the subject token" (RFC
    8693 section 2.1), and a job may trade its token more than once while it is good. `resource` and
    `audience`, if sent, must be the host's services (`invalid_target`, section 2.2.2); an actor token is
    not taken. Without client authentication "a compromised token [can] be leveraged ... by anyone
    possessing" it (section 2.1): a job's token is good for its job's time, and its `aud` must name this
    server.
  - **Every refusal of a proof is the same**, to the byte, after the same store calls: a client nobody
    has, revoked, run out, of a banned or deleted user, of the other kind, a bad signature, a wrong
    audience or issuer or subject, a token run out, an assertion used: `invalid_client` for an assertion
    (RFC 7523 section 3.2), `invalid_request` for a subject token (RFC 8693 section 2.2.2: "MUST be the
    invalid_request error code"). An assertion of a client nobody has is checked against a key nobody
    holds, so it is checked as fully; a client is asked of the store whatever the proof. The audit log
    says why. A scope asked for beyond the client's is `invalid_scope`, told only to whoever proved the
    client.
  - **When a client was last used** is kept to the hour (`used_at`): the stamp is moved only once it is an
    hour old, so a client used often is not a write each time.
