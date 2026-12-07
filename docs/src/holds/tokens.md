# What it holds to: tokens and admins

- **Asymmetric tokens only.** Every token is signed with ES256, an admin key too, and there is no
  shared secret: whoever verifies a token could then sign one. The algorithm is the keys', never the
  token's to choose, so `none` and HS256 are never taken. A user's token is never an admin key,
  whatever claims its hook gives it.
- **A user holds no roles, and no user is an admin.** Who may do what in a host's app (an owner,
  a doctor, a secretary) is the host's to keep in its own tables, where it can be of a clinic or a
  team and not only of a user: the crate would store names it cannot give a meaning. A host that
  wants them in its tokens writes them with its claims hook, as `roles`, `groups` or `entitlements`
  encoded as RFC 7643 section 4.1.2 has them (RFC 9068 section 2.2.3.1, which asks so of a server
  "wanting to include such attributes", and of no other). One thing keeps the word, and it is
  nothing a user holds: **`account_role`**, what one session is for, named by the client where the
  session is made or renewed, kept with the session and told to the hook, which alone says what it
  means (Behaviour to know).
- **The admin is the host, by its admin key.** `/admin/*` take the admin key and nothing else, and
  `AuthService::authorize_admin` answers the same for a host's own routes. Whoever holds the key
  runs the host: it is asked no fresh proof and kept from nothing. A person the host lets manage
  its users (its support desk, an owner) is the host's to know and to check, by its own rule, before
  its back end uses the key or calls the service's `admin_*` functions; the host asks a fresh proof
  of that person with `Core::require_fresh_proof` where it wants one (OWASP ASVS 5.0, 7.5.3). Every
  caller with a token of ours that is no admin key has one refusal, `not_admin`, whoever its user
  is, and the audit log keeps it. A host that calls the service in its own process need not serve
  `/admin/*` at all: `http::routes` gives each route with its path, for the host to leave those out.
- **An admin key is signed by the host's own key, for this server alone.** The host makes a key pair
  (`JwkKeys::generate`), keeps the private half with its back end, and gives the server the public
  half, a JWK Set (RFC 7517 section 5), as `JwkKeys::from_json`'s `admin_keys`: the server never
  holds what makes an admin key, and a server given none takes none. The key is a JWT signed with
  ES256 under that key's `kid`, and `JwkKeys::admin_key` makes one:
  - `typ` is `admin+jwt` (RFC 8725 section 3.11: "Explicit typing is RECOMMENDED for new uses of
    JWTs"), so no other token the host signs is taken for one, and the type says which keys may have
    signed it: the server's own never sign an admin key, nor the host's an access token (section
    3.12);
  - `aud` is this server's issuer, and nothing else (section 3.9; held as RFC 10070 section 4 holds
    a client's assertion, to the issuer identifier "as its sole audience value"), so a key made for
    one server is none at another;
  - `exp` is a number, not passed (RFC 7519 section 4.1.4): a key without one would never expire.
    How long it lasts is the host's to choose, and a short life is the safer one.
- **A user is changed through the admin API, never in the database by hand.** Whoever runs the host
  can reach its tables, but a ban, a deletion, a session ended or a way in removed there skips what
  the step does with it: the sessions it ends, the back ends it tells, the notice to the user and
  the audit entry.
- **A key the crate makes is as good as one brought.** `JwkKeys::generate()` gives a JWKS of one new
  key, to keep and load with `from_json`: P-256 from the operating system's generator (RFC 8725
  section 3.5, by RFC 7515 section 10.1), `x`, `y` and `d` each its full 32 bytes (RFC 7518 sections
  6.2.1.2, 6.2.1.3 and 6.2.2.1), `alg` `ES256`, `key_ops` `sign` and `verify` and no `use` (RFC 7517
  section 4.3: they "SHOULD NOT be used together"; the half published at the JWKS route has `use` `sig`
  and no `key_ops`, by the same rule), and its JWK Thumbprint as its `kid` (RFC 7638
  section 3.4), so two keys never share one. `JwkKeys::from_file(path, admin_keys)` loads the JWKS
  in a file, and makes it there if there is none: written whole to a file of its own beside it, readable
  by its owner alone from its creation (mode 0600, on Unix), then hard-linked to the path, which never
  writes over a file; of two processes starting at once, both load the key kept first. A file that is
  there and is not keys is refused, not replaced, and no error quotes it. The file system must have hard
  links; a host on more than one server brings one JWKS to all of them instead.
