# Tokens and admins

- **Asymmetric tokens only.** Every token is signed with ES256, admin keys too.
  There is no shared secret, since whoever verified a token could then sign one.
  The algorithm is the key's, never the token's to choose, so `none` and HS256
  are never taken.

- **The crate reads, checks and signs tokens itself**: its own, those
  [a client brings](clients.md), and [a provider's ID tokens](oidc.md). The
  cryptography is not its own: `p256` signs and checks ES256, and AWS-LC checks
  an issuer's or a provider's signature. A token is refused:
  - that is not three parts of base64url, without padding (RFC 7515 sections 2
    and 7.1);
  - whose header or claims name anything twice (RFC 7515 section 4, RFC 7519
    section 4);
  - whose header has a `crit`, since no extension is understood (RFC 7515
    section 4.1.11). Any other parameter but `alg`, `kid` and `typ` is ignored
    (section 4): a token never brings the key it is checked by;
  - whose `iss`, `sub`, `aud`, `exp` or `nbf` is not of the kind RFC 7519
    section 4.1 gives it.

  What the claims say is taken only once the signature is good.

- **A user holds no roles, and no user is an admin.** Who may do what in a
  host's app is the host's to keep, in its own tables. A host that wants roles
  in its tokens writes them with its claims hook, as `roles`, `groups` or
  `entitlements` (RFC 9068 section 2.2.3.1, RFC 7643 section 4.1.2). The one
  exception in name is [`account_role`](../behaviour.md#sessions): what a
  session is for, which the hook alone gives a meaning.

## The admin key

- **The admin is the host.** `/admin/*` take the admin key and nothing else, and
  `AuthService::authorize_admin` checks the same for a host's own routes.
  Whoever holds the key is asked no fresh proof. A person the host lets manage
  its users is the host's to check, before its back end uses the key or calls
  the service's `admin_*` functions; it can ask a fresh proof of that person
  with `Core::require_fresh_proof` (ASVS 7.5.3). Any other token of ours is
  refused with `not_admin`, and the audit log keeps it.
- **A host that calls the service in its own process need not serve `/admin/*`**:
  `http::routes` gives each route with its path, to leave those out.
- **A host that adds people itself** calls
  `AuthService::admin_find_or_create_user`. It answers the user of an address,
  made if there is none, and whether it was made now. One who was there is left
  as it is, and nothing is written in the audit log. Of two calls at once, one
  makes the user and both answer it.
- **The host signs admin keys with a key of its own.** It keeps the private
  half, and gives the server the public half as `JwkKeys::from_json`'s
  `admin_keys`. A server given none takes none. `JwkKeys::admin_key` makes one,
  a JWT signed with ES256 under that key's `kid`:
  - `typ` is `admin+jwt` (RFC 8725 section 3.11), so neither kind of token is
    taken for the other, whatever its claims (section 3.12);
  - `aud` is this server's issuer and nothing else (section 3.9), so a key for
    one server is none at another;
  - `exp` is there and not passed (RFC 7519 section 4.1.4), and an `nbf`, if
    there, has come (section 4.1.5). How long it lasts is the host's choice;
    short is safer.
- **Users are changed through the admin API, never in the database by hand.** A
  ban or a deletion made there skips the sessions it should end, the back ends
  it should tell, the notice and the audit entry.

## The signing keys

- **`JwkKeys::generate()`** gives a JWKS of one new P-256 key, from the
  operating system's generator (RFC 8725 section 3.5): `x`, `y` and `d` at their
  full 32 bytes (RFC 7518 section 6.2), `key_ops` and no `use` (RFC 7517 section
  4.3), and its thumbprint as its `kid` (RFC 7638), so two keys never share one.
  The published half has `use` `sig` and no `key_ops`.
- **The first key whose `key_ops` has `sign` signs** (RFC 7517 section 4.3);
  every key is published, and what it signed is taken. A list with none to sign
  is refused at the start.
- **A retired key is kept as its public half**: a JWK with no `d` (RFC 7518
  section 6.2), as `/.well-known/jwks.json` has it, takes the private one's
  place in the list. It is refused if its `key_ops` has `sign`, or if its `use`
  or `key_ops` is for something other than signatures. To change keys:
  1. add the new one at the end of the list, where it is published and does not
     sign yet. Services may keep the published keys for ten minutes: wait as
     long;
  2. put the old one's public half in its place, and the new one signs;
  3. remove that half once the last token it checks has run out
     (`access_token_lifetime`).
- **`JwkKeys::from_file(path, admin_keys)`** loads the JWKS in a file, and makes
  it if there is none: readable by its owner alone (mode 0600, on Unix), written
  whole beside it, then hard-linked into place, so nothing is ever overwritten
  and two processes starting at once load the same key. A file that is not keys
  is refused, not replaced, and no error quotes it. The file system must have
  hard links. A host on several servers brings one JWKS to all of them instead.
