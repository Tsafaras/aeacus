# What it holds to: tokens, roles and admins

- **Asymmetric tokens only.** Access tokens are signed with ES256. A shared secret only verifies an admin
  key, and a token signed with it is nobody's; the algorithm is the key's, never the token's to choose.
  A user's token is never an admin key, whatever claims its hook gives it.
- **Roles: three things have the name, and only one is a user's.**
  - **A user's roles** (`User::roles`, `roles` in the API, the column `users.roles`): a short list of
    plain words (lower-case letters, digits, `_`; 16 at most, each once, in order), empty for most
    users and never null. Only an admin sets it (`POST /admin/users`, `PATCH /admin/users/{id}`, the
    list given taking the place of the one held); a user never changes its own, since `PATCH /me`
    writes `user_metadata` only. It is in the user's tokens as `roles` (above). The crate knows one
    name, `admin`; any other is the host's to read. This is who is an admin, not a permission system:
    there are no permissions, groups or scopes of a role.
  - **`AuthConfig::admin_key_roles`** is nothing of a user's: the values of the `role` claim that make
    a token signed with the shared secret an admin key (`service_role` by default).
  - **`account_role`** is nothing a user holds either: what one session is for, named by the client
    where the session is made or renewed, kept with the session and told to the hook, which alone
    says what it means (Behaviour to know).
- **A user who holds `admin` is an admin with its own session.** `/admin/*` take it beside the admin
  key, and `AuthService::authorize_admin` answers the same for a host's own routes (who the admin is:
  `Admin::Key`, or `Admin::User` with the caller), so no host writes the check. The session is checked
  as any is (never a client's token, an ended session's or a banned user's), and the role is read
  from the user in the store at the time of the call, never from the token: a role taken away, and a
  ban, hold at once, with the token the user still has (OWASP ASVS 5.0, 8.3.2: "changes to values on
  which authorization decisions are made are applied immediately"). Every caller with a token of ours
  who is not an admin has one refusal, `not_admin`, the same whether or not the user asked about
  exists, and the audit log says why.
- **An admin signed in proves itself again before a change.** Reading (`GET`) needs nothing more.
  Everything else under `/admin/*` (a user made, changed, banned, deleted, its roles, its sessions
  ended, a way in, a second step or a client removed, a client or a link made) needs a fresh proof
  (`AuthService::authorize_admin_change`, `Core::require_fresh_proof`), refused without one as RFC
  9470 section 3 says. No standard asks for it; OWASP ASVS 5.0, 7.5.3, does: "further authentication
  with at least one factor or secondary verification before performing highly sensitive transactions
  or operations". The admin key is asked nothing.
- **The first admin is named in the settings; no admin removes the last.**
  `AuthConfig::first_admin` is an address. Its user is given `admin` as it signs in, in the step
  before its session's token is signed, if its address is confirmed (by that proof or one before) and
  no admin not banned is there. So whoever only claims the address gets nothing: a user made for it
  by signing up holds no role until the address is proved, and if no user has it yet nothing happens
  until one signs in. A user a provider's sign-in makes is given it by the step that makes it, on the
  same terms, so from that first sign-in.
  Once there is an admin the setting does nothing: the first admin is an admin like any other, which
  another may make one no longer. With no address named, the default, no user becomes an admin but
  by an admin's word, and a host that gives none has no roles: its users' `roles` is `[]`, its
  tokens have no `roles`, and `/admin/*` take the admin key alone, as before.
  A user signed in as an admin never leaves the host without an admin: taking the role from the
  last admin not banned, banning it, or deleting it, itself or another, is refused (`last_admin`,
  409). A banned admin does not count, and a timed ban run out bans no one. The store decides it in
  the step that would make the change (`store::UserChange::keep_an_admin`): PostgreSQL has such
  steps, and the one that makes the first admin, take one advisory lock of the transaction first
  and so go one at a time, each seeing what the one before left; SQLite's steps hold its write lock.
  Of two admins removing each other at once, one is refused. The first admin named in the settings
  counts as any admin does, by the role it holds. The admin key is held to none of this: it is the
  host itself, and it removes the last admin if asked, as a host does that wants its roles gone.
- **A key the crate makes is as good as one brought.** `JwkKeys::generate()` gives a JWKS of one new
  key, to keep and load with `from_json`: P-256 from the operating system's generator (RFC 8725
  section 3.5, by RFC 7515 section 10.1), `x`, `y` and `d` each its full 32 bytes (RFC 7518 sections
  6.2.1.2, 6.2.1.3 and 6.2.2.1), `alg` `ES256`, `key_ops` `sign` and `verify` and no `use` (RFC 7517
  section 4.3: they "SHOULD NOT be used together"; the half published at the JWKS route has `use` `sig`
  and no `key_ops`, by the same rule), and its JWK Thumbprint as its `kid` (RFC 7638
  section 3.4), so two keys never share one. `JwkKeys::from_file(path, shared_secret)` loads the JWKS
  in a file, and makes it there if there is none: written whole to a file of its own beside it, readable
  by its owner alone from its creation (mode 0600, on Unix), then hard-linked to the path, which never
  writes over a file; of two processes starting at once, both load the key kept first. A file that is
  there and is not keys is refused, not replaced, and no error quotes it. The file system must have hard
  links; a host on more than one server brings one JWKS to all of them instead.
