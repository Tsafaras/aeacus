# Behaviour to know

- There are two backends, PostgreSQL and SQLite, and every way to sign in is on both. A host uses one of
  them: a store of its own is not supported. Each passes the store suite ("Writing a store"), and the
  API's tests run on both, with the same answers to the byte. They differ in what a host sees of the
  database, not in what a client sees:
  - **Where the tables are.** PostgreSQL: in the `auth` schema. SQLite has no schemas: the tables are
    named `auth_` (`auth_users`), in a file the host may share with its own tables, which may refer to
    `auth_users (id)` as they would to `auth.users`.
  - **How a step is atomic.** PostgreSQL: row locks, in one order. SQLite has one writer at a time: a
    step of several statements is a transaction that takes the write lock at its start (`BEGIN
    IMMEDIATE`), so what it reads holds until it ends, and readers never wait (WAL mode). So
    `delete_expired`, which on PostgreSQL skips the rows a request holds, on SQLite waits its turn like
    any writer, a batch at a time.
  - **How long a write waits on SQLite.** The writers of one `SqliteStore` take turns, in the order they
    came, and hold no connection meanwhile. So a write waits for those before it and no more, and as
    each is on the disk before it is answered (`synchronous=FULL`: a code used up stays used up if the
    power goes), the disk's time to sync sets how many there are in a second. A renewal is two writes,
    itself and its audit entry: at 5 ms a sync 100 renewals a second at most, at 20 ms 25. A write
    whose turn has not come in the pool's `acquire_timeout` (`connect`'s is five seconds) fails, and the
    request with it, as a `503`: the disk is asked for more than it does. One whose turn has come may
    wait as long again for a connection, if reads hold them all, and then for a writer without a turn.

    A host's own write in the file takes a turn too, by `SqliteStore::write`: a transaction that has the
    lock from its start, for the host's statements, and ends at its `commit`. The store's writes wait
    until then, so it is kept short, and calls nothing of the service's meanwhile: that would wait for
    itself.

    Any other writer has no turn: another process on the file, a statement the host runs on the pool, a
    second `SqliteStore`. They and the store wait for each other as SQLite has it, by looking again up to
    every 100 ms, in no order. One that finds the lock taken each time for five seconds fails with
    `database is locked` (code 5), though each write it waited for was short. So a host makes one store
    for a file and clones it, writes in the file through it, and uses PostgreSQL to run several servers.
    A transaction of its own begun on the pool, that reads first and then writes, can fail at once, which
    no timeout helps.

    A write on the pool that answers a row (`INSERT … RETURNING`) is not known to be done, either: sqlx
    0.9.1's `fetch_one` and `fetch_optional` answer the row on SQLite before the write is committed, and
    say nothing if that then fails (a full disk, a deferred constraint); its pull request 4563 is to mend
    it. `fetch_all` says so, as does the `commit` of `SqliteStore::write`. The store's own are read to
    their end.
  - **What a value is kept as.** On SQLite a time is the microseconds since the epoch, in UTC, as an
    integer: it sorts and compares as the time does whatever the host's time zone, and is as fine as
    PostgreSQL's `timestamptz`. An id is a UUID's 16 bytes (sqlx's `Uuid`), JSON is text, and the tables
    are `STRICT`.
  - **The claims hook.** PostgreSQL's may be a function (`PgFunctionHook`); SQLite has no functions of
    the host's, so its hook is a `ClaimsHook` in Rust, with the same say. The function takes one `jsonb`,
    `{at, user_id, claims, authentication_method, account_role}`, and answers it with its `claims`
    changed, or `{"error": {"status", "message", "code"?}}`, which is the client's refusal. It
    has two seconds; one that fails, or answers without claims, is a `server_error`.
- The host names the ways to sign in (`AuthService::builder`), one or both e-mail methods; with none the
  service is refused. Asking for an e-mail answers the method's terms, in seconds, as `GET /settings`
  does: `{"lifetime", "max_attempts", "interval"}` for a code (how long it is good for, the tries it
  allows, the wait before another to the same address), `{"lifetime", "interval"}` for a link. A client
  shows and counts by these; none of it is about the address.
  - **By code**: the e-mail has the code and no link. `POST /email-code/verify` with `{"email", "code"}`
    answers a session. `POST /email-code/resend` e-mails the confirmation's code, which confirms the
    address when verified with `"confirmation": true`.
  - **By link**: the e-mail has a link to `/magic-link/open` (with `confirmation=true` for a
    confirmation's). A link is asked for with a PKCE challenge, always (`code_challenge` and
    `code_challenge_method: "S256"` are required): the opened link lands with `?code=`, which the app
    trades with its verifier at `POST /magic-link/session`. No link lands with tokens in its URL, the
    implicit grant's pattern RFC 9700 section 2.1.2 says not to use. A refusal lands with, in the query,
    `error`, a value of RFC 6749 section 4.1.2.1 (`access_denied`; `invalid_request` for a malformed
    one; `server_error`; `temporarily_unavailable`), `error_description` (the refusal's words) and
    `error_code` (the crate's `code`, such as `link_invalid`, `user_banned`, `link_without_flow`).
  - `POST /magic-link/verify` with `{"token"}` takes the token of an admin's link
    (`POST /admin/magic-links`), never the token of a PKCE link (which would give a session without the
    verifier) and never a code's hash. An admin's link has no PKCE flow: opened at `/magic-link/open`
    it lands refused (`link_without_flow`), and is not used up by that.
  - With both on, each keeps its own: a code asked for leaves a link not yet used as it was, and a link
    a code (the interval still allows one e-mail at a time). A new code replaces the code before, a new
    link the link before; using one ends the user's others of its method, not the other method's.
- A session's steps and the hook's `authentication_method` name its method (`email_code`,
  `magic_link`); a renewal tells the hook `token_refresh`. The token's `amr` is each method's RFC 8176
  value (`SignInMethod::amr`).
- A session may be for a role, which its client names as `account_role` where the session is made
  (`/email-code/verify`, `/magic-link/session`, `/magic-link/verify`) or renewed (`/session/refresh`: the
  session's from then on). It is a short plain word (lower-case letters, digits, `_`), kept with the
  session and told to the hook at every token of it; what roles there are is the hook's to say. A link
  opened in a browser names none.
- The hook's refusal keeps the hook's status and its message, as `detail`, under the `code` the hook
  named, so that a client can tell the host's reasons apart; without one, under `hook_refused`. The hook
  is asked only after a proof, so its reasons are told to the user they are about. No hook refuses under
  one of the crate's own codes, a function or a `ClaimsHook` in Rust: a client would act on what did not
  happen, and the audit log would leave the refusal out as a malformed request (`invalid_request`) or
  tell of a theft (`refresh_token_reused`). Such a code is answered as `hook_refused`, with a warning in
  the log. Only `server_error` and `temporarily_unavailable` stay, of a hook in Rust, which says by them
  that it failed. A function's code is a plain name too (lower-case letters, digits, `_`, 64 characters at
  most, 64 codes to a process), or is answered the same way; the form of a code in Rust is not checked.
- PKCE with `S256` only, spelled exactly so (RFC 7636 section 4.3; `plain`, and `s256`, are refused). A
  link's code is made when its link is opened, 256 random bits (RFC 6749 section 10.10), and the store
  keeps only its SHA-256; it is good for `MagicLinkSettings::code_lifetime` (300 seconds, 600 at most:
  RFC 6749 section 4.1.2) and trades for a session once. Every refusal of `POST /magic-link/session`'s
  code is one, `invalid_grant` (400), whatever the cause: a code unknown, expired, used, or a verifier
  that does not match (RFC 6749 section 5.2; RFC 7636 section 4.6 names `invalid_grant` for the last).
  A code allows one try at the verifier: the store decides it under the flow's lock, and a wrong one
  uses the code up. A used code is remembered until it would have run out, and used again it is
  refused and ends the session it made (RFC 6749 section 4.1.2: the server "MUST deny the request and
  SHOULD revoke (when possible) all tokens previously issued based on that authorization code"). Of two
  trades of one code at once, one makes a session and the other is that second use.
- The admin API changes no user's e-mail or password; `PATCH /me` changes user metadata only, and refuses
  a body with any other field (`invalid_json`) rather than leave it unused: a client is not left to
  think it changed an address.
- A user's `app_metadata` is the host's: the crate writes nothing in it. Its ways in are its identities.
- The notice of a way in added or removed (`Notice`) is e-mailed once the request is answered, without
  the address's interval or the hour's allowance: only the user, or an admin, makes it. Its template's
  variables (`core::service::NOTICE_VARIABLES`): `{{ email }}`, `{{ site_url }}`, `{{ kind }}` (the way
  in's: `email`, or the method's name), `{{ change }}` (`added` or `removed`).
- The notice of a suspicious sign-in attempt (`Notice::attempt`) is e-mailed once the request is
  answered, and what it compares is read then too. It takes one of the hour's allowance, and is dropped,
  with a `warn` in the log, when none is left; it is not held to the address's interval, which the
  e-mail of the code just tried has claimed. Its template's variables
  (`core::service::ATTEMPT_VARIABLES`): `{{ email }}`, `{{ site_url }}`, `{{ method }}` (the method the
  attempt was made with), `{{ event }}` (`after_failed_tries`, `after_away`, `second_step_failed`,
  `new_device` or `new_address`).
- A user who removed its address as a way in is not found by the e-mail methods any more (as an address
  without a user), and what was e-mailed to it before stops working at once (OWASP ASVS 5.0 requirement
  6.5.6: a factor "can be revoked"): the store's step that uses up a code, a link's token or a link's
  code checks, under the user's lock, that the user still has its address as a way in, and if not uses
  nothing up and makes no session. The refusal is the method's one, to the byte; the audit log says
  `way_in_removed` (a code is mostly refused before, as an address without a user: `no_user`).
- A refresh token is 64 hex characters, of which `auth.refresh_tokens` keeps only the hash. One not
  sent is refused as malformed (400); anything else that is not a token of ours is one nobody has
  (`refresh_token_invalid`), whatever its shape.
- An address's interval is claimed, then a link's token or a code saved, then its e-mail sent: if
  sending fails, the address waits out its interval. An e-mail to prove the user again claims none; if
  sending it fails, the audit log says `send_failed` and the answer is the same 200.
- A host that stops should let `Background`'s work end first, or an e-mail it answered for is lost.
- No user agent or address is kept on a session.
- Each method declares its template variables, and a template using any other is refused when it is
  made (`EmailTemplate::new`), not a sent e-mail; values are HTML-escaped. `email_code::VARIABLES`:
  `{{ code }}`, `{{ email }}`, `{{ site_url }}`, `{{ lifetime_minutes }}`. `magic_link::VARIABLES`:
  `{{ link }}`, `{{ email }}`, `{{ site_url }}`, `{{ redirect_to }}`, `{{ lifetime_minutes }}`.
  `lifetime_minutes` is how long the code or the link is good for, in whole minutes, rounded down. The
  host gives a template's text, not a URL.
