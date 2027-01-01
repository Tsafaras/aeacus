# Behaviour to know

## The two databases

PostgreSQL and SQLite have every method, pass the same store suite, and give a client the same answers to the
byte. A host's own store is not supported. A host sees these differences:

| | PostgreSQL | SQLite |
|---|---|---|
| Tables | in the `auth` schema | named `auth_`, in a file the host may share |
| A step of several statements | row locks, in one order | a transaction with the write lock from its start; readers never wait (WAL) |
| The claims hook, and who is invited | a database function (`PgFunctionHook`) or Rust | Rust |
| Times and ids | `timestamptz`, `uuid` | microseconds since the epoch, 16 bytes |
| Several servers | yes | no |

### Writing on SQLite

- **The writers of one `SqliteStore` take turns**, in the order they came. Each write is on the disk before it is
  answered, so the disk's time to sync sets how many there are: at 5 ms, 200 a second at most.
- **A write whose turn does not come** within the pool's `acquire_timeout` (five seconds, with `connect`) fails as
  a 503.
- **Make one store for a file and clone it.** Another process, a second store or a statement run on the pool has
  no turn: it waits as SQLite has it, in no order, and can fail with `database is locked`.
- **The host's own writes go through `SqliteStore::write`**, a transaction with a turn. Keep it short, and call
  nothing of the service's in it: that would wait for itself.
- **A write on the pool that answers a row** (`INSERT … RETURNING`) may not be done: sqlx 0.9.1's `fetch_one`
  and `fetch_optional` answer before the commit, and say nothing if it fails. `fetch_all` and
  `SqliteStore::write` do.

## E-mails

- **Asking for one answers the method's terms**, in seconds, as `GET /settings` does: `{"lifetime",
  "max_attempts", "interval"}` for a code, `{"lifetime", "interval"}` for a link. For a code, `request` too, which
  [its code is tried with](holds/email-code.md#one-code-to-a-request). None of it is about the address.
- **A code and a link don't replace each other**, but one interval covers both. A new code replaces that of its own
  `request` alone, and a new link replaces none. Using one ends the user's others of that kind.
- **A link needs PKCE**, `S256` alone. Opened, it lands with `?code=`, which the app trades with its verifier. A
  refusal lands with `error` (RFC 6749 section 4.1.2.1), `error_description` and `error_code` (the crate's
  `code`). A link's code is good once, for `MagicLinkSettings::code_lifetime` (five minutes; ten at most): a wrong
  verifier uses it up, and a second use ends the session it made (RFC 6749 section 4.1.2).
- **An admin's link** (`POST /admin/magic-links`) is answered, not e-mailed, and its token is taken at
  `/magic-link/verify` alone. Opened as a link it lands refused (`link_without_flow`), and is not used up.
- **If sending fails**, the address waits out its interval, and the audit log says `send_failed`.
- **A host that stops should let `Background`'s work end first**, or an e-mail it answered for is lost.
  `runtime::Spawn::finish` waits for it, and the host says [how long at most](getting-started.md#the-smallest-server).
- **A user who removed its address as a way in** is as an address with no user, and what was e-mailed before stops
  working at once (ASVS 6.5.6).

### Templates

A template that uses a variable its e-mail does not have is refused when it is made. Values are HTML-escaped.

| Template | Variables |
|---|---|
| `email_code::VARIABLES` | `code`, `email`, `site_url`, `lifetime_minutes` |
| `magic_link::VARIABLES` | `link`, `email`, `site_url`, `redirect_to`, `lifetime_minutes` |
| `NOTICE_VARIABLES` | `email`, `site_url`, `kind` (what people call it: `E-mail`, `Passkey`, `Authenticator app`, `API client`, a provider's `title`; a method of the host's own, its name unless it gives one), `change` (`added`, `removed`) |
| `ATTEMPT_VARIABLES` | `email`, `site_url`, `method`, `event` (a sentence, [one of these](holds/users.md#what-the-user-is-told)); `method` is what people call it: `E-mailed code`, `E-mailed link`, `Passkey`, `Authenticator app`, a provider's `title` |

The first notice is held by no limit. The second takes one of the hour's allowance, and is dropped, with a warning
in the log, when none is left.

## Sessions

- **A session may be for a role**, `account_role`, which the client names as the session is made or renewed: a
  short word of lower-case letters, digits and `_`. It is kept with the session and told to the hook, which alone
  says what it means.
- **A renewal tells the hook `token_refresh`** as its `authentication_method`; a sign-in, the name of the method that
  finished it (`totp`, after a second step).

## The claims hook

- **It has its say over every token**: it may add claims, or refuse. It is asked only after a proof, so its reasons
  reach only the user they are about. A token it lets through may still not be made: [a new user's second
  step](holds/users.md#signing-up) comes after it, and so does the proof being used up.
- **A refusal keeps the hook's status and message**, under the `code` it names, or `hook_refused`. One of the
  crate's own codes is answered as `hook_refused` too, with a warning in the log, since a client would act on what
  did not happen.
- **The PostgreSQL function** takes one `jsonb`, `{at, user_id, claims, authentication_method, account_role}`, and
  answers it with its `claims` changed, or `{"error": {"status", "message", "code"?}}`. It has two seconds. One that
  fails, or answers no claims, is a `server_error`; one that can't be asked, a 503. Its codes are lower-case letters, digits and `_`, 64 characters
  at most.

## Who is invited

- **Asked only where [sign-up is by invitation](holds/users.md#by-invitation)**, of one address, in lower case.
- **The PostgreSQL function**, a `PgFunctionHook` too, takes a `text` and answers a `boolean`. It has two seconds. One
  that fails, or answers null, has not said: nobody is signed up, and the next request asks again.

## Users

- **`app_metadata` is the host's**: the crate writes nothing in it. `user_metadata` is the user's own,
  [of a limited size](holds/users.md#metadata).
- **`PATCH /me` changes `user_metadata` alone**, and refuses a body with any other field. The admin API changes no
  user's address.
