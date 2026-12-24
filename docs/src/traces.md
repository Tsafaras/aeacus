# Traces

The crate records its work as `tracing` spans, so that a host application which traces its requests sees
what a request spent in it, statement by statement. It has no OpenTelemetry dependency: the spans' fields
are named as OpenTelemetry's semantic conventions name them, and a host's `tracing-opentelemetry` layer
exports them as they are. With no subscriber a span is not made, and none of its fields computed.

Every span is at the `INFO` level, a child of the span that is current when it is made. A host that
wants fewer filters by target: `aeacus::store::trace` is the statements', `aeacus::calls` the calls over
HTTP, `aeacus::smtp` the e-mails'.

A statement or a call made when no span is current (a host that asks the store outside a request, say)
is a trace of its own, of one span. A host that traces only what a request does leaves those out by the
same targets, when there is no current span; an operation's span, as `delete_expired`'s, it keeps, with
the statements under it.

## Operations

Each operation of the service and of a method is a span named as its function is: `authenticate`,
`refresh`, `sign_in`, `verify`, `sign_out`, `admin_update_user` and the rest. A method's operation that
ends in the core's is the parent of the core's (`verify`, then `sign_in`). The statement of an audit
entry is among those of the step it tells of; a refusal's, which no step made, is under `record`. An operation's span has no field, or the id of the user it is about:
never an address, a code, a token or a key.

## Statements

Each statement a store of the crate's runs (`PgStore`, `SqliteStore`, `PgFunctionHook`) is a span named
`db.query`, with the fields of the conventions' "Database spans":

| Field | Value |
|---|---|
| `otel.kind` | `client` |
| `otel.name` | the span's name for an exporter: the statement's summary, else its verb, else the database's name ("Name") |
| `db.system.name` | `postgresql` or `sqlite` |
| `db.operation.name` | `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `BEGIN` or `COMMIT`; left out for a statement that begins otherwise |
| `db.query.summary` | for a statement of several verbs alone: what it does and to which tables |
| `db.query.text` | the statement, with its placeholders (`$1`) |
| `otel.status_code` | `ERROR`, when the statement failed |
| `error.type`, `db.response.status_code` | the database's code for the failure (PostgreSQL's SQLSTATE, SQLite's result code); `error.type` is `_OTHER` for a failure that is not the database's (no connection in time, say) |

`db.operation.name` is given "if there is a single operation name that describes the database call".
It is the statement's first word. The conventions would not have a name read from the text of a
database that takes several operations in one; they mean a text the instrumentation did not write. Every
statement here is the crate's own, and each that begins with one of these verbs is that one operation.
The one that does not, PostgreSQL's count of a try of an e-mailed code (a `WITH` that updates, inserts
and selects), has no single operation and so no `db.operation.name`; it is named by a summary written
beside it, in the conventions' form ("Generating a summary of the query": operations and their targets,
in order): `UPDATE email_codes INSERT email_code_tries SELECT email_codes`. No other statement has a
summary: the crate does not parse SQL, and the conventions ask for one only of an instrumentation that
does or is given one.

**What a statement is given is in no span.** Every statement takes its values bound, and its text is
written in the crate (the claims hook's names the host's function, from its settings): an address, a
code, a token's hash or an id is never part of it. A failure is
recorded by its code alone, because a database's message and detail quote the row's values.
`tests/each/spans.rs` signs in on each backend with a subscriber listening, and looks for them.
`tests/logs.rs` looks through every span of a whole run for its secrets.

### Transactions and connections

A step of several statements begins and commits in spans of the same kind, `BEGIN` (`BEGIN IMMEDIATE`
on SQLite) and `COMMIT`, under the operation, beside the statements between them. A step that ends
without its commit (a refusal, a failure) has no span for its end: sqlx rolls a dropped transaction
back when its connection is next used or goes back to the pool, after the operation has answered.

The wait for a connection from the pool is in the span of whatever asked for the connection, which the
conventions have cover "the duration of the corresponding API call as observed by the caller"
("Database client span duration"):

- a statement run on the pool: in that statement's span;
- a transaction: in its `BEGIN`'s span. sqlx can start a transaction that owns its connection only by
  taking the connection itself;
- a connection taken to run several statements on outside a transaction (reading a user after a row
  that names one, the migrations' lock): in a span of its own, `db.pool.acquire`, with
  `db.system.name` and, when none came in time, `otel.status_code` and `error.type`. The conventions
  name no such span. The statements run on that connection then show their own time alone.

On SQLite a store's writers take turns ("Behaviour to know"), and a wait for one is a span of its own
too, `db.write.turn`, before the statement's or the `BEGIN`'s and with the fields of `db.pool.acquire`. A
write whose turn is there at once has none. A host's own `SqliteStore::write` is traced so, its `BEGIN
IMMEDIATE` and `COMMIT` too; the statements the host runs in it are its own to trace.

So a pool that is too small shows as slow statements, `BEGIN`s and `db.pool.acquire`s, not as time
no span accounts for. A host that wants the wait apart from them measures its pool, which it made
(`db.client.connection.wait_time` is the conventions' metric).

### Migrations

`migrate` is a span, and under it its statements are spans as any other: on PostgreSQL the wait for
its connection and the lock, then each step's `BEGIN`, script, record and `COMMIT`; on SQLite one
`BEGIN`, each step's script and record, and one `COMMIT`. A step's script is several statements sent as
one: its span has the whole script as `db.query.text` (it is DDL written in the crate, or in a host's
own set, and takes no values), no `db.operation.name`, and the database's name for a name.
`tests/each/spans.rs` migrates an empty database on each backend and holds it to this.

### What is held to it

A statement, a transaction's start and commit and a connection from the pool are made by
`store::trace`, and `clippy.toml` refuses sqlx's own (`sqlx::query`, `Pool::begin`, `Pool::acquire`,
`Transaction::commit` and their kin) anywhere else in the crate, so a statement that is not a span
does not pass the checks. The tests are exempt: they read and prepare a database as a host does.

## Calls out of the process

A call over HTTP (a provider's discovery document, keys, token and UserInfo endpoints, GitHub's API, an
issuer's keys for a client's token, a back end told of a sign-out) is a span named `http.request`, with
the fields of the conventions' "HTTP client span":

| Field | Value |
|---|---|
| `otel.kind` | `client` |
| `otel.name`, `http.request.method` | `GET` or `POST` |
| `server.address`, `server.port` | where it went |
| `url.full` | `scheme://host:port/path` |
| `http.response.status_code` | the answer's status, when there was one |
| `otel.status_code` | `ERROR`, for a status from 400 on or no answer |
| `error.type` | that status; or `timeout`, `connect` or `_OTHER` for no answer |

`url.full` is without the URL's credentials, query and fragment. That is a deliberate narrowing of the
conventions, which have the query kept and its sensitive values replaced: a query of a host's own URL
may hold a secret that the crate cannot tell from the rest. No header and no body is recorded, so no
authorization code, client secret or token. The span ends when the answer's status and headers are
there, before its body is read.

An e-mail sent by `SmtpMailer` is a span named `smtp.send`. The conventions have none for SMTP, so it
has their general fields: `otel.kind` (`client`), `network.protocol.name` (`smtp`), `server.address` and
`server.port` as the SMTP URL names them, and for a failure `otel.status_code` (`ERROR`) and
`error.type` (the server's reply code, or `timeout` or `_OTHER`). Never the recipient, the subject or
the body. `src/tests/calls.rs` and `src/tests/smtp.rs` make each kind of call to a server of
their own, answered well, refused and not answered, and look at its span.

A number in a field (`server.port`, `http.response.status_code`) is recorded signed:
`tracing-opentelemetry` exports an unsigned one as text, and the conventions have both as integers.
