# Traces

The crate records its work as `tracing` spans, at the `INFO` level. It has no
OpenTelemetry dependency: the fields have the names of its semantic conventions,
so a host's `tracing-opentelemetry` layer exports them as they are. With no
subscriber, no span is made.

| Span | Target | Of |
|---|---|---|
| an operation's own name (`sign_in`, `refresh`) | its module | an operation of the service or a method; it has no field, or the user's id |
| `db.query` | `aeacus::store::trace` | a statement, or a transaction's `BEGIN` or `COMMIT` |
| `db.pool.acquire` | `aeacus::store::trace` | the wait for a connection taken apart from a statement |
| `db.write.turn` | `aeacus::store::trace` | on SQLite, the wait for [a write's turn](behaviour.md#writing-on-sqlite), if there was one |
| `http.request` | `aeacus::calls` | a call to a provider, an issuer or a back end |
| `smtp.send` | `aeacus::smtp` | an e-mail sent by `SmtpMailer` |

A statement or a call made under no span is a trace of its own. A host that
wants fewer filters by target.

**Nothing secret is in a span.** A statement's values are bound and never
recorded, and a failure is recorded by its code alone, since a database's
message quotes the row. `tests/logs.rs` and `tests/each/spans.rs` look for them.

## Fields

**`db.query`**

| Field | Value |
|---|---|
| `otel.kind` | `client` |
| `otel.name` | the summary, else the operation, else the database's name |
| `db.system.name` | `postgresql` or `sqlite` |
| `db.operation.name` | the statement's verb, when it is one operation |
| `db.query.summary` | for the one statement of several verbs |
| `db.query.text` | the statement, with its placeholders |
| `otel.status_code` | `ERROR`, when it failed |
| `error.type`, `db.response.status_code` | the database's code; `error.type` is `_OTHER` for a failure that is not the database's |

`db.pool.acquire` and `db.write.turn` have `db.system.name` and, on failure,
`otel.status_code` and `error.type`.

**`http.request`**

| Field | Value |
|---|---|
| `otel.kind` | `client` |
| `otel.name`, `http.request.method` | `GET` or `POST` |
| `server.address`, `server.port` | where it went |
| `url.full` | without credentials, query or fragment: a deliberate narrowing, since a host's own URL may hold a secret |
| `http.response.status_code` | when there was an answer |
| `otel.status_code` | `ERROR`, for a status from 400 on or no answer |
| `error.type` | that status, or `timeout`, `connect` or `_OTHER` |

**`smtp.send`** has `otel.kind`, `network.protocol.name` (`smtp`),
`server.address`, `server.port` and, on failure, `otel.status_code` and
`error.type` (the reply code, `timeout` or `_OTHER`).

## Reading them

- **A wait for a connection is in the span of whatever asked for it**: a
  statement's, a `BEGIN`'s or `db.pool.acquire`. So a pool too small shows as
  slow ones of these. A host that wants the wait apart measures its pool.
- **A step that ends without its commit** has no span for its end: sqlx rolls it
  back later.
- **`migrate` is a span**, as `pending` is, with its statements under it. A
  step's whole script is one `db.query`.
- **Every statement is a span**: `clippy.toml` refuses sqlx's own functions
  outside `store::trace`.
